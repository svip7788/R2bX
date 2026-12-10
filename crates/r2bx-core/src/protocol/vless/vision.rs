use rand::Rng;

/// XTLS-Vision padding commands (matches `third_party/xray-core/proxy/proxy.go`).
pub const CMD_PADDING_CONTINUE: u8 = 0x00;
pub const CMD_PADDING_END: u8 = 0x01;
pub const CMD_PADDING_DIRECT: u8 = 0x02;

const TLS13_SUPPORTED_VERSIONS: &[u8] = &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
const TLS_CLIENT_HANDSHAKE_START: &[u8] = &[0x16, 0x03];
const TLS_SERVER_HANDSHAKE_START: &[u8] = &[0x16, 0x03, 0x03];
const TLS_APPLICATION_DATA_START: &[u8] = &[0x17, 0x03, 0x03];

const MAX_VISION_BLOCK_SIZE: usize = 8192;

/// Shared TLS detection state observed across both uplink (ClientHello) and downlink (ServerHello).
pub struct VisionTlsFilter {
    pub packets_remaining: i32,
    pub is_tls: bool,
    pub is_tls12_or_above: bool,
    pub enable_xtls: bool,
    pub cipher: u16,
    pub remaining_server_hello: i32,
}

impl Default for VisionTlsFilter {
    fn default() -> Self {
        Self {
            packets_remaining: 8,
            is_tls: false,
            is_tls12_or_above: false,
            enable_xtls: false,
            cipher: 0,
            remaining_server_hello: -1,
        }
    }
}

impl VisionTlsFilter {
    /// Inspect an inner payload chunk (matching `XtlsFilterTls` in `proxy.go`).
    pub fn filter(&mut self, data: &[u8]) {
        if self.packets_remaining <= 0 || data.is_empty() {
            return;
        }
        self.packets_remaining -= 1;

        if data.len() >= 6 {
            if data.starts_with(TLS_SERVER_HANDSHAKE_START) && data[5] == 0x02 {
                self.remaining_server_hello =
                    (u16::from_be_bytes([data[3], data[4]]) as i32) + 5;
                self.is_tls12_or_above = true;
                self.is_tls = true;
                if data.len() >= 79 && self.remaining_server_hello >= 79 {
                    let sid_len = data[43] as usize;
                    if 43 + sid_len + 3 <= data.len() {
                        self.cipher =
                            u16::from_be_bytes([data[43 + sid_len + 1], data[43 + sid_len + 2]]);
                    }
                }
            } else if data.starts_with(TLS_CLIENT_HANDSHAKE_START) && data[5] == 0x01 {
                self.is_tls = true;
            }
        }

        if self.remaining_server_hello > 0 {
            let end = (self.remaining_server_hello as usize).min(data.len());
            self.remaining_server_hello -= data.len() as i32;
            if data[..end]
                .windows(TLS13_SUPPORTED_VERSIONS.len())
                .any(|w| w == TLS13_SUPPORTED_VERSIONS)
            {
                // Valid TLS 1.3 cipher suites (exclude TLS_AES_128_CCM_8_SHA256 = 0x1305)
                if matches!(self.cipher, 0x1301..=0x1304) {
                    self.enable_xtls = true;
                }
                self.packets_remaining = 0;
            } else if self.remaining_server_hello <= 0 {
                self.packets_remaining = 0;
            }
        }
    }
}

/// Stateful XTLS-Vision unpadder for uplink (client -> server).
pub struct VisionUnpadder {
    user_uuid: [u8; 16],
    pub within_padding: bool,
    pub switch_to_direct: bool,
    init_buf: Vec<u8>,
    remaining_cmd: i32,
    remaining_content: usize,
    remaining_padding: usize,
    current_cmd: u8,
}

impl VisionUnpadder {
    pub fn new(user_uuid: [u8; 16]) -> Self {
        Self {
            user_uuid,
            within_padding: true,
            switch_to_direct: false,
            init_buf: Vec::new(),
            remaining_cmd: -1,
            remaining_content: 0,
            remaining_padding: 0,
            current_cmd: 0,
        }
    }

    /// Strip Vision padding headers & padding bytes from `input`.
    /// Returns `(unpadded_payload, leftover_direct_bytes)`.
    pub fn unpad(&mut self, input: &[u8]) -> (Vec<u8>, Vec<u8>) {
        if !self.within_padding {
            return (input.to_vec(), Vec::new());
        }

        let mut combined: Vec<u8>;
        let mut slice: &[u8] = input;
        if self.remaining_cmd == -1 && self.remaining_content == 0 && self.remaining_padding == 0 {
            if !self.init_buf.is_empty() {
                combined = std::mem::take(&mut self.init_buf);
                combined.extend_from_slice(input);
                slice = &combined;
            }
            let prefix_len = slice.len().min(16);
            if slice[..prefix_len] != self.user_uuid[..prefix_len] {
                // Non-padded stream (e.g., plain client): leave untouched
                self.within_padding = false;
                return (slice.to_vec(), Vec::new());
            }
            if slice.len() < 21 {
                // Fragmented initial 16B UUID + 5B Vision header: buffer until >= 21 bytes arrive
                self.init_buf = slice.to_vec();
                return (Vec::new(), Vec::new());
            }
            slice = &slice[16..];
            self.remaining_cmd = 5;
        }

        let mut out = Vec::with_capacity(slice.len());
        let mut leftover = Vec::new();
        let mut pos = 0usize;

        while pos < slice.len() {
            if self.remaining_cmd > 0 {
                let b = slice[pos];
                pos += 1;
                match self.remaining_cmd {
                    5 => self.current_cmd = b,
                    4 => self.remaining_content = (b as usize) << 8,
                    3 => self.remaining_content |= b as usize,
                    2 => self.remaining_padding = (b as usize) << 8,
                    1 => self.remaining_padding |= b as usize,
                    _ => {}
                }
                self.remaining_cmd -= 1;
            } else if self.remaining_content > 0 {
                let take = self.remaining_content.min(slice.len() - pos);
                out.extend_from_slice(&slice[pos..pos + take]);
                pos += take;
                self.remaining_content -= take;
            } else if self.remaining_padding > 0 {
                let take = self.remaining_padding.min(slice.len() - pos);
                pos += take;
                self.remaining_padding -= take;
            }

            if self.remaining_cmd <= 0 && self.remaining_content == 0 && self.remaining_padding == 0
            {
                match self.current_cmd {
                    CMD_PADDING_CONTINUE => {
                        self.remaining_cmd = 5;
                    }
                    CMD_PADDING_END => {
                        self.within_padding = false;
                        self.remaining_cmd = -1;
                        if pos < slice.len() {
                            out.extend_from_slice(&slice[pos..]);
                        }
                        break;
                    }
                    CMD_PADDING_DIRECT => {
                        self.within_padding = false;
                        self.switch_to_direct = true;
                        self.remaining_cmd = -1;
                        if pos < slice.len() {
                            leftover.extend_from_slice(&slice[pos..]);
                        }
                        break;
                    }
                    _ => {
                        self.within_padding = false;
                        self.remaining_cmd = -1;
                        if pos < slice.len() {
                            out.extend_from_slice(&slice[pos..]);
                        }
                        break;
                    }
                }
            }
        }

        (out, leftover)
    }
}

/// Stateful XTLS-Vision padder for downlink (server -> client).
pub struct VisionPadder {
    write_once_uuid: Option<[u8; 16]>,
    pub is_padding: bool,
    pub switch_to_direct_after_write: bool,
}

impl VisionPadder {
    pub fn new(user_uuid: [u8; 16]) -> Self {
        Self {
            write_once_uuid: Some(user_uuid),
            is_padding: true,
            switch_to_direct_after_write: false,
        }
    }

    /// Wrap downlink payload with Vision padding blocks as needed.
    /// When `switch_to_direct_after_write` becomes `true`, caller must write the returned bytes
    /// over outer TLS and then immediately switch outer writer to raw direct TCP mode!
    pub fn pad(&mut self, data: &[u8], filter: &VisionTlsFilter) -> Vec<u8> {
        if !self.is_padding {
            return data.to_vec();
        }

        let is_complete = is_complete_tls_app_records(data);
        let mut out = Vec::with_capacity(data.len() + 1024);

        // Split oversized chunks so each Vision block stays <= 8192 bytes (matching ReshapeMultiBuffer)
        let chunks: Vec<&[u8]> = if data.len() >= MAX_VISION_BLOCK_SIZE - 21 {
            data.chunks(MAX_VISION_BLOCK_SIZE / 2).collect()
        } else {
            vec![data]
        };

        let mut long_padding = filter.is_tls;
        for (i, chunk) in chunks.iter().enumerate() {
            let is_last = i + 1 == chunks.len();
            if filter.is_tls
                && chunk.len() >= 6
                && chunk.starts_with(TLS_APPLICATION_DATA_START)
                && is_complete
            {
                if filter.enable_xtls {
                    self.switch_to_direct_after_write = true;
                }
                let cmd = if is_last {
                    if filter.enable_xtls {
                        CMD_PADDING_DIRECT
                    } else {
                        CMD_PADDING_END
                    }
                } else {
                    CMD_PADDING_CONTINUE
                };
                self.append_padded_block(&mut out, chunk, cmd, true);
                self.is_padding = false;
                long_padding = false;
            } else if !filter.is_tls12_or_above && filter.packets_remaining <= 1 {
                self.is_padding = false;
                self.append_padded_block(&mut out, chunk, CMD_PADDING_END, long_padding);
                // Append any remaining chunks unpadded
                for rem in &chunks[i + 1..] {
                    out.extend_from_slice(rem);
                }
                break;
            } else {
                let cmd = if is_last && !self.is_padding {
                    if filter.enable_xtls {
                        CMD_PADDING_DIRECT
                    } else {
                        CMD_PADDING_END
                    }
                } else {
                    CMD_PADDING_CONTINUE
                };
                self.append_padded_block(&mut out, chunk, cmd, long_padding);
            }
        }

        out
    }

    fn append_padded_block(&mut self, out: &mut Vec<u8>, content: &[u8], cmd: u8, long_padding: bool) {
        let content_len = content.len();
        let mut rng = rand::thread_rng();
        let mut pad_len: usize = if content_len < 900 && long_padding {
            rng.gen_range(0..500) + 900 - content_len
        } else {
            rng.gen_range(0..256)
        };
        let max_pad = MAX_VISION_BLOCK_SIZE.saturating_sub(21 + content_len);
        pad_len = pad_len.min(max_pad);

        if let Some(uuid) = self.write_once_uuid.take() {
            out.extend_from_slice(&uuid);
        }
        out.push(cmd);
        out.extend_from_slice(&(content_len as u16).to_be_bytes());
        out.extend_from_slice(&(pad_len as u16).to_be_bytes());
        out.extend_from_slice(content);
        let start = out.len();
        out.resize(start + pad_len, 0);
        // Zero-filled padding matches Xray `newbuffer.Extend(paddingLen)`
    }
}

/// Check if `b` consists exclusively of one or more complete TLS 1.3 ApplicationData records (`0x17 0x03 0x03`).
pub fn is_complete_tls_app_records(b: &[u8]) -> bool {
    if b.len() < 5 {
        return false;
    }
    let mut i = 0usize;
    while i < b.len() {
        if i + 5 > b.len() {
            return false;
        }
        if b[i] != 0x17 || b[i + 1] != 0x03 || b[i + 2] != 0x03 {
            return false;
        }
        let rec_len = u16::from_be_bytes([b[i + 3], b[i + 4]]) as usize;
        i += 5;
        if i + rec_len > b.len() {
            return false;
        }
        i += rec_len;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vision_pad_unpad_and_direct_switch() {
        let uuid = [0x42u8; 16];
        let mut filter = VisionTlsFilter::default();
        // Simulate TLS 1.3 ServerHello with TLS_AES_128_GCM_SHA256 (0x1301) and supported_versions=0x0304
        let mut sh = vec![0x16, 0x03, 0x03, 0x00, 0x55, 0x02];
        sh.resize(43, 0);
        sh.push(32); // session_id_len
        sh.extend_from_slice(&[0u8; 32]);
        sh.extend_from_slice(&0x1301u16.to_be_bytes()); // cipher
        sh.extend_from_slice(&[0x00, 0x00, 0x06]); // comp + ext len
        sh.extend_from_slice(TLS13_SUPPORTED_VERSIONS);
        filter.filter(&sh);
        assert!(filter.is_tls);
        assert!(filter.enable_xtls);

        let mut padder = VisionPadder::new(uuid);
        let mut app_rec = vec![0x17, 0x03, 0x03, 0x00, 0x05];
        app_rec.extend_from_slice(b"hello");
        let padded = padder.pad(&app_rec, &filter);
        assert!(padder.switch_to_direct_after_write);
        assert!(!padder.is_padding);

        let mut unpadder = VisionUnpadder::new(uuid);
        let (unpadded, leftover) = unpadder.unpad(&padded);
        assert_eq!(unpadded, app_rec);
        assert!(leftover.is_empty());
        assert!(unpadder.switch_to_direct);
    }

    /// A read holding full-size TLS records (16406 B each, more than the default
    /// I/O buffer) still ends padding and switches to direct copy.
    #[test]
    fn full_size_records_switch_to_direct() {
        let uuid = [0x42u8; 16];
        let filter = VisionTlsFilter {
            is_tls: true,
            is_tls12_or_above: true,
            enable_xtls: true,
            ..Default::default()
        };
        let mut read = Vec::new();
        for fill in [0xA1u8, 0xB2, 0xC3] {
            read.extend_from_slice(&[0x17, 0x03, 0x03, 0x40, 0x11]); // 16401 B body
            read.resize(read.len() + 0x4011, fill);
        }
        assert_eq!(read.len(), 3 * 16406);
        assert!(is_complete_tls_app_records(&read));

        let mut padder = VisionPadder::new(uuid);
        let padded = padder.pad(&read, &filter);
        assert!(padder.switch_to_direct_after_write);
        assert!(!padder.is_padding);

        let mut unpadder = VisionUnpadder::new(uuid);
        let (unpadded, leftover) = unpadder.unpad(&padded);
        assert_eq!(unpadded, read);
        assert!(leftover.is_empty());
        assert!(unpadder.switch_to_direct);
    }

    #[test]
    fn vision_unpad_fragmented_initial_uuid_and_header() {
        let uuid = [0x42u8; 16];
        let mut raw = Vec::new();
        raw.extend_from_slice(&uuid);
        raw.push(CMD_PADDING_END);
        raw.extend_from_slice(&5u16.to_be_bytes()); // content = 5
        raw.extend_from_slice(&3u16.to_be_bytes()); // padding = 3
        raw.extend_from_slice(b"hello");
        raw.extend_from_slice(&[0u8; 3]);
        raw.extend_from_slice(b"world");

        // Feed 1 byte at a time to stress-test initial UUID/header fragmentation
        let mut unpadder = VisionUnpadder::new(uuid);
        let mut out = Vec::new();
        for b in &raw {
            let (u, _) = unpadder.unpad(&[*b]);
            out.extend_from_slice(&u);
        }
        assert_eq!(out, b"helloworld");
        assert!(!unpadder.within_padding);

        // Non-matching prefix after partial UUID match must flush buffered prefix intact
        let mut non_padded = VisionUnpadder::new(uuid);
        let (u1, _) = non_padded.unpad(&[0x42, 0x42, 0x42]);
        assert!(u1.is_empty());
        let (u2, _) = non_padded.unpad(b"GET /");
        assert_eq!(u2, &[0x42, 0x42, 0x42, b'G', b'E', b'T', b' ', b'/']);
        assert!(!non_padded.within_padding);
    }
}
