use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tracing::{info, warn};
use url::Url;

use r2bx_common::types::{de_null_default, UserInfo};

const WS_READ_TIMEOUT: Duration = Duration::from_secs(90);
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Deserialize)]
pub struct HandshakeResponse {
    pub websocket: WebsocketInfo,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebsocketInfo {
    #[serde(default, deserialize_with = "de_null_default")]
    pub enabled: bool,
    #[serde(default, deserialize_with = "de_null_default")]
    pub ws_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WSEvent {
    pub event: String,
    #[serde(default)]
    pub data: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WSUsersData {
    /// Required: a `sync.users` event without the list must fail to decode
    /// rather than replace the node's users with an empty set.
    pub users: Vec<UserInfo>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WSUserDeltaData {
    #[serde(default, deserialize_with = "de_null_default")]
    pub action: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub users: Vec<UserInfo>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WSSpeedLimitItem {
    pub id: i64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub limit_speed: u64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub limit_time: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WSSpeedLimitData {
    #[serde(default, deserialize_with = "de_null_default")]
    pub users: Vec<WSSpeedLimitItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WSSpeedShareItem {
    pub id: i64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub divisor: u64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub ttl: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WSSpeedShareData {
    #[serde(default, deserialize_with = "de_null_default")]
    pub users: Vec<WSSpeedShareItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WSDevicesData {
    // Missing users is a broken frame, not a request to erase every device.
    pub users: FxHashMap<i64, Vec<String>>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub excess: FxHashMap<i64, Vec<String>>,
    /// Device merge prefix; 0 when an older panel does not send it.
    #[serde(default, deserialize_with = "de_null_default")]
    pub device_ipv4_prefix: u8,
    pub rev: Option<String>,
}

fn valid_devices(devices: &FxHashMap<i64, Vec<String>>) -> bool {
    devices.iter().all(|(&uid, ips)| uid > 0 && ips.iter().all(|ip| !ip.trim().is_empty()))
}

impl WSDevicesData {
    pub fn decode(data: Value) -> Option<Self> {
        // Old panels can omit excess and the prefix. A versioned baseline must
        // be complete before the node can accept patches against it.
        let versioned = data.get("rev").is_some();
        if !data.is_object()
            || data.get("base_rev").is_some()
            || data.get("removed").is_some()
            || (versioned && !data.get("excess").is_some_and(Value::is_object))
        {
            return None;
        }
        let d: Self = serde_json::from_value(data).ok()?;
        if d.device_ipv4_prefix > 32
            || (versioned && (d.rev.as_deref()?.trim().is_empty() || d.device_ipv4_prefix < 8))
            || !valid_devices(&d.users)
            || !valid_devices(&d.excess)
        {
            return None;
        }
        Some(d)
    }
}

#[derive(Debug, Deserialize)]
pub struct WSDevicesDeltaData {
    pub base_rev: String,
    pub rev: String,
    pub users: FxHashMap<i64, Vec<String>>,
    pub removed: Vec<i64>,
    pub excess: FxHashMap<i64, Vec<String>>,
    pub device_ipv4_prefix: u8,
}

impl WSDevicesDeltaData {
    pub fn decode(data: Value) -> Option<Self> {
        if !data.is_object() {
            return None;
        }
        let d: Self = serde_json::from_value(data).ok()?;
        if d.base_rev.trim().is_empty()
            || d.rev.trim().is_empty()
            || d.rev == d.base_rev
            || !(8..=32).contains(&d.device_ipv4_prefix)
            || !valid_devices(&d.users)
            || !valid_devices(&d.excess)
            || d.removed.iter().any(|&uid| uid <= 0 || d.users.contains_key(&uid))
        {
            return None;
        }
        Some(d)
    }
}

#[derive(Clone)]
pub struct WSHandle {
    connected: Arc<AtomicBool>,
    is_machine: bool,
    out_tx: mpsc::Sender<String>,
    shutdown: Arc<r2bx_common::cancel::Cancel>,
    overflow: Arc<AtomicU64>,
    secure: bool,
}

impl WSHandle {
    /// Whether the channel is TLS (`wss`). Commands arriving over a plaintext
    /// socket can be forged by anyone on the path.
    pub fn is_secure(&self) -> bool {
        self.secure
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    /// Number of inbound events dropped because the consumer fell behind.
    /// While the socket is up nothing else repairs a lost `sync.user.delta`
    /// (HTTP user polling is skipped), so consumers must do a full resync
    /// whenever this value changes.
    pub fn overflow_count(&self) -> u64 {
        self.overflow.load(Ordering::Relaxed)
    }

    fn encode<T: Serialize>(event: &str, data: &T) -> Option<String> {
        let msg = WSEvent {
            event: event.to_string(),
            data: serde_json::to_value(data).ok()?,
            timestamp: None,
        };
        serde_json::to_string(&msg).ok()
    }

    /// Queue an event; dropped when the send queue is full.
    pub fn send_event<T: Serialize>(&self, event: &str, data: &T) {
        if let Some(text) = Self::encode(event, data) {
            let _ = self.out_tx.try_send(text);
        }
    }

    /// Queue an event, waiting (bounded) for room in the send queue instead of
    /// dropping it: for streams that must stay intact and can be paused at the
    /// source (terminal output). Dropped while the socket is down, like V2bX.
    pub async fn send_event_wait<T: Serialize>(&self, event: &str, data: &T) {
        if !self.is_connected() {
            return;
        }
        if let Some(text) = Self::encode(event, data) {
            let _ = tokio::time::timeout(WS_WRITE_TIMEOUT, self.out_tx.send(text)).await;
        }
    }

    /// A handle not attached to any socket: whatever is sent on it arrives, as
    /// JSON text, on the returned receiver. For tests of event producers.
    pub fn detached(capacity: usize) -> (Self, mpsc::Receiver<String>) {
        let (out_tx, out_rx) = mpsc::channel(capacity);
        let handle = Self {
            connected: Arc::new(AtomicBool::new(true)),
            is_machine: true,
            out_tx,
            shutdown: Arc::new(r2bx_common::cancel::Cancel::new()),
            overflow: Arc::new(AtomicU64::new(0)),
            secure: true,
        };
        (handle, out_rx)
    }

    /// Request a replacement baseline on the socket carrying the node's data.
    pub fn request_devices(&self, node_id: i64) -> bool {
        let data = if self.is_machine {
            serde_json::json!({"node_id": node_id})
        } else {
            serde_json::json!({})
        };
        self.is_connected()
            && Self::encode("request.devices", &data)
                .is_some_and(|text| self.out_tx.try_send(text).is_ok())
    }

    /// Report online devices using exact Xboard-pro `report.devices` schema.
    pub fn send_device_report(&self, node_id: i64, devices: &HashMap<i64, Vec<String>>) {
        if self.is_machine {
            let payload = serde_json::json!({
                "node_id": node_id,
                "devices": devices,
            });
            self.send_event("report.devices", &payload);
        } else {
            self.send_event("report.devices", devices);
        }
    }

    pub fn close(&self) {
        self.shutdown.cancel();
    }
}

/// Handles an event straight from the socket's read loop, before it is queued for
/// the consumer; returns true when it consumed the event. It must not block. The
/// handle is the socket the event arrived on, for replies.
pub type DirectHandler = Arc<dyn Fn(&WSHandle, &WSEvent) -> bool + Send + Sync>;

/// Connect to Xboard-pro WebSocket (either machine-level with `caps=multi` or node-level),
/// automatically reconnecting with jittered exponential backoff on disconnects.
pub fn spawn_ws_client(
    ws_url: String,
    token: String,
    machine_id: i64,
    node_id: i64,
) -> (WSHandle, mpsc::Receiver<WSEvent>) {
    spawn_ws_client_with(ws_url, token, machine_id, node_id, None)
}

/// [`spawn_ws_client`] with a [`DirectHandler`] for latency-sensitive events
/// (web terminal keystrokes) that must not wait behind the consumer's queue.
pub fn spawn_ws_client_with(
    ws_url: String,
    token: String,
    machine_id: i64,
    node_id: i64,
    direct: Option<DirectHandler>,
) -> (WSHandle, mpsc::Receiver<WSEvent>) {
    let connected = Arc::new(AtomicBool::new(false));
    let (out_tx, mut out_rx) = mpsc::channel::<String>(256);
    let (evt_tx, evt_rx) = mpsc::channel::<WSEvent>(512);
    let shutdown = Arc::new(r2bx_common::cancel::Cancel::new());
    let overflow = Arc::new(AtomicU64::new(0));

    let handle = WSHandle {
        connected: connected.clone(),
        is_machine: machine_id > 0,
        out_tx,
        shutdown: shutdown.clone(),
        overflow: overflow.clone(),
        secure: {
            let u = ws_url.trim_start().to_ascii_lowercase();
            u.starts_with("wss://") || u.starts_with("https://")
        },
    };
    let push_evt = move |evt: WSEvent| {
        if let Err(mpsc::error::TrySendError::Full(_)) = evt_tx.try_send(evt) {
            overflow.fetch_add(1, Ordering::Relaxed);
        }
    };
    let direct = direct.map(|d| (d, handle.clone()));

    tokio::spawn(async move {
        let mut backoff = Duration::from_secs(2);
        let mut ever_connected = false;
        loop {
            let mut up_since: Option<tokio::time::Instant> = None;
            match build_ws_request(&ws_url, &token, machine_id, node_id) {
                Ok(req) => match tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio_tungstenite::connect_async(req),
                )
                .await
                {
                    Ok(Ok((ws_stream, _))) => {
                        connected.store(true, Ordering::Relaxed);
                        up_since = Some(tokio::time::Instant::now());
                        info!(machine_id, node_id, "panel WebSocket connected");
                        if ever_connected {
                            push_evt(WSEvent {
                                event: "sync.config".to_string(),
                                data: Value::Null,
                                timestamp: None,
                            });
                        }
                        ever_connected = true;
                        let (mut sink, mut stream) = ws_stream.split();
                        // Armed once and pushed back only when something is
                        // *received*. Wrapping each `stream.next()` in a fresh
                        // timeout restarted the clock on every outbound message
                        // (status/device reports), so a half-open socket was
                        // never detected while we kept sending.
                        let read_deadline = tokio::time::sleep(WS_READ_TIMEOUT);
                        tokio::pin!(read_deadline);

                        loop {
                            tokio::select! {
                                _ = shutdown.cancelled() => {
                                    // Flush what was queued before the close (e.g. the
                                    // final `machine.term.exit` of each terminal).
                                    while let Ok(text) = out_rx.try_recv() {
                                        if !ws_send(&mut sink, Message::Text(text.into())).await {
                                            break;
                                        }
                                    }
                                    let _ = tokio::time::timeout(WS_WRITE_TIMEOUT, sink.close()).await;
                                    connected.store(false, Ordering::Relaxed);
                                    return;
                                }
                                Some(text) = out_rx.recv() => {
                                    if !ws_send(&mut sink, Message::Text(text.into())).await {
                                        break;
                                    }
                                }
                                _ = &mut read_deadline => {
                                    warn!("panel WS read timeout (half-open), reconnecting");
                                    break;
                                }
                                next = stream.next() => {
                                    read_deadline
                                        .as_mut()
                                        .reset(tokio::time::Instant::now() + WS_READ_TIMEOUT);
                                    match next.map(Ok::<_, ()>).transpose() {
                                        Ok(Some(Ok(Message::Text(txt)))) => {
                                            if let Ok(evt) = serde_json::from_str::<WSEvent>(&txt) {
                                                match evt.event.as_str() {
                                                    "ping" => {
                                                        if !ws_send(&mut sink, Message::Text(r#"{"event":"pong"}"#.into())).await {
                                                            break;
                                                        }
                                                    }
                                                    "auth.success" => {
                                                        info!(machine_id, node_id, "panel WS auth success");
                                                    }
                                                    "error" => {
                                                        warn!(machine_id, node_id, data = %evt.data, "panel WS error event");
                                                    }
                                                    _ => {
                                                        let consumed = direct
                                                            .as_ref()
                                                            .is_some_and(|(d, h)| d(h, &evt));
                                                        if !consumed {
                                                            push_evt(evt);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        Ok(Some(Ok(Message::Ping(p)))) => {
                                            if !ws_send(&mut sink, Message::Pong(p)).await {
                                                break;
                                            }
                                        }
                                        Ok(Some(Ok(Message::Pong(_)))) => {}
                                        Ok(Some(Ok(Message::Close(_)))) | Ok(None) => break,
                                        Ok(Some(Err(e))) => {
                                            warn!("panel WS read error: {e}");
                                            break;
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        connected.store(false, Ordering::Relaxed);
                    }
                    Ok(Err(e)) => {
                        warn!("panel WS dial failed: {e}");
                    }
                    Err(_) => {
                        warn!("panel WS dial timeout");
                    }
                },
                Err(e) => {
                    warn!("invalid panel WS url: {e}");
                }
            }

            // Back off from scratch only after a connection that actually held. If the
            // panel accepts and then drops us (bad auth, overload), resetting on every
            // accept meant a reconnect every 2-4 s forever, each one triggering a full
            // config + user resync on every node.
            if up_since.is_some_and(|t| t.elapsed() >= Duration::from_secs(30)) {
                backoff = Duration::from_secs(2);
            }
            // Add jitter (1x..2x backoff) to avoid thundering herd on panel restarts.
            let jitter_ms = rand::random::<u64>() % (backoff.as_millis() as u64).max(1);
            let wait = backoff + Duration::from_millis(jitter_ms);
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(wait) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(60));
        }
    });

    (handle, evt_rx)
}

/// Bounded write: with a dead peer and a full send buffer an unbounded
/// `send` parks this loop (no reads, no timeout) while `connected` stays true,
/// and the node silently stops receiving user updates.
async fn ws_send<S>(sink: &mut S, msg: Message) -> bool
where
    S: futures_util::Sink<Message> + Unpin,
{
    matches!(
        tokio::time::timeout(WS_WRITE_TIMEOUT, sink.send(msg)).await,
        Ok(Ok(()))
    )
}

fn build_ws_request(
    ws_url: &str,
    token: &str,
    machine_id: i64,
    node_id: i64,
) -> Result<tokio_tungstenite::tungstenite::http::Request<()>> {
    let mut u = Url::parse(ws_url).context("parse ws url")?;
    match u.scheme() {
        "https" => {
            let _ = u.set_scheme("wss");
        }
        "http" => {
            let _ = u.set_scheme("ws");
        }
        _ => {}
    }
    {
        let mut pairs = u.query_pairs_mut();
        pairs.append_pair("token", token);
        if machine_id > 0 {
            pairs.append_pair("machine_id", &machine_id.to_string());
            pairs.append_pair("caps", "multi,devices_delta_v1");
            // Lets the panel refuse another core (a leftover V2bX) that connects
            // with the same machine credentials.
            pairs.append_pair("core", "r2bx");
        } else {
            pairs.append_pair("node_id", &node_id.to_string());
            pairs.append_pair("caps", "devices_delta_v1");
        }
    }
    let mut req = u.as_str().into_client_request()?;
    req.headers_mut()
        .insert("User-Agent", HeaderValue::from_static(crate::USER_AGENT));
    Ok(req)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_auth_reports_core() {
        let req = build_ws_request("https://panel.example/ws", "tok", 7, 0).unwrap();
        let q = req.uri().query().unwrap();
        assert!(req.uri().scheme_str() == Some("wss"));
        assert!(q.contains("machine_id=7") && q.contains("caps=multi") && q.contains("core=r2bx"), "{q}");
        let caps = |query: &str| {
            url::form_urlencoded::parse(query.as_bytes())
                .find(|(key, _)| key == "caps")
                .unwrap().1.into_owned()
        };
        assert_eq!(caps(q), "multi,devices_delta_v1");
        let node = build_ws_request("https://panel.example/ws", "tok", 0, 3).unwrap();
        assert!(!node.uri().query().unwrap().contains("core="));
        assert_eq!(caps(node.uri().query().unwrap()), "devices_delta_v1");
    }

    #[test]
    fn device_request_and_report_use_the_right_socket_shape() {
        use serde_json::json;
        let (mut h, mut rx) = WSHandle::detached(2);
        let devices = HashMap::from([(1, vec!["192.0.2.1".to_owned()])]);
        for machine in [true, false] {
            h.is_machine = machine;
            assert!(h.request_devices(4));
            h.send_device_report(4, &devices);
            assert!(!h.request_devices(4), "queue full");
            let req: Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
            let report: Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
            assert_eq!(req["event"], "request.devices");
            assert_eq!(report["event"], "report.devices");
            if machine {
                assert_eq!(req["data"], json!({"node_id":4}));
                assert_eq!(report["data"], json!({"node_id":4, "devices":devices}));
            } else {
                assert_eq!(req["data"], json!({}));
                assert_eq!(report["data"], json!(devices));
            }
        }
        h.connected.store(false, Ordering::Relaxed);
        assert!(!h.request_devices(4));
    }

    #[tokio::test]
    async fn machine_reconnect_resets_before_next_frame_and_reuses_device_handle() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/ws", listener.local_addr().unwrap());
        let (handle, mut rx) = spawn_ws_client(url, "test".into(), 7, 0);
        let ws = handle.clone();
        let roundtrip = async {
            for attempt in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut peer = tokio_tungstenite::accept_async(tcp).await.unwrap();
                peer.send(Message::Text(r#"{"event":"sync.devices","data":{}}"#.into()))
                    .await.unwrap();
                if attempt == 1 {
                    let reset = rx.recv().await.unwrap();
                    assert_eq!(reset.event, "sync.config");
                    assert!(reset.data.is_null());
                }
                assert_eq!(rx.recv().await.unwrap().event, "sync.devices");
                assert!(ws.request_devices(42));
                let msg = peer.next().await.unwrap().unwrap();
                let req: WSEvent = serde_json::from_str(msg.to_text().unwrap()).unwrap();
                assert_eq!(req.event, "request.devices");
                assert_eq!(req.data["node_id"], 42);
                peer.close(None).await.unwrap();
            }
        };
        tokio::time::timeout(Duration::from_secs(12), roundtrip).await.unwrap();
        handle.close();
    }

    #[test]
    fn device_decoders_distinguish_empty_legacy_and_broken_frames() {
        use serde_json::json;
        let legacy = WSDevicesData::decode(json!({"users":{}})).unwrap();
        assert!(legacy.rev.is_none() && legacy.excess.is_empty());
        let full = json!({"users":{}, "rev":"1", "excess":{}, "device_ipv4_prefix":32});
        assert!(WSDevicesData::decode(full.clone()).is_some());
        for key in ["users", "excess", "device_ipv4_prefix"] {
            let mut broken = full.clone();
            broken.as_object_mut().unwrap().remove(key);
            assert!(WSDevicesData::decode(broken).is_none());
        }
        for rev in [Value::Null, json!(" "), json!(5)] {
            let mut broken = full.clone();
            broken["rev"] = rev;
            assert!(WSDevicesData::decode(broken).is_none());
        }
        for (key, bad) in [
            ("base_rev", json!("b")), ("removed", json!([])),
            ("device_ipv4_prefix", json!(7)), ("device_ipv4_prefix", json!(33)),
            ("users", json!({"1":[""]})), ("excess", json!({"1":[" "]})),
        ] {
            let mut broken = full.clone();
            broken[key] = bad;
            assert!(WSDevicesData::decode(broken).is_none(), "{key}");
        }
        let delta = json!({
            "users":{"1":["192.0.2.1"]}, "removed":[2], "excess":{},
            "device_ipv4_prefix":32, "base_rev":"1", "rev":"2"
        });
        assert!(WSDevicesDeltaData::decode(delta.clone()).is_some());
        for key in delta.as_object().unwrap().keys() {
            let mut broken = delta.clone();
            broken.as_object_mut().unwrap().remove(key);
            assert!(WSDevicesDeltaData::decode(broken).is_none());
        }
        for (key, bad) in [
            ("removed", json!([1])), ("removed", json!(["2"])), ("removed", json!([-1])),
            ("users", json!({"bad":[]})), ("excess", json!([])), ("device_ipv4_prefix", json!(33)),
            ("device_ipv4_prefix", json!(7)), ("users", json!({"1":[""]})),
            ("excess", json!({"1":[" "]})),
            ("rev", json!("")), ("base_rev", json!(" ")),
        ] {
            let mut broken = delta.clone();
            broken[key] = bad;
            assert!(WSDevicesDeltaData::decode(broken).is_none(), "{key}");
        }
    }
}
