//! Atomic local NVMe ring WAL for ClickHouse outage tolerance.
//!
//! Failed ClickHouse batches (already encoded as Zstd-compressed `RowBinary`) are
//! written atomically (`*.tmp` -> rename to `{unix_ms:016}_{seq:08}.wal.zst`).
//! When total WAL size exceeds `max_bytes`, oldest segments are evicted first so
//! disk space stays strictly bounded.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use parking_lot::Mutex;
use r2bx_common::audit_proto::now_unix_ms;
use tracing::warn;

pub struct DiskWal {
    dir: PathBuf,
    max_bytes: u64,
    seq: AtomicU64,
    mu: Mutex<()>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WalStats {
    pub segments: u64,
    pub bytes: u64,
}

impl DiskWal {
    pub fn open(dir: impl AsRef<Path>, max_bytes: u64) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).with_context(|| format!("create WAL dir {}", dir.display()))?;
        // Clean up any stale `.tmp` files from an abrupt crash.
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("tmp") {
                    let _ = fs::remove_file(&p);
                }
            }
        }
        Ok(Self {
            dir,
            max_bytes: max_bytes.max(1024 * 1024),
            seq: AtomicU64::new(0),
            mu: Mutex::new(()),
        })
    }

    /// Persist one compressed batch atomically. Returns `(evicted_segments, current_stats)`.
    pub fn append(&self, zstd_rowbinary: &[u8]) -> Result<(u64, WalStats)> {
        let _g = self.mu.lock();
        let ts = now_unix_ms().max(0) as u64;
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let final_path = self.dir.join(format!("{ts:016}_{seq:08}.wal.zst"));
        let tmp_path = self.dir.join(format!("{ts:016}_{seq:08}.wal.tmp"));

        fs::write(&tmp_path, zstd_rowbinary)
            .with_context(|| format!("write WAL temp {}", tmp_path.display()))?;
        fs::rename(&tmp_path, &final_path)
            .with_context(|| format!("rename WAL segment {}", final_path.display()))?;

        let evicted = self.enforce_cap_locked();
        let stats = self.stats_locked();
        Ok((evicted, stats))
    }

    /// Return the oldest WAL segment path (if any) without removing it.
    pub fn peek_oldest(&self) -> Option<PathBuf> {
        let _g = self.mu.lock();
        self.sorted_segments_locked().into_iter().next().map(|(p, _)| p)
    }

    pub fn remove(&self, path: &Path) -> WalStats {
        let _g = self.mu.lock();
        let _ = fs::remove_file(path);
        self.stats_locked()
    }

    pub fn stats(&self) -> WalStats {
        let _g = self.mu.lock();
        self.stats_locked()
    }

    fn sorted_segments_locked(&self) -> Vec<(PathBuf, u64)> {
        let Ok(rd) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut items: Vec<(PathBuf, u64)> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                let name = p.file_name()?.to_str()?;
                if !name.ends_with(".wal.zst") {
                    return None;
                }
                let len = e.metadata().ok()?.len();
                Some((p, len))
            })
            .collect();
        items.sort_by(|a, b| a.0.cmp(&b.0));
        items
    }

    fn enforce_cap_locked(&self) -> u64 {
        let items = self.sorted_segments_locked();
        let mut total: u64 = items.iter().map(|(_, s)| *s).sum();
        let mut evicted = 0u64;
        for (path, size) in items {
            if total <= self.max_bytes {
                break;
            }
            if fs::remove_file(&path).is_ok() {
                total = total.saturating_sub(size);
                evicted += 1;
                warn!(path = %path.display(), "WAL cap reached; evicted oldest segment");
            }
        }
        evicted
    }

    fn stats_locked(&self) -> WalStats {
        let items = self.sorted_segments_locked();
        WalStats {
            segments: items.len() as u64,
            bytes: items.iter().map(|(_, s)| *s).sum(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_orders_oldest_first_and_enforces_cap() {
        let dir = std::env::temp_dir().join(format!("r2bx-wal-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal = DiskWal::open(&dir, 1024 * 1024).unwrap();

        let (ev0, st0) = wal.append(&vec![1u8; 600_000]).unwrap();
        assert_eq!((ev0, st0.segments), (0, 1));
        let (ev1, st1) = wal.append(&vec![2u8; 600_000]).unwrap();
        // Total 1.2MB > 1MB cap -> oldest evicted
        assert_eq!(ev1, 1);
        assert_eq!(st1.segments, 1);

        let oldest = wal.peek_oldest().unwrap();
        assert_eq!(fs::read(&oldest).unwrap()[0], 2);
        let st2 = wal.remove(&oldest);
        assert_eq!(st2.segments, 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
