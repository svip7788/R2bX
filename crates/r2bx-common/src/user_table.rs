use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use sha2::{Digest, Sha256};

use crate::addr::Destination;
use crate::auditlog::{self, AuditConn};
use crate::livelog::{self, LiveConn};
use crate::types::{UserInfo, UserTraffic};

/// Which protocol authentication index this node's `UserTable` maintains.
/// Building only the active protocol's index cuts memory & sync CPU by ~65% on 50k+ user panels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthIndexKind {
    All,
    Sha256,
    Uuid16,
    Password,
}

/// Per-UID traffic counters.
///
/// Shared by every `UserSlot` generation of the same UID, so live connections that
/// still hold an older slot (after a limit/UUID change) keep counting into the same
/// place that `take_traffic` drains. Never replace this for an existing UID.
#[derive(Default)]
pub struct TrafficCounter {
    pub up: AtomicU64,
    pub down: AtomicU64,
}

impl TrafficCounter {
    #[inline]
    fn take(&self) -> (u64, u64) {
        (self.up.swap(0, Ordering::Relaxed), self.down.swap(0, Ordering::Relaxed))
    }

    #[inline]
    fn is_zero(&self) -> bool {
        self.up.load(Ordering::Relaxed) == 0 && self.down.load(Ordering::Relaxed) == 0
    }
}

/// Per-user compact record shared via Arc.
/// The data path only executes a single atomic `fetch_add` with zero hash lookups.
pub struct UserSlot {
    pub uid: i64,
    pub uuid: Arc<str>,
    pub speed_limit: u64,
    pub device_limit: usize,
    pub conn_limit: usize,
    pub traffic: Arc<TrafficCounter>,
    /// Set only on a per-connection copy made by [`UserSlot::track_live`] while an
    /// admin watches this user; never on the slots stored in the table.
    pub live: Option<Arc<LiveConn>>,
    /// Set only on a per-connection copy when access audit logging is active for
    /// this node's site; never on the slots stored in the table.
    pub audit: Option<Arc<AuditConn>>,
}

impl UserSlot {
    pub fn new(info: &UserInfo) -> Self {
        Self::with_counter(info, Arc::default())
    }

    fn with_counter(info: &UserInfo, traffic: Arc<TrafficCounter>) -> Self {
        Self {
            uid: info.id,
            uuid: Arc::from(info.uuid.as_str()),
            speed_limit: info.speed_limit,
            device_limit: info.device_limit,
            conn_limit: info.conn_limit,
            traffic,
            live: None,
            audit: None,
        }
    }

    #[inline]
    pub fn add_up(&self, n: u64) {
        self.traffic.up.fetch_add(n, Ordering::Relaxed);
        if let Some(l) = &self.live {
            l.add_up(n);
        }
        if let Some(a) = &self.audit {
            a.add_up(n);
        }
    }

    #[inline]
    pub fn add_down(&self, n: u64) {
        self.traffic.down.fetch_add(n, Ordering::Relaxed);
        if let Some(l) = &self.live {
            l.add_down(n);
        }
        if let Some(a) = &self.audit {
            a.add_down(n);
        }
    }

    /// Per-connection view of this user for the admin live view: when the user is
    /// being watched on `tag`'s panel, a copy (same traffic counter) carrying a
    /// [`LiveConn`]; otherwise `self` unchanged, for the cost of one atomic load.
    /// Call once per proxied stream / UDP session, after authentication.
    #[inline]
    pub fn track_live(self: Arc<Self>, tag: &str) -> Arc<Self> {
        match livelog::track(tag, self.uid) {
            None => self,
            Some(conn) => Arc::new(Self {
                uid: self.uid,
                uuid: self.uuid.clone(),
                speed_limit: self.speed_limit,
                device_limit: self.device_limit,
                conn_limit: self.conn_limit,
                traffic: self.traffic.clone(),
                live: Some(conn),
                audit: self.audit.clone(),
            }),
        }
    }

    /// Per-connection view attaching both `livelog` (if watched) and `auditlog`
    /// (if enabled for `tag`'s site). Zero allocations when neither is active.
    #[inline]
    pub fn track_conn(self: Arc<Self>, tag: &str, client_ip: IpAddr) -> Arc<Self> {
        let live = livelog::track(tag, self.uid);
        let audit = auditlog::track(tag, self.uid, client_ip);
        if live.is_none() && audit.is_none() {
            return self;
        }
        Arc::new(Self {
            uid: self.uid,
            uuid: self.uuid.clone(),
            speed_limit: self.speed_limit,
            device_limit: self.device_limit,
            conn_limit: self.conn_limit,
            traffic: self.traffic.clone(),
            live: live.or_else(|| self.live.clone()),
            audit: audit.or_else(|| self.audit.clone()),
        })
    }

    /// Per-connection view attaching only `auditlog` (used after TCP/UDP split
    /// so UDP sessions use `UdpAuditTracker` instead of an unused `AuditConn`).
    #[inline]
    pub fn track_audit(self: Arc<Self>, tag: &str, client_ip: IpAddr) -> Arc<Self> {
        match auditlog::track(tag, self.uid, client_ip) {
            None => self,
            Some(conn) => Arc::new(Self {
                uid: self.uid,
                uuid: self.uuid.clone(),
                speed_limit: self.speed_limit,
                device_limit: self.device_limit,
                conn_limit: self.conn_limit,
                traffic: self.traffic.clone(),
                live: self.live.clone(),
                audit: Some(conn),
            }),
        }
    }

    /// Record an established TCP connection for access audit logging (no-op if disabled).
    #[inline]
    pub fn audit_open_tcp(
        &self,
        dest: &Destination,
        target_ip: Option<IpAddr>,
        proto: &str,
        is_relay: bool,
    ) {
        if let Some(a) = &self.audit
            && !a.is_open()
        {
            a.open_tcp(dest.host_str(), dest.port, target_ip, proto, is_relay);
        }
    }

    /// Whether this connection is watched and its `open` event not yet emitted.
    #[inline]
    pub fn live_pending(&self) -> bool {
        self.live.as_ref().is_some_and(|l| !l.is_open())
    }

    /// Emit the live-view `open` event for this connection (no-op when unwatched
    /// or already open). The `close` event follows when the connection ends.
    #[inline]
    pub fn live_open(&self, net: &'static str, dest: &Destination, proto: &'static str, out: &'static str) {
        if let Some(l) = &self.live
            && !l.is_open()
        {
            l.open(net, dest.host_str(), dest.port, proto, out);
        }
    }

    #[inline]
    fn same_settings(&self, u: &UserInfo) -> bool {
        self.uuid.as_ref() == u.uuid.as_str()
            && self.speed_limit == u.speed_limit
            && self.device_limit == u.device_limit
            && self.conn_limit == u.conn_limit
    }
}

/// Immutable read-only snapshot swapped atomically on user updates.
#[derive(Default)]
pub struct UserSnapshot {
    pub by_uid: FxHashMap<i64, Arc<UserSlot>>,
    /// AnyTLS authenticates with SHA-256(password).
    pub by_sha256: FxHashMap<[u8; 32], Arc<UserSlot>>,
    /// VLESS authenticates with 16-byte UUID.
    pub by_uuid16: FxHashMap<[u8; 16], Arc<UserSlot>>,
    /// Hysteria2 authenticates with raw UTF-8 password (shares `Arc<str>` with `UserSlot`).
    pub by_password: FxHashMap<Arc<str>, Arc<UserSlot>>,
}

/// Lock-free read, serialized copy-on-write user table for a node.
pub struct UserTable {
    kind: AuthIndexKind,
    snap: ArcSwap<UserSnapshot>,
    /// Serializes writers; also holds counters of UIDs removed from the snapshot
    /// whose traffic has not been reported yet (or whose connections are still
    /// draining). Drained by `take_traffic`, pruned once unreferenced and empty.
    write_mu: Mutex<FxHashMap<i64, Arc<TrafficCounter>>>,
}

impl UserTable {
    pub fn new() -> Self {
        Self::new_for(AuthIndexKind::All)
    }

    pub fn new_for(kind: AuthIndexKind) -> Self {
        Self {
            kind,
            snap: ArcSwap::from_pointee(UserSnapshot::default()),
            write_mu: Mutex::new(FxHashMap::default()),
        }
    }

    #[inline]
    pub fn kind(&self) -> AuthIndexKind {
        self.kind
    }

    #[inline]
    pub fn load(&self) -> arc_swap::Guard<Arc<UserSnapshot>> {
        self.snap.load()
    }

    /// Whether `slot` (obtained at auth time) still matches the live user: the UID
    /// exists and its credential has not changed. Call this *after* registering a
    /// connection with the limiter so a concurrent kick (removal / UUID reset) can
    /// never be missed: either the kick sees the registration, or this sees the change.
    #[inline]
    pub fn is_current(&self, slot: &UserSlot) -> bool {
        self.snap
            .load()
            .by_uid
            .get(&slot.uid)
            .is_some_and(|s| s.uuid == slot.uuid)
    }

    #[inline]
    pub fn get_by_sha256(&self, hash: &[u8; 32]) -> Option<Arc<UserSlot>> {
        self.snap.load().by_sha256.get(hash).cloned()
    }

    #[inline]
    pub fn get_by_uuid16(&self, uuid: &[u8; 16]) -> Option<Arc<UserSlot>> {
        self.snap.load().by_uuid16.get(uuid).cloned()
    }

    #[inline]
    pub fn get_by_password(&self, pw: &str) -> Option<Arc<UserSlot>> {
        self.snap.load().by_password.get(pw).cloned()
    }

    #[inline]
    pub fn get_by_uid(&self, uid: i64) -> Option<Arc<UserSlot>> {
        self.snap.load().by_uid.get(&uid).cloned()
    }

    /// Atomically add/update users. Traffic counters are always preserved per UID.
    /// Returns `(added, rekeyed)` where `rekeyed` are UIDs whose UUID changed:
    /// their live connections were authenticated with the old credential and
    /// should be closed by the caller.
    pub fn upsert_users(&self, users: &[UserInfo]) -> (usize, Vec<i64>) {
        let mut retired = self.write_mu.lock();
        let cur = self.snap.load();
        let mut next = UserSnapshot {
            by_uid: cur.by_uid.clone(),
            by_sha256: cur.by_sha256.clone(),
            by_uuid16: cur.by_uuid16.clone(),
            by_password: cur.by_password.clone(),
        };
        let mut added = 0;
        let mut rekeyed = Vec::new();
        for u in users {
            let slot = match next.by_uid.get(&u.id).cloned() {
                Some(old) if old.same_settings(u) => continue,
                Some(old) => {
                    if old.uuid.as_ref() != u.uuid.as_str() {
                        remove_indexes(self.kind, &mut next, &old);
                        rekeyed.push(u.id);
                    }
                    Arc::new(UserSlot::with_counter(u, old.traffic.clone()))
                }
                None => {
                    added += 1;
                    Arc::new(UserSlot::with_counter(
                        u,
                        retired.remove(&u.id).unwrap_or_default(),
                    ))
                }
            };
            insert_indexes(self.kind, &mut next, slot);
        }
        self.snap.store(Arc::new(next));
        (added, rekeyed)
    }

    /// Atomically replace the entire user set, preserving traffic counters per UID.
    /// Returns UIDs whose live connections must be closed: users that were removed
    /// and users whose UUID changed.
    pub fn replace_users(&self, users: &[UserInfo]) -> Vec<i64> {
        let mut retired = self.write_mu.lock();
        let cur = self.snap.load();
        let n = users.len();
        let cap = |k: AuthIndexKind| if matches!(self.kind, AuthIndexKind::All) || self.kind == k { n } else { 0 };
        let mut next = UserSnapshot {
            by_uid: FxHashMap::with_capacity_and_hasher(n, Default::default()),
            by_sha256: FxHashMap::with_capacity_and_hasher(cap(AuthIndexKind::Sha256), Default::default()),
            by_uuid16: FxHashMap::with_capacity_and_hasher(cap(AuthIndexKind::Uuid16), Default::default()),
            by_password: FxHashMap::with_capacity_and_hasher(cap(AuthIndexKind::Password), Default::default()),
        };
        let mut kick = Vec::new();
        for u in users {
            let slot = match cur.by_uid.get(&u.id) {
                Some(old) if old.same_settings(u) => old.clone(),
                Some(old) => {
                    if old.uuid.as_ref() != u.uuid.as_str() {
                        kick.push(u.id);
                    }
                    Arc::new(UserSlot::with_counter(u, old.traffic.clone()))
                }
                None => Arc::new(UserSlot::with_counter(
                    u,
                    retired.remove(&u.id).unwrap_or_default(),
                )),
            };
            insert_indexes(self.kind, &mut next, slot);
        }
        for (uid, old) in cur.by_uid.iter() {
            if !next.by_uid.contains_key(uid) {
                retired.insert(*uid, old.traffic.clone());
                kick.push(*uid);
            }
        }
        self.snap.store(Arc::new(next));
        kick
    }

    pub fn remove_uids(&self, uids: &[i64]) -> usize {
        if uids.is_empty() {
            return 0;
        }
        let mut retired = self.write_mu.lock();
        let cur = self.snap.load();
        let mut next = UserSnapshot {
            by_uid: cur.by_uid.clone(),
            by_sha256: cur.by_sha256.clone(),
            by_uuid16: cur.by_uuid16.clone(),
            by_password: cur.by_password.clone(),
        };
        let mut removed = 0;
        for uid in uids {
            if let Some(old) = next.by_uid.remove(uid) {
                remove_indexes(self.kind, &mut next, &old);
                retired.insert(*uid, old.traffic.clone());
                removed += 1;
            }
        }
        self.snap.store(Arc::new(next));
        removed
    }

    /// Atomically drain user traffic exceeding `min_bytes`, including traffic of
    /// users removed since the last report.
    /// True if any counter (live or retired) holds traffic not yet handed to a report.
    pub fn has_pending_traffic(&self) -> bool {
        let retired = self.write_mu.lock();
        retired.values().any(|c| !c.is_zero())
            || self.snap.load().by_uid.values().any(|s| !s.traffic.is_zero())
    }

    /// On panel upload failure, pass the returned slice to `restore_traffic`.
    pub fn take_traffic(&self, min_bytes: u64) -> Vec<UserTraffic> {
        // Lock first: writers store the snapshot under this lock, so a UID is never
        // seen both in the snapshot and in `retired` (no duplicate report entries).
        let mut retired = self.write_mu.lock();
        let snap = self.snap.load();
        let mut out = Vec::new();
        let mut push = |uid: i64, c: &TrafficCounter, min: u64| {
            let up = c.up.load(Ordering::Relaxed);
            let down = c.down.load(Ordering::Relaxed);
            if up.saturating_add(down) > min {
                let (up, down) = c.take();
                if up > 0 || down > 0 {
                    out.push(UserTraffic {
                        uid,
                        upload: up,
                        download: down,
                    });
                }
            }
        };
        for slot in snap.by_uid.values() {
            push(slot.uid, &slot.traffic, min_bytes);
        }
        for (uid, c) in retired.iter() {
            // Removed users get no further chance to cross the threshold: flush all.
            push(*uid, c, 0);
        }
        // Drop counters nobody can write to anymore (no live connection holds a slot).
        retired.retain(|_, c| Arc::strong_count(c) > 1 || !c.is_zero());
        out
    }

    /// Peek current traffic counters without clearing (for dynamic speed limit calculation).
    pub fn snapshot_traffic(&self) -> Vec<UserTraffic> {
        let snap = self.snap.load();
        snap.by_uid
            .values()
            .filter_map(|slot| {
                let up = slot.traffic.up.load(Ordering::Relaxed);
                let down = slot.traffic.down.load(Ordering::Relaxed);
                if up > 0 || down > 0 {
                    Some(UserTraffic {
                        uid: slot.uid,
                        upload: up,
                        download: down,
                    })
                } else {
                    None
                }
            })
            .collect()
    }

    /// Restore traffic if reporting to panel failed.
    pub fn restore_traffic(&self, traffic: &[UserTraffic]) {
        let mut retired = self.write_mu.lock();
        let snap = self.snap.load();
        for t in traffic {
            let c = match snap.by_uid.get(&t.uid) {
                Some(slot) => slot.traffic.clone(),
                None => retired.entry(t.uid).or_default().clone(),
            };
            c.up.fetch_add(t.upload, Ordering::Relaxed);
            c.down.fetch_add(t.download, Ordering::Relaxed);
        }
    }

    pub fn len(&self) -> usize {
        self.snap.load().by_uid.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for UserTable {
    fn default() -> Self {
        Self::new()
    }
}

fn insert_indexes(kind: AuthIndexKind, snap: &mut UserSnapshot, slot: Arc<UserSlot>) {
    if matches!(kind, AuthIndexKind::All | AuthIndexKind::Sha256) {
        let sha: [u8; 32] = Sha256::digest(slot.uuid.as_bytes()).into();
        snap.by_sha256.insert(sha, slot.clone());
    }
    if matches!(kind, AuthIndexKind::All | AuthIndexKind::Uuid16)
        && let Ok(parsed) = uuid::Uuid::parse_str(&slot.uuid)
    {
        snap.by_uuid16.insert(*parsed.as_bytes(), slot.clone());
    }
    if matches!(kind, AuthIndexKind::All | AuthIndexKind::Password) {
        snap.by_password.insert(slot.uuid.clone(), slot.clone());
    }
    snap.by_uid.insert(slot.uid, slot);
}

fn remove_indexes(kind: AuthIndexKind, snap: &mut UserSnapshot, old: &UserSlot) {
    if matches!(kind, AuthIndexKind::All | AuthIndexKind::Sha256) {
        let sha: [u8; 32] = Sha256::digest(old.uuid.as_bytes()).into();
        snap.by_sha256.remove(&sha);
    }
    if matches!(kind, AuthIndexKind::All | AuthIndexKind::Uuid16)
        && let Ok(parsed) = uuid::Uuid::parse_str(&old.uuid)
    {
        snap.by_uuid16.remove(parsed.as_bytes());
    }
    if matches!(kind, AuthIndexKind::All | AuthIndexKind::Password) {
        snap.by_password.remove(old.uuid.as_ref());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(id: i64, uuid: &str, speed: u64) -> UserInfo {
        UserInfo {
            id,
            uuid: uuid.to_string(),
            speed_limit: speed,
            device_limit: 0,
            conn_limit: 0,
        }
    }

    const U1: &str = "11111111-1111-1111-1111-111111111111";
    const U2: &str = "22222222-2222-2222-2222-222222222222";

    fn total(t: &[UserTraffic], uid: i64) -> (u64, u64) {
        t.iter()
            .filter(|x| x.uid == uid)
            .fold((0, 0), |a, x| (a.0 + x.upload, a.1 + x.download))
    }

    #[test]
    fn live_slot_keeps_counting_after_limit_change() {
        let t = UserTable::new();
        t.replace_users(&[user(1, U1, 0)]);
        let held = t.get_by_uid(1).unwrap(); // a live connection's slot

        assert!(t.replace_users(&[user(1, U1, 1000)]).is_empty());
        let (added, rekeyed) = t.upsert_users(&[user(1, U1, 2000)]);
        assert_eq!((added, rekeyed.len()), (0, 0));

        held.add_up(10);
        held.add_down(20);
        assert_eq!(total(&t.take_traffic(0), 1), (10, 20));
        assert_eq!(t.get_by_uid(1).unwrap().speed_limit, 2000);
    }

    #[test]
    fn uuid_change_keeps_traffic_and_reports_kick() {
        let t = UserTable::new();
        t.replace_users(&[user(1, U1, 0)]);
        let held = t.get_by_uid(1).unwrap();
        held.add_up(5);

        assert_eq!(t.replace_users(&[user(1, U2, 0)]), vec![1]);
        assert!(t.get_by_password(U1).is_none());
        assert!(t.get_by_password(U2).is_some());
        held.add_up(5);
        assert_eq!(total(&t.take_traffic(0), 1), (10, 0));
    }

    #[test]
    fn is_current_tracks_removal_and_uuid_reset() {
        let t = UserTable::new();
        t.replace_users(&[user(1, U1, 0)]);
        let held = t.get_by_uid(1).unwrap();
        assert!(t.is_current(&held));
        t.replace_users(&[user(1, U1, 500)]); // limit change keeps credential valid
        assert!(t.is_current(&held));
        t.replace_users(&[user(1, U2, 500)]);
        assert!(!t.is_current(&held));
        assert!(t.is_current(&t.get_by_uid(1).unwrap()));
        t.remove_uids(&[1]);
        assert!(!t.is_current(&held));
    }

    #[test]
    fn removed_user_traffic_is_reported_then_pruned() {
        let t = UserTable::new();
        t.replace_users(&[user(1, U1, 0), user(2, U2, 0)]);
        let held = t.get_by_uid(2).unwrap();
        held.add_down(7);

        assert_eq!(t.replace_users(&[user(1, U1, 0)]), vec![2]);
        held.add_down(3); // still draining after removal
        assert_eq!(total(&t.take_traffic(1_000_000), 2), (0, 10));

        // Restore after a failed report goes back to the retired counter.
        t.restore_traffic(&[UserTraffic { uid: 2, upload: 0, download: 10 }]);
        drop(held);
        assert_eq!(total(&t.take_traffic(0), 2), (0, 10));
        assert!(t.write_mu.lock().is_empty());

        t.remove_uids(&[1]);
        assert_eq!(t.write_mu.lock().len(), 1);
        t.take_traffic(0);
        assert!(t.write_mu.lock().is_empty());
    }
}
