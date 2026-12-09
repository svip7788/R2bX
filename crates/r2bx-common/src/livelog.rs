//! Admin "live connections" (实时连接): while an admin watches one user, record that
//! user's connections (target, bytes, duration) and push them to the panel in
//! one batch per second over the machine WebSocket. Nothing is written to disk.
//!
//! Mirrors V2bX-pro `common/livelog`: same event JSON, same batch shape
//! (`{"sid","events","dropped"}`), same limits. With nobody watching the hot path
//! is a single atomic load ([`enabled`]).
//!
//! A connection is tracked per accepted stream/session with [`track`], which
//! returns a [`LiveConn`]; the inbound calls [`LiveConn::open`] once the target
//! is known and the `close` event is emitted when the `LiveConn` is dropped
//! (only if it was opened).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use serde_json::Value;

pub const EVENT_NAME: &str = "machine.live.event";
pub const FLUSH_INTERVAL: Duration = Duration::from_secs(1);
pub const MAX_BATCH: usize = 300;
/// Events buffered per session before new ones are dropped (and counted).
pub const MAX_BUFFERED: usize = MAX_BATCH * 3;
pub const MIN_TTL: Duration = Duration::from_secs(30);
pub const MAX_TTL: Duration = Duration::from_secs(600);

pub const KIND_OPEN: &str = "open";
pub const KIND_CLOSE: &str = "close";

/// Sends one event to the panel that asked for the session (`event`, `data`).
pub type SendFn = Arc<dyn Fn(&str, Value) + Send + Sync>;

/// One connection event, field-for-field the Go `livelog.Event` JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Event {
    pub id: u64,
    /// `open` / `close`
    pub k: &'static str,
    /// Unix ms.
    pub t: i64,
    pub node: i64,
    pub net: &'static str,
    pub host: String,
    pub port: u16,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub proto: &'static str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub out: &'static str,
    #[serde(skip_serializing_if = "is_zero")]
    pub up: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub down: u64,
    /// Duration in ms (close only).
    #[serde(skip_serializing_if = "is_zero")]
    pub dur: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

#[derive(Default)]
struct Buffer {
    events: Vec<Event>,
    dropped: u64,
}

struct Session {
    sid: String,
    /// Node-tag prefix (`[api_host]-`) of the panel that opened the session: one
    /// process can serve several panels, each only sees its own nodes.
    prefix: String,
    uid: i64,
    send: SendFn,
    expires: Mutex<Instant>,
    buf: Mutex<Buffer>,
}

impl Session {
    fn push(&self, ev: &Event) {
        let mut b = self.buf.lock();
        if b.events.len() < MAX_BUFFERED {
            b.events.push(ev.clone());
        } else {
            b.dropped += 1;
        }
    }

    /// Send up to [`MAX_BATCH`] buffered events (the rest wait for the next tick).
    fn flush(&self) {
        let (events, dropped) = {
            let mut b = self.buf.lock();
            if b.events.is_empty() && b.dropped == 0 {
                return;
            }
            let n = b.events.len().min(MAX_BATCH);
            let events: Vec<Event> = b.events.drain(..n).collect();
            (events, std::mem::take(&mut b.dropped))
        };
        (self.send)(EVENT_NAME, batch_payload(&self.sid, &events, dropped));
    }
}

/// The `machine.live.event` data object (Go: `{"sid", "events", "dropped"}`).
pub fn batch_payload(sid: &str, events: &[Event], dropped: u64) -> Value {
    serde_json::json!({ "sid": sid, "events": events, "dropped": dropped })
}

#[derive(Default)]
struct Sessions {
    map: HashMap<String, Arc<Session>>,
    /// A flush loop is running for this registry (guarded by the same lock as
    /// `map`, so a session added while the loop is exiting starts a new one).
    looping: bool,
}

/// Registry of watch sessions. The process uses one global instance; tests make
/// their own.
pub struct LiveLog {
    active: AtomicUsize,
    sessions: RwLock<Sessions>,
}

static NEXT_ID: AtomicU64 = AtomicU64::new(0);
static GLOBAL: LazyLock<LiveLog> = LazyLock::new(LiveLog::new);

impl Default for LiveLog {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveLog {
    pub fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            sessions: RwLock::new(Sessions::default()),
        }
    }

    #[inline]
    pub fn enabled(&self) -> bool {
        self.active.load(Ordering::Relaxed) > 0
    }

    /// Start or renew session `sid`. Returns true when the caller must start the
    /// flush loop (none is running).
    pub fn watch(&self, sid: &str, prefix: &str, uid: i64, ttl: Duration, send: SendFn) -> bool {
        if sid.is_empty() || uid <= 0 {
            return false;
        }
        let ttl = ttl.clamp(MIN_TTL, MAX_TTL);
        let mut g = self.sessions.write();
        let s = g
            .map
            .entry(sid.to_string())
            .or_insert_with(|| {
                Arc::new(Session {
                    sid: sid.to_string(),
                    prefix: prefix.to_string(),
                    uid,
                    send,
                    expires: Mutex::new(Instant::now()),
                    buf: Mutex::default(),
                })
            })
            .clone();
        *s.expires.lock() = Instant::now() + ttl;
        self.active.store(g.map.len(), Ordering::Relaxed);
        !std::mem::replace(&mut g.looping, true)
    }

    pub fn stop(&self, sid: &str) {
        let mut g = self.sessions.write();
        g.map.remove(sid);
        self.active.store(g.map.len(), Ordering::Relaxed);
    }

    /// One flush-loop step: drop expired sessions, then send each session's batch.
    /// Returns false (and marks the loop stopped) once no session is left.
    pub fn tick(&self, now: Instant) -> bool {
        let list: Vec<Arc<Session>> = {
            let mut g = self.sessions.write();
            g.map.retain(|_, s| now <= *s.expires.lock());
            self.active.store(g.map.len(), Ordering::Relaxed);
            if g.map.is_empty() {
                g.looping = false;
                return false;
            }
            g.map.values().cloned().collect()
        };
        for s in list {
            s.flush();
        }
        true
    }

    /// Per-connection tracker for `uid` on node `tag`, or `None` (one atomic load)
    /// when nobody watches this user on this node's panel.
    #[inline]
    pub fn track(&self, tag: &str, uid: i64) -> Option<Arc<LiveConn>> {
        if !self.enabled() || uid <= 0 {
            return None;
        }
        self.track_slow(tag, uid)
    }

    #[cold]
    fn track_slow(&self, tag: &str, uid: i64) -> Option<Arc<LiveConn>> {
        let sessions: Vec<Arc<Session>> = self
            .sessions
            .read()
            .map
            .values()
            .filter(|s| s.uid == uid && tag.starts_with(s.prefix.as_str()))
            .cloned()
            .collect();
        if sessions.is_empty() {
            return None;
        }
        Some(Arc::new(LiveConn {
            sessions,
            node: node_id(tag),
            opened: OnceLock::new(),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
        }))
    }
}

/// One watched connection. Byte counts accumulate from creation; `open` emits the
/// open event once, and dropping an opened `LiveConn` emits its close event.
pub struct LiveConn {
    sessions: Vec<Arc<Session>>,
    node: i64,
    opened: OnceLock<(Event, Instant)>,
    up: AtomicU64,
    down: AtomicU64,
}

impl LiveConn {
    #[inline]
    pub fn add_up(&self, n: u64) {
        self.up.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    pub fn add_down(&self, n: u64) {
        self.down.fetch_add(n, Ordering::Relaxed);
    }

    pub fn is_open(&self) -> bool {
        self.opened.get().is_some()
    }

    /// Record the connection's target and emit `open`. Only the first call counts.
    pub fn open(
        &self,
        net: &'static str,
        host: String,
        port: u16,
        proto: &'static str,
        out: &'static str,
    ) {
        if self.opened.get().is_some() {
            return;
        }
        let ev = Event {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed) + 1,
            k: KIND_OPEN,
            t: unix_ms(),
            node: self.node,
            net,
            host,
            port,
            proto,
            out,
            up: 0,
            down: 0,
            dur: 0,
        };
        if self.opened.set((ev.clone(), Instant::now())).is_ok() {
            self.emit(&ev);
        }
    }

    fn emit(&self, ev: &Event) {
        for s in &self.sessions {
            s.push(ev);
        }
    }
}

impl Drop for LiveConn {
    fn drop(&mut self) {
        let Some((open, start)) = self.opened.get() else {
            return;
        };
        let mut ev = open.clone();
        ev.k = KIND_CLOSE;
        ev.t = unix_ms();
        ev.up = self.up.load(Ordering::Relaxed);
        ev.down = self.down.load(Ordering::Relaxed);
        ev.dur = start.elapsed().as_millis() as u64;
        self.emit(&ev);
    }
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Node id from a `[host]-type:id` node tag (0 if there is none).
pub fn node_id(tag: &str) -> i64 {
    tag.rsplit_once(':')
        .and_then(|(_, id)| id.parse().ok())
        .unwrap_or(0)
}

/// Prefix shared by the tags of every node of the panel at `api_host`.
pub fn tag_prefix(api_host: &str) -> String {
    format!("[{}]-", api_host.trim_end_matches('/'))
}

// ---- process-wide registry -------------------------------------------------

#[inline]
pub fn enabled() -> bool {
    GLOBAL.enabled()
}

/// Per-connection tracker for `uid` on node `tag` (see [`LiveLog::track`]).
#[inline]
pub fn track(tag: &str, uid: i64) -> Option<Arc<LiveConn>> {
    GLOBAL.track(tag, uid)
}

/// Start or renew a watch session; starts the 1 s flush loop when needed.
pub fn watch(sid: &str, prefix: &str, uid: i64, ttl: Duration, send: SendFn) {
    if !GLOBAL.watch(sid, prefix, uid, ttl, send) {
        return;
    }
    match tokio::runtime::Handle::try_current() {
        Ok(rt) => {
            rt.spawn(async {
                let mut iv = tokio::time::interval(FLUSH_INTERVAL);
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                iv.tick().await;
                loop {
                    iv.tick().await;
                    if !GLOBAL.tick(Instant::now()) {
                        break;
                    }
                }
            });
        }
        Err(_) => GLOBAL.sessions.write().looping = false,
    }
}

pub fn stop(sid: &str) {
    GLOBAL.stop(sid);
}

#[cfg(test)]
mod tests {
    use super::*;

    type Sent = Arc<Mutex<Vec<(String, Value)>>>;

    fn sink() -> (SendFn, Sent) {
        let sent: Sent = Arc::default();
        let s = sent.clone();
        (
            Arc::new(move |ev: &str, data: Value| s.lock().push((ev.to_string(), data))),
            sent,
        )
    }

    const TAG_A: &str = "[https://a.example]-vless:7";
    const TAG_B: &str = "[https://b.example]-vless:9";

    fn events(v: &Value) -> &Vec<Value> {
        v["events"].as_array().unwrap()
    }

    #[test]
    fn idle_hot_path_tracks_nothing() {
        let l = LiveLog::new();
        assert!(!l.enabled());
        assert!(l.track(TAG_A, 1).is_none());
    }

    #[test]
    fn node_id_and_prefix() {
        assert_eq!(node_id(TAG_A), 7);
        assert_eq!(node_id("[https://h:8443]-anytls:12"), 12);
        assert_eq!(node_id("nope"), 0);
        assert_eq!(tag_prefix("https://a.example/"), "[https://a.example]-");
        assert!(TAG_A.starts_with(&tag_prefix("https://a.example")));
    }

    #[test]
    fn only_watched_uid_on_its_panel_is_reported() {
        let l = LiveLog::new();
        let (send, sent) = sink();
        assert!(l.watch("s1", &tag_prefix("https://a.example"), 5, MIN_TTL, send));
        assert!(l.enabled());
        assert!(l.track(TAG_A, 6).is_none(), "other user");
        assert!(l.track(TAG_B, 5).is_none(), "node of another panel");
        let c = l.track(TAG_A, 5).expect("watched");
        c.add_up(10); // bytes before open still count
        c.open("tcp", "example.com".into(), 443, "tls", "direct");
        c.add_up(90);
        c.add_down(1000);
        drop(c);
        assert!(l.tick(Instant::now()));
        let sent = sent.lock();
        assert_eq!(sent.len(), 1);
        let (name, data) = &sent[0];
        assert_eq!(name, EVENT_NAME);
        assert_eq!(data["sid"], "s1");
        assert_eq!(data["dropped"], 0);
        let ev = events(data);
        assert_eq!(ev.len(), 2);
        let open = ev[0].as_object().unwrap();
        assert_eq!(open["k"], "open");
        assert_eq!(open["node"], 7);
        assert_eq!(open["net"], "tcp");
        assert_eq!(open["host"], "example.com");
        assert_eq!(open["port"], 443);
        assert_eq!(open["proto"], "tls");
        assert_eq!(open["out"], "direct");
        assert!(open["t"].as_i64().unwrap() > 0);
        for k in ["up", "down", "dur"] {
            assert!(!open.contains_key(k), "open event has no {k}");
        }
        let close = ev[1].as_object().unwrap();
        assert_eq!(close["k"], "close");
        assert_eq!(close["id"], open["id"], "close reuses the open id");
        assert_eq!(close["up"], 100);
        assert_eq!(close["down"], 1000);
    }

    #[test]
    fn empty_optional_fields_are_omitted() {
        let ev = Event {
            id: 1,
            k: KIND_CLOSE,
            t: 2,
            node: 3,
            net: "udp",
            host: "1.1.1.1".into(),
            port: 53,
            proto: "",
            out: "",
            up: 0,
            down: 4,
            dur: 0,
        };
        assert_eq!(
            serde_json::to_string(&ev).unwrap(),
            r#"{"id":1,"k":"close","t":2,"node":3,"net":"udp","host":"1.1.1.1","port":53,"down":4}"#
        );
        assert_eq!(
            batch_payload("x", &[], 2).to_string(),
            r#"{"dropped":2,"events":[],"sid":"x"}"#
        );
    }

    #[test]
    fn unopened_conn_emits_nothing() {
        let l = LiveLog::new();
        let (send, sent) = sink();
        l.watch("s", &tag_prefix("https://a.example"), 5, MIN_TTL, send);
        let c = l.track(TAG_A, 5).unwrap();
        c.add_up(5);
        drop(c); // e.g. blocked before dialing
        l.tick(Instant::now());
        assert!(sent.lock().is_empty(), "nothing buffered, nothing sent");
    }

    #[test]
    fn batches_are_capped_and_overflow_is_counted() {
        let l = LiveLog::new();
        let (send, sent) = sink();
        l.watch("s", &tag_prefix("https://a.example"), 5, MIN_TTL, send);
        let total = MAX_BUFFERED + 7;
        let conns: Vec<_> = (0..total)
            .map(|i| {
                let c = l.track(TAG_A, 5).unwrap();
                c.open("udp", format!("10.0.0.{}", i % 250), 53, "", "");
                c
            })
            .collect();
        l.tick(Instant::now());
        l.tick(Instant::now());
        l.tick(Instant::now());
        l.tick(Instant::now());
        let sent = sent.lock();
        let sizes: Vec<usize> = sent.iter().map(|(_, d)| events(d).len()).collect();
        assert_eq!(sizes, vec![MAX_BATCH, MAX_BATCH, MAX_BATCH]);
        assert_eq!(sent[0].1["dropped"], 7);
        assert_eq!(sent[1].1["dropped"], 0);
        // Ids are unique and in order across batches.
        let ids: Vec<u64> = sent
            .iter()
            .flat_map(|(_, d)| events(d).iter().map(|e| e["id"].as_u64().unwrap()))
            .collect();
        assert!(ids.windows(2).all(|w| w[0] < w[1]));
        drop(conns);
    }

    #[test]
    fn renew_expire_and_stop() {
        let l = LiveLog::new();
        let (send, _) = sink();
        let prefix = tag_prefix("https://a.example");
        assert!(
            l.watch("s", &prefix, 5, Duration::from_secs(1), send.clone()),
            "first watch starts the loop"
        );
        assert!(
            !l.watch("s2", &prefix, 5, MIN_TTL, send.clone()),
            "loop already running"
        );
        let now = Instant::now();
        // ttl is clamped to >= 30 s
        assert!(l.tick(now + Duration::from_secs(20)));
        assert!(l.track(TAG_A, 5).is_some());
        l.stop("s2");
        // Renew "s" right before it would expire.
        l.watch("s", &prefix, 5, Duration::from_secs(60), send.clone());
        assert!(
            l.tick(Instant::now() + Duration::from_secs(45)),
            "renewed session alive"
        );
        assert!(
            !l.tick(Instant::now() + MAX_TTL + Duration::from_secs(1)),
            "expired: loop stops"
        );
        assert!(!l.enabled());
        assert!(l.track(TAG_A, 5).is_none());
        // After the loop stopped, the next watch must start it again.
        assert!(l.watch("s3", &prefix, 5, Duration::from_secs(3600), send.clone()));
        // ttl is clamped to <= 10 min
        assert!(!l.tick(Instant::now() + MAX_TTL + Duration::from_secs(1)));
        // Bad requests are ignored.
        assert!(!l.watch("", &prefix, 5, MIN_TTL, send.clone()));
        assert!(!l.watch("x", &prefix, 0, MIN_TTL, send));
        assert!(!l.enabled());
    }

    #[test]
    fn stop_discards_the_session() {
        let l = LiveLog::new();
        let (send, sent) = sink();
        l.watch("s", &tag_prefix("https://a.example"), 5, MIN_TTL, send);
        let c = l.track(TAG_A, 5).unwrap();
        c.open("tcp", "h".into(), 1, "", "");
        l.stop("s");
        drop(c);
        assert!(!l.enabled());
        assert!(!l.tick(Instant::now()));
        assert!(sent.lock().is_empty());
    }

    #[test]
    fn two_watchers_both_receive() {
        let l = LiveLog::new();
        let (s1, sent1) = sink();
        let (s2, sent2) = sink();
        let prefix = tag_prefix("https://a.example");
        l.watch("a", &prefix, 5, MIN_TTL, s1);
        l.watch("b", &prefix, 5, MIN_TTL, s2);
        l.track(TAG_A, 5)
            .unwrap()
            .open("tcp", "h".into(), 1, "", "");
        l.tick(Instant::now());
        assert_eq!(events(&sent1.lock()[0].1).len(), 2);
        assert_eq!(sent2.lock()[0].1["sid"], "b");
    }
}
