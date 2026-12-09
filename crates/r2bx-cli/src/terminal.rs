//! Panel web terminal (`machine.term.*`), same protocol as V2bX-pro
//! `machine/terminal.go`: the panel relays the browser's keystrokes over the
//! machine WebSocket and we run a login shell in a PTY.
//!
//! Panel → node: `machine.term.open {sid, cols, rows}`, `machine.term.input {sid,
//! data}` (plain text), `machine.term.resize {sid, cols, rows}`,
//! `machine.term.close {sid}`. Node → panel: `machine.term.output {sid, data}`
//! (base64 of up to 32 KiB) and, once per session, `machine.term.exit {sid,
//! reason}`.

use r2bx_panel::ws::{WSEvent, WSHandle};
use serde_json::json;

/// Reasons sent with `machine.term.exit`.
pub const REASON_LIMIT: &str = "终端会话数已达上限";
pub const REASON_IDLE: &str = "空闲超过 30 分钟，已自动断开";
pub const REASON_SHUTDOWN: &str = "R2bX 正在退出";
#[cfg(not(unix))]
const REASON_UNSUPPORTED: &str = "R2bX 暂不支持网页终端";

fn is_term_event(name: &str) -> bool {
    matches!(
        name,
        "machine.term.open" | "machine.term.input" | "machine.term.resize" | "machine.term.close"
    )
}

#[cfg(unix)]
pub use imp::Terminals;

/// Non-unix builds have no PTY: tell the panel so instead of leaving the admin
/// on a blank terminal.
#[cfg(not(unix))]
pub struct Terminals;

#[cfg(not(unix))]
impl Terminals {
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self)
    }

    pub fn handle(&self, ws: &WSHandle, evt: &WSEvent) -> bool {
        if !is_term_event(&evt.event) {
            return false;
        }
        if evt.event == "machine.term.open" {
            if let Some(sid) = evt.data.get("sid").and_then(|v| v.as_str()) {
                ws.send_event(
                    "machine.term.exit",
                    &json!({ "sid": sid, "reason": REASON_UNSUPPORTED }),
                );
            }
        }
        true
    }

    pub async fn close_all(&self, _reason: &str) {}
}

#[cfg(unix)]
mod imp {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use base64::Engine as _;
    use parking_lot::Mutex;
    use r2bx_common::cancel::Cancel;
    use serde::Deserialize;
    use tokio::io::unix::AsyncFd;
    use tokio::sync::mpsc;
    use tracing::{info, warn};

    use super::*;

    const MAX_SESSIONS: usize = 4;
    const IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
    const REAP_INTERVAL: Duration = Duration::from_secs(60);
    const READ_BUF: usize = 32 * 1024;
    const DEFAULT_COLS: u16 = 120;
    const DEFAULT_ROWS: u16 = 32;
    /// After the shell exits, how long to keep reading output still in the PTY.
    const DRAIN_AFTER_EXIT: Duration = Duration::from_millis(200);

    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct TermMsg {
        sid: String,
        data: String,
        cols: u16,
        rows: u16,
    }

    struct Session {
        id: String,
        ws: WSHandle,
        master: Arc<AsyncFd<OwnedFd>>,
        input: mpsc::UnboundedSender<Vec<u8>>,
        /// Last input, ms since `Terminals::epoch`.
        last: AtomicU64,
        /// Set by the first `finish`: the exit event is sent exactly once.
        done: AtomicBool,
        /// Tells the session task to kill and reap the shell.
        kill: Cancel,
    }

    struct Inner {
        sessions: Mutex<HashMap<String, Arc<Session>>>,
        /// Sessions being started (counted against the limit).
        starting: Mutex<usize>,
        /// Program and arguments of the shell; `None` = pick the login shell.
        shell: Option<Vec<OsString>>,
        epoch: Instant,
        closed: Cancel,
    }

    pub struct Terminals {
        inner: Arc<Inner>,
    }

    impl Terminals {
        pub fn new() -> Arc<Self> {
            Self::build(None)
        }

        /// Run `argv` instead of the login shell (tests).
        #[cfg(test)]
        fn with_shell(argv: &[&str]) -> Arc<Self> {
            Self::build(Some(argv.iter().map(OsString::from).collect()))
        }

        fn build(shell: Option<Vec<OsString>>) -> Arc<Self> {
            let inner = Arc::new(Inner {
                sessions: Mutex::default(),
                starting: Mutex::new(0),
                shell,
                epoch: Instant::now(),
                closed: Cancel::new(),
            });
            let weak = Arc::downgrade(&inner);
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(REAP_INTERVAL);
                tick.tick().await;
                loop {
                    let Some(inner) = weak.upgrade() else { return };
                    tokio::select! {
                        _ = inner.closed.cancelled() => return,
                        _ = tick.tick() => {}
                    }
                    inner.reap_idle(IDLE_TIMEOUT);
                }
            });
            Arc::new(Self { inner })
        }

        /// Handle a `machine.term.*` event from `ws`. Called from the socket's read
        /// loop: never blocks. Returns false for other events.
        pub fn handle(&self, ws: &WSHandle, evt: &WSEvent) -> bool {
            if !is_term_event(&evt.event) {
                return false;
            }
            let Ok(msg) = serde_json::from_value::<TermMsg>(evt.data.clone()) else {
                return true;
            };
            if msg.sid.is_empty() {
                return true;
            }
            let inner = &self.inner;
            match evt.event.as_str() {
                "machine.term.open" => {
                    let inner = inner.clone();
                    let ws = ws.clone();
                    tokio::spawn(async move { inner.open(ws, msg).await });
                }
                "machine.term.input" => {
                    if let Some(s) = inner.get(&msg.sid) {
                        s.last.store(inner.now_ms(), Ordering::Relaxed);
                        let _ = s.input.send(msg.data.into_bytes());
                    }
                }
                "machine.term.resize" => {
                    if msg.cols > 0
                        && msg.rows > 0
                        && let Some(s) = inner.get(&msg.sid)
                    {
                        let _ = set_winsize(s.master.as_raw_fd(), msg.cols, msg.rows);
                    }
                }
                _ => {
                    if let Some(s) = inner.get(&msg.sid) {
                        inner.finish(&s, "");
                    }
                }
            }
            true
        }

        /// End every session with `reason` (process shutdown) and stop the reaper.
        /// The shells are killed and reaped by their session tasks.
        pub async fn close_all(&self, reason: &str) {
            self.inner.closed.cancel();
            let list: Vec<_> = self.inner.sessions.lock().values().cloned().collect();
            for s in list {
                self.inner.finish(&s, reason);
            }
        }

        #[cfg(test)]
        fn count(&self) -> usize {
            self.inner.sessions.lock().len()
        }
    }

    impl Drop for Terminals {
        fn drop(&mut self) {
            self.inner.closed.cancel();
        }
    }

    impl Inner {
        fn now_ms(&self) -> u64 {
            self.epoch.elapsed().as_millis() as u64
        }

        fn get(&self, sid: &str) -> Option<Arc<Session>> {
            self.sessions.lock().get(sid).cloned()
        }

        /// First call wins: unregister, send `exit`, and have the task kill the shell.
        fn finish(&self, s: &Session, reason: &str) {
            if s.done.swap(true, Ordering::AcqRel) {
                return;
            }
            {
                let mut map = self.sessions.lock();
                if map
                    .get(&s.id)
                    .is_some_and(|cur| std::ptr::eq(cur.as_ref(), s))
                {
                    map.remove(&s.id);
                }
            }
            s.kill.cancel();
            s.ws.send_event(
                "machine.term.exit",
                &json!({ "sid": s.id, "reason": reason }),
            );
            info!(sid = %s.id, reason, "Terminal session closed");
        }

        fn reap_idle(&self, idle: Duration) {
            let now = self.now_ms();
            let idle_ms = idle.as_millis() as u64;
            let list: Vec<_> = self
                .sessions
                .lock()
                .values()
                .filter(|s| now.saturating_sub(s.last.load(Ordering::Relaxed)) >= idle_ms)
                .cloned()
                .collect();
            for s in list {
                self.finish(&s, REASON_IDLE);
            }
        }

        async fn open(self: Arc<Self>, ws: WSHandle, msg: TermMsg) {
            let exit = |reason: String| {
                ws.send_event(
                    "machine.term.exit",
                    &json!({ "sid": msg.sid, "reason": reason }),
                );
            };
            // Reserve a slot first so concurrent opens can't overshoot the limit.
            {
                let map = self.sessions.lock();
                if map.contains_key(&msg.sid) {
                    return;
                }
                let mut starting = self.starting.lock();
                if map.len() + *starting >= MAX_SESSIONS {
                    drop(starting);
                    drop(map);
                    exit(REASON_LIMIT.to_string());
                    return;
                }
                *starting += 1;
            }
            let (cols, rows) = if msg.cols == 0 || msg.rows == 0 {
                (DEFAULT_COLS, DEFAULT_ROWS)
            } else {
                (msg.cols, msg.rows)
            };
            let argv = self.shell.clone().unwrap_or_else(login_shell);
            let started = spawn_pty(&argv, cols, rows);
            let (mut child, master) = match started {
                Ok(v) => v,
                Err(e) => {
                    *self.starting.lock() -= 1;
                    warn!(sid = %msg.sid, "Terminal start failed: {e}");
                    exit(format!("启动终端失败: {e}"));
                    return;
                }
            };
            let master = Arc::new(master);
            let (input_tx, input_rx) = mpsc::unbounded_channel();
            let s = Arc::new(Session {
                id: msg.sid.clone(),
                ws: ws.clone(),
                master: master.clone(),
                input: input_tx,
                last: AtomicU64::new(self.now_ms()),
                done: AtomicBool::new(false),
                kill: Cancel::new(),
            });
            let duplicate = {
                let mut map = self.sessions.lock();
                *self.starting.lock() -= 1;
                if map.contains_key(&s.id) {
                    true
                } else {
                    map.insert(s.id.clone(), s.clone());
                    false
                }
            };
            if duplicate {
                // A concurrent open of the same sid won; this shell is not wanted.
                let _ = child.start_kill();
                let _ = child.wait().await;
                return;
            }
            info!(sid = %s.id, "Terminal session opened");
            if self.closed.is_cancelled() {
                // Shutdown raced with this open.
                self.finish(&s, REASON_SHUTDOWN);
            }

            let writer = tokio::spawn(write_input(master.clone(), input_rx));
            self.pump(&s, &mut child).await;
            writer.abort();
            let _ = child.start_kill();
            let _ = child.wait().await;
            self.finish(&s, "");
        }

        /// Forward PTY output until the shell is gone or the session is ended.
        async fn pump(&self, s: &Session, child: &mut tokio::process::Child) {
            let mut buf = vec![0u8; READ_BUF];
            let mut exited = false;
            loop {
                let ready = if exited {
                    match tokio::time::timeout(DRAIN_AFTER_EXIT, s.master.readable()).await {
                        Ok(r) => r,
                        Err(_) => return,
                    }
                } else {
                    tokio::select! {
                        _ = s.kill.cancelled() => return,
                        _ = child.wait() => {
                            exited = true;
                            continue;
                        }
                        r = s.master.readable() => r,
                    }
                };
                let Ok(mut guard) = ready else { return };
                match guard.try_io(|fd| read_fd(fd.as_raw_fd(), &mut buf)) {
                    Ok(Ok(0)) | Ok(Err(_)) => return, // EOF / EIO: no slave left
                    Ok(Ok(n)) => {
                        let data = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
                        let ev = json!({ "sid": s.id, "data": data });
                        tokio::select! {
                            _ = s.kill.cancelled() => return,
                            _ = s.ws.send_event_wait("machine.term.output", &ev) => {}
                        }
                    }
                    Err(_would_block) => continue,
                }
            }
        }
    }

    async fn write_input(master: Arc<AsyncFd<OwnedFd>>, mut rx: mpsc::UnboundedReceiver<Vec<u8>>) {
        while let Some(data) = rx.recv().await {
            let mut off = 0;
            while off < data.len() {
                let Ok(mut guard) = master.writable().await else {
                    return;
                };
                match guard.try_io(|fd| write_fd(fd.as_raw_fd(), &data[off..])) {
                    Ok(Ok(n)) => off += n,
                    Ok(Err(_)) => return,
                    Err(_would_block) => continue,
                }
            }
        }
    }

    fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn write_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn winsize(cols: u16, rows: u16) -> libc::winsize {
        libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }

    fn set_winsize(fd: RawFd, cols: u16, rows: u16) -> io::Result<()> {
        let ws = winsize(cols, rows);
        if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ as _, &ws) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn set_cloexec(fd: RawFd) -> io::Result<()> {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn set_nonblocking(fd: RawFd) -> io::Result<()> {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Start `argv` on a new PTY as session leader with the PTY as controlling
    /// terminal. Returns the child and the (non-blocking) master side.
    fn spawn_pty(
        argv: &[OsString],
        cols: u16,
        rows: u16,
    ) -> io::Result<(tokio::process::Child, AsyncFd<OwnedFd>)> {
        let (program, args) = argv
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty shell command"))?;
        let mut master_fd: libc::c_int = -1;
        let mut slave_fd: libc::c_int = -1;
        let mut ws = winsize(cols, rows);
        // musl and glibc both provide openpty(3).
        let rc = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut ws,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let master = unsafe { OwnedFd::from_raw_fd(master_fd) };
        let slave = unsafe { OwnedFd::from_raw_fd(slave_fd) };
        // Other children R2bX spawns must not inherit either side.
        set_cloexec(master.as_raw_fd())?;
        set_cloexec(slave.as_raw_fd())?;

        let home = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "/root".into());
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(args)
            .current_dir(&home)
            .env("TERM", "xterm-256color")
            .env("HOME", &home)
            .env("LANG", "C.UTF-8")
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave))
            // Backstop: a session task dropped without reaching its teardown
            // (runtime shutdown) still kills and reaps the shell.
            .kill_on_drop(true);
        unsafe {
            cmd.pre_exec(|| {
                // New session, and fd 0 (the PTY slave) becomes its controlling tty.
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn()?;
        // `cmd` (holding the slave copies) is dropped here: the parent keeps only
        // the master, so the master reads EOF/EIO once the shell side is gone.
        drop(cmd);
        set_nonblocking(master.as_raw_fd())?;
        // SAFETY: `master` is an open fd owned by the `AsyncFd` from here on and
        // is neither closed nor replaced while registered.
        let master = unsafe { AsyncFd::register(master) }?;
        Ok((child, master))
    }

    fn find_in_path(name: &str) -> Option<PathBuf> {
        let path = std::env::var_os("PATH").unwrap_or_else(|| {
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()
        });
        std::env::split_paths(&path)
            .map(|d| d.join(name))
            .find(|p| is_executable(p))
    }

    fn is_executable(p: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }

    /// `bash -l` (else `/bin/sh -l`). On systemd hosts it runs in its own scope
    /// via `systemd-run --scope`: otherwise the shell lives in R2bX.service's
    /// cgroup, shows up in `systemctl status`, and restarting R2bX from the
    /// terminal would kill the terminal along with whatever it started.
    fn login_shell() -> Vec<OsString> {
        let shell: OsString = find_in_path("bash")
            .map(Into::into)
            .unwrap_or_else(|| "/bin/sh".into());
        match find_in_path("systemd-run") {
            Some(run) if Path::new("/run/systemd/system").exists() => vec![
                run.into(),
                "--scope".into(),
                "--quiet".into(),
                shell,
                "-l".into(),
            ],
            _ => vec![shell, "-l".into()],
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use serde_json::Value;

        fn ev(name: &str, data: Value) -> WSEvent {
            WSEvent {
                event: name.to_string(),
                data,
                timestamp: None,
            }
        }

        async fn next(rx: &mut mpsc::Receiver<String>) -> (String, Value) {
            let text = tokio::time::timeout(Duration::from_secs(10), rx.recv())
                .await
                .expect("timed out waiting for an event")
                .expect("channel closed");
            let v: Value = serde_json::from_str(&text).unwrap();
            (v["event"].as_str().unwrap().to_string(), v["data"].clone())
        }

        /// Read events until the decoded output contains `needle`, or `exit`.
        async fn output_until(rx: &mut mpsc::Receiver<String>, sid: &str, needle: &str) -> String {
            let mut out = String::new();
            loop {
                let (name, data) = next(rx).await;
                assert_eq!(data["sid"], sid);
                match name.as_str() {
                    "machine.term.output" => {
                        let raw = base64::engine::general_purpose::STANDARD
                            .decode(data["data"].as_str().unwrap())
                            .unwrap();
                        out.push_str(&String::from_utf8_lossy(&raw));
                        if out.contains(needle) {
                            return out;
                        }
                    }
                    "machine.term.exit" => panic!("exited early ({data}); output: {out:?}"),
                    other => panic!("unexpected {other}"),
                }
            }
        }

        async fn wait_exit(rx: &mut mpsc::Receiver<String>, sid: &str) -> String {
            loop {
                let (name, data) = next(rx).await;
                if name == "machine.term.exit" && data["sid"] == sid {
                    return data["reason"].as_str().unwrap().to_string();
                }
            }
        }

        #[tokio::test]
        async fn shell_roundtrip_resize_and_close() {
            let terms = Terminals::with_shell(&["/bin/sh"]);
            let (ws, mut rx) = WSHandle::detached(1024);
            assert!(!terms.handle(&ws, &ev("machine.command", json!({}))));
            assert!(terms.handle(
                &ws,
                &ev(
                    "machine.term.open",
                    json!({"sid": "t1", "cols": 0, "rows": 0})
                )
            ));
            // Wait until it is registered.
            for _ in 0..200 {
                if terms.count() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(terms.count(), 1);
            // Default size, then a resize.
            terms.handle(
                &ws,
                &ev(
                    "machine.term.input",
                    json!({"sid": "t1", "data": "stty size\n"}),
                ),
            );
            output_until(&mut rx, "t1", "32 120").await;
            terms.handle(
                &ws,
                &ev(
                    "machine.term.resize",
                    json!({"sid": "t1", "cols": 90, "rows": 40}),
                ),
            );
            terms.handle(
                &ws,
                &ev(
                    "machine.term.input",
                    json!({"sid": "t1", "data": "stty size; echo h''i\n"}),
                ),
            );
            let out = output_until(&mut rx, "t1", "hi").await;
            assert!(out.contains("40 90"), "{out:?}");
            terms.handle(
                &ws,
                &ev(
                    "machine.term.input",
                    json!({"sid": "t1", "data": "echo PID=$$=E''ND\n"}),
                ),
            );
            let out = output_until(&mut rx, "t1", "=END").await;
            let pid: libc::pid_t = out
                .rsplit("PID=")
                .next()
                .and_then(|r| r.split("=END").next())
                .and_then(|p| p.parse().ok())
                .unwrap_or_else(|| panic!("no pid in {out:?}"));
            // A second open of the same sid is ignored.
            terms.handle(&ws, &ev("machine.term.open", json!({"sid": "t1"})));
            terms.handle(&ws, &ev("machine.term.close", json!({"sid": "t1"})));
            assert_eq!(wait_exit(&mut rx, "t1").await, "");
            assert_eq!(terms.count(), 0);
            // The shell is killed and reaped: no process (not even a zombie) left.
            let mut gone = false;
            for _ in 0..200 {
                if unsafe { libc::kill(pid, 0) } != 0 {
                    gone = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(gone, "shell {pid} still exists");
            // Exactly one exit.
            tokio::time::sleep(Duration::from_millis(300)).await;
            while let Ok(text) = rx.try_recv() {
                assert!(!text.contains("machine.term.exit"), "second exit: {text}");
            }
        }

        #[tokio::test]
        async fn shell_exit_ends_session() {
            let terms = Terminals::with_shell(&["/bin/sh"]);
            let (ws, mut rx) = WSHandle::detached(1024);
            terms.handle(
                &ws,
                &ev(
                    "machine.term.open",
                    json!({"sid": "t2", "cols": 80, "rows": 24}),
                ),
            );
            for _ in 0..200 {
                if terms.count() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            terms.handle(
                &ws,
                &ev(
                    "machine.term.input",
                    json!({"sid": "t2", "data": "echo by''e; exit\n"}),
                ),
            );
            assert_eq!(wait_exit(&mut rx, "t2").await, "");
            assert_eq!(terms.count(), 0);
        }

        #[tokio::test]
        async fn session_cap_idle_reap_and_shutdown() {
            let terms = Terminals::with_shell(&["/bin/sh"]);
            let (ws, mut rx) = WSHandle::detached(1024);
            for i in 0..MAX_SESSIONS {
                terms.handle(
                    &ws,
                    &ev("machine.term.open", json!({"sid": format!("s{i}")})),
                );
            }
            for _ in 0..300 {
                if terms.count() == MAX_SESSIONS {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(terms.count(), MAX_SESSIONS);
            terms.handle(&ws, &ev("machine.term.open", json!({"sid": "extra"})));
            assert_eq!(wait_exit(&mut rx, "extra").await, REASON_LIMIT);
            assert_eq!(terms.count(), MAX_SESSIONS);

            // Idle reaping (the ticker uses 30 min; drive it directly).
            terms.inner.reap_idle(Duration::ZERO);
            let mut exits = HashMap::new();
            while exits.len() < MAX_SESSIONS {
                let (name, data) = next(&mut rx).await;
                if name == "machine.term.exit" {
                    let sid = data["sid"].as_str().unwrap().to_string();
                    assert!(
                        exits.insert(sid, data["reason"].clone()).is_none(),
                        "one exit per session"
                    );
                }
            }
            for i in 0..MAX_SESSIONS {
                assert_eq!(exits[&format!("s{i}")], REASON_IDLE);
            }
            assert_eq!(terms.count(), 0);

            terms.handle(&ws, &ev("machine.term.open", json!({"sid": "last"})));
            for _ in 0..200 {
                if terms.count() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            terms.close_all(REASON_SHUTDOWN).await;
            assert_eq!(wait_exit(&mut rx, "last").await, REASON_SHUTDOWN);
        }

        #[tokio::test]
        async fn failed_start_is_reported() {
            let terms = Terminals::with_shell(&["/nonexistent/shell"]);
            let (ws, mut rx) = WSHandle::detached(16);
            terms.handle(&ws, &ev("machine.term.open", json!({"sid": "bad"})));
            let reason = wait_exit(&mut rx, "bad").await;
            assert!(reason.starts_with("启动终端失败: "), "{reason}");
            assert_eq!(terms.count(), 0);
        }
    }
}
