use std::cell::RefCell;
use std::ops::{Deref, DerefMut};
use std::sync::LazyLock;

use parking_lot::Mutex;

/// Default I/O copy chunk size (16 KiB matches TLS record max payload nicely).
pub const DEFAULT_BUF_SIZE: usize = 16 * 1024;
/// Maximum number of buffers cached per worker thread to keep idle RSS tiny.
const MAX_LOCAL_POOL: usize = 16;
/// Global overflow pool so cross-thread producer→consumer pipelines (e.g. AnyTLS
/// session reader → stream uplink) reuse buffers without hitting the heap
/// allocator or bloating mimalloc cross-thread free lists. Bounded to 128 KiB.
const MAX_SHARED_POOL: usize = 8;
/// Chunk size for raw TCP-to-TCP copying and bulk frames, where no single TLS
/// record bounds a chunk: a quarter of the syscalls per byte of the default size.
pub const LARGE_BUF_SIZE: usize = 64 * 1024;
const MAX_LOCAL_LARGE_POOL: usize = 4;
/// Global overflow pool for 64 KiB buffers (bounded to 512 KiB across the process).
const MAX_SHARED_LARGE_POOL: usize = 8;

thread_local! {
    static LOCAL_POOL: RefCell<Vec<Box<[u8]>>> = const { RefCell::new(Vec::new()) };
    static LOCAL_LARGE_POOL: RefCell<Vec<Box<[u8]>>> = const { RefCell::new(Vec::new()) };
}

static SHARED_POOL: LazyLock<Mutex<Vec<Box<[u8]>>>> = LazyLock::new(|| Mutex::new(Vec::new()));
static SHARED_LARGE_POOL: LazyLock<Mutex<Vec<Box<[u8]>>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

/// A pooled byte buffer that automatically returns to the thread-local (or global
/// overflow) pool on drop. Idle connections drop their `PooledBuf` so they hold
/// 0 bytes of I/O buffer memory.
pub struct PooledBuf {
    buf: Option<Box<[u8]>>,
}

impl PooledBuf {
    #[inline]
    pub fn acquire() -> Self {
        let buf = LOCAL_POOL
            .with(|pool| pool.borrow_mut().pop())
            .or_else(|| SHARED_POOL.lock().pop())
            .unwrap_or_else(|| vec![0u8; DEFAULT_BUF_SIZE].into_boxed_slice());
        Self { buf: Some(buf) }
    }

    /// A `LARGE_BUF_SIZE` buffer, pooled separately from the default ones.
    #[inline]
    pub fn acquire_large() -> Self {
        let buf = LOCAL_LARGE_POOL
            .with(|pool| pool.borrow_mut().pop())
            .or_else(|| SHARED_LARGE_POOL.lock().pop())
            .unwrap_or_else(|| vec![0u8; LARGE_BUF_SIZE].into_boxed_slice());
        Self { buf: Some(buf) }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.buf.as_deref().unwrap()
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buf.as_deref_mut().unwrap()
    }
}

impl Deref for PooledBuf {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for PooledBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl Drop for PooledBuf {
    #[inline]
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            let (local, max_local, shared, max_shared) = match buf.len() {
                DEFAULT_BUF_SIZE => (&LOCAL_POOL, MAX_LOCAL_POOL, &SHARED_POOL, MAX_SHARED_POOL),
                LARGE_BUF_SIZE => (
                    &LOCAL_LARGE_POOL,
                    MAX_LOCAL_LARGE_POOL,
                    &SHARED_LARGE_POOL,
                    MAX_SHARED_LARGE_POOL,
                ),
                _ => return,
            };
            let overflow = match local.try_with(|pool| {
                let mut p = pool.borrow_mut();
                if p.len() < max_local {
                    p.push(buf);
                    None
                } else {
                    Some(buf)
                }
            }) {
                Ok(v) => v,
                Err(_) => return,
            };
            if let Some(buf) = overflow {
                let mut s = shared.lock();
                if s.len() < max_shared {
                    s.push(buf);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_thread_large_buffers_reuse_shared_pool() {
        // Fill the current thread's local large pool, then drop buffers on a
        // helper thread so they spill into SHARED_LARGE_POOL and are recycled.
        let n = MAX_LOCAL_LARGE_POOL + 4;
        let bufs: Vec<PooledBuf> = (0..n).map(|_| PooledBuf::acquire_large()).collect();
        let ptrs: Vec<usize> = bufs.iter().map(|b| b.as_ptr() as usize).collect();
        std::thread::spawn(move || drop(bufs)).join().unwrap();
        let reacquired: Vec<PooledBuf> = (0..n).map(|_| PooledBuf::acquire_large()).collect();
        let hits = reacquired
            .iter()
            .filter(|b| ptrs.contains(&(b.as_ptr() as usize)))
            .count();
        assert!(hits >= 4, "expected shared pool reuse across threads, got {hits} hits");
    }
}
