use std::cell::RefCell;
use std::ops::{Deref, DerefMut};

/// Default I/O copy chunk size (16 KiB matches TLS record max payload nicely).
pub const DEFAULT_BUF_SIZE: usize = 16 * 1024;
/// Maximum number of buffers cached per worker thread to keep idle RSS tiny.
const MAX_LOCAL_POOL: usize = 16;

thread_local! {
    static LOCAL_POOL: RefCell<Vec<Box<[u8]>>> = const { RefCell::new(Vec::new()) };
}

/// A pooled byte buffer that automatically returns to the thread-local pool on drop.
/// Idle connections drop their `PooledBuf` so they hold 0 bytes of I/O buffer memory.
pub struct PooledBuf {
    buf: Option<Box<[u8]>>,
}

impl PooledBuf {
    #[inline]
    pub fn acquire() -> Self {
        let buf = LOCAL_POOL.with(|pool| pool.borrow_mut().pop()).unwrap_or_else(|| {
            vec![0u8; DEFAULT_BUF_SIZE].into_boxed_slice()
        });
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
            if buf.len() == DEFAULT_BUF_SIZE {
                let _ = LOCAL_POOL.try_with(|pool| {
                    let mut p = pool.borrow_mut();
                    if p.len() < MAX_LOCAL_POOL {
                        p.push(buf);
                    }
                });
            }
        }
    }
}
