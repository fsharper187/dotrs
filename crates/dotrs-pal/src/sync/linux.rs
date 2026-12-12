use core::cell::UnsafeCell;

/// glibc / musl 双方の 64-bit `pthread_rwlock_t` (56 bytes) を安全に収めるゼロ初期化互換バッファ
#[repr(C, align(16))]
struct PthreadRwLock([u64; 8]);

#[link(name = "c")]
#[link(name = "pthread")]
unsafe extern "C" {
    fn pthread_rwlock_rdlock(rwlock: *mut PthreadRwLock) -> i32;
    fn pthread_rwlock_tryrdlock(rwlock: *mut PthreadRwLock) -> i32;
    fn pthread_rwlock_wrlock(rwlock: *mut PthreadRwLock) -> i32;
    fn pthread_rwlock_trywrlock(rwlock: *mut PthreadRwLock) -> i32;
    fn pthread_rwlock_unlock(rwlock: *mut PthreadRwLock) -> i32;
    fn pthread_rwlock_destroy(rwlock: *mut PthreadRwLock) -> i32;
}

/// Linux `pthread_rwlock_t` をラップした低レベル読み書きロック
pub(super) struct RawRwLock {
    inner: UnsafeCell<PthreadRwLock>,
}

impl RawRwLock {
    pub(super) const fn new() -> Self {
        Self {
            inner: UnsafeCell::new(PthreadRwLock([0; 8])),
        }
    }

    pub(super) fn read(&self) {
        let rc = unsafe { pthread_rwlock_rdlock(self.inner.get()) };
        if rc != 0 {
            crate::exit_process(101);
        }
    }

    pub(super) fn try_read(&self) -> bool {
        unsafe { pthread_rwlock_tryrdlock(self.inner.get()) == 0 }
    }

    pub(super) unsafe fn unlock_read(&self) {
        let _ = unsafe { pthread_rwlock_unlock(self.inner.get()) };
    }

    pub(super) fn write(&self) {
        let rc = unsafe { pthread_rwlock_wrlock(self.inner.get()) };
        if rc != 0 {
            crate::exit_process(101);
        }
    }

    pub(super) fn try_write(&self) -> bool {
        unsafe { pthread_rwlock_trywrlock(self.inner.get()) == 0 }
    }

    pub(super) unsafe fn unlock_write(&self) {
        let _ = unsafe { pthread_rwlock_unlock(self.inner.get()) };
    }
}

impl Drop for RawRwLock {
    fn drop(&mut self) {
        let _ = unsafe { pthread_rwlock_destroy(self.inner.get()) };
    }
}
