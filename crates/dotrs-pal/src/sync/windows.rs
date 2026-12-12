use core::cell::UnsafeCell;
use core::ffi::c_void;

#[repr(C)]
struct SRWLOCK {
    ptr: *mut c_void,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn AcquireSRWLockShared(SRWLock: *mut SRWLOCK);
    fn ReleaseSRWLockShared(SRWLock: *mut SRWLOCK);
    fn TryAcquireSRWLockShared(SRWLock: *mut SRWLOCK) -> u8;
    fn AcquireSRWLockExclusive(SRWLock: *mut SRWLOCK);
    fn ReleaseSRWLockExclusive(SRWLock: *mut SRWLOCK);
    fn TryAcquireSRWLockExclusive(SRWLock: *mut SRWLOCK) -> u8;
}

/// Windows `SRWLOCK` をラップした低レベル読み書きロック
pub(super) struct RawRwLock {
    inner: UnsafeCell<SRWLOCK>,
}

impl RawRwLock {
    pub(super) const fn new() -> Self {
        Self {
            inner: UnsafeCell::new(SRWLOCK {
                ptr: core::ptr::null_mut(),
            }),
        }
    }

    pub(super) fn read(&self) {
        unsafe {
            AcquireSRWLockShared(self.inner.get());
        }
    }

    pub(super) fn try_read(&self) -> bool {
        unsafe { TryAcquireSRWLockShared(self.inner.get()) != 0 }
    }

    pub(super) unsafe fn unlock_read(&self) {
        unsafe {
            ReleaseSRWLockShared(self.inner.get());
        }
    }

    pub(super) fn write(&self) {
        unsafe {
            AcquireSRWLockExclusive(self.inner.get());
        }
    }

    pub(super) fn try_write(&self) -> bool {
        unsafe { TryAcquireSRWLockExclusive(self.inner.get()) != 0 }
    }

    pub(super) unsafe fn unlock_write(&self) {
        unsafe {
            ReleaseSRWLockExclusive(self.inner.get());
        }
    }
}
