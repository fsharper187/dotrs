use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::time::Duration;

use crate::WaitTimeoutResult;

fn lock_bool(flag: &AtomicBool) {
    while flag
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        crate::arch::cpu_relax();
    }
}

fn try_lock_bool(flag: &AtomicBool) -> bool {
    flag.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
}

fn unlock_bool(flag: &AtomicBool) {
    flag.store(false, Ordering::Release);
}

/// SMP 安全なアトミックスピンロックベースの排他ロック（Poison なし）
pub struct Mutex<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Send for Mutex<T> {}
unsafe impl<T: Send> Sync for Mutex<T> {}

impl<T> Mutex<T> {
    /// 初期値を保持する未ロック状態の `Mutex` を生成します。
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    /// ロックを取得し、ガードを返します。
    pub fn lock(&self) -> MutexGuard<'_, T> {
        lock_bool(&self.locked);
        MutexGuard { mutex: self }
    }

    /// 即座にロック取得可能な場合のみ取得し、競合時は `None` を返します。
    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        if try_lock_bool(&self.locked) {
            Some(MutexGuard { mutex: self })
        } else {
            None
        }
    }
}

/// `Mutex::lock` / `try_lock` が返す排他ガード
pub struct MutexGuard<'a, T> {
    mutex: &'a Mutex<T>,
}

impl<T> Deref for MutexGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> DerefMut for MutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T> Drop for MutexGuard<'_, T> {
    fn drop(&mut self) {
        unlock_bool(&self.mutex.locked);
    }
}

/// SMP 安全なアトミック世代番号ベースの条件変数
pub struct Condvar {
    seq: AtomicUsize,
}

unsafe impl Send for Condvar {}
unsafe impl Sync for Condvar {}

impl Default for Condvar {
    fn default() -> Self {
        Self::new()
    }
}

impl Condvar {
    /// 新しい `Condvar` を生成します。
    pub const fn new() -> Self {
        Self {
            seq: AtomicUsize::new(0),
        }
    }

    /// 通知が届くまでスピン待機します。
    pub fn wait<'a, T>(&self, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
        let seq = self.seq.load(Ordering::Acquire);
        unlock_bool(&guard.mutex.locked);
        while self.seq.load(Ordering::Acquire) == seq {
            crate::arch::cpu_relax();
        }
        lock_bool(&guard.mutex.locked);
        guard
    }

    /// 指定した最大時間だけ通知をスピン待機します。
    pub fn wait_timeout<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        timeout: Duration,
    ) -> (MutexGuard<'a, T>, WaitTimeoutResult) {
        let seq = self.seq.load(Ordering::Acquire);
        let timeout_ns = timeout.as_nanos().min(u64::MAX as u128) as u64;
        if timeout_ns == 0 {
            return (guard, WaitTimeoutResult(true));
        }

        let start_ns = crate::now_nanos();
        unlock_bool(&guard.mutex.locked);

        let timed_out = loop {
            if self.seq.load(Ordering::Acquire) != seq {
                break false;
            }
            if crate::now_nanos().saturating_sub(start_ns) >= timeout_ns {
                break true;
            }
            crate::arch::cpu_relax();
        };

        lock_bool(&guard.mutex.locked);
        (guard, WaitTimeoutResult(timed_out))
    }

    /// 待機中の 1 者を起床させます。
    pub fn notify_one(&self) {
        self.seq.fetch_add(1, Ordering::Release);
    }

    /// 待機中の全者を起床させます。
    pub fn notify_all(&self) {
        self.seq.fetch_add(1, Ordering::Release);
    }
}

const WRITER_BIT: usize = 1usize << (usize::BITS - 1);

/// SMP 安全なアトミック読み書きロック低レベル実装
pub(crate) struct RawRwLock {
    state: AtomicUsize,
}

impl RawRwLock {
    pub(crate) const fn new() -> Self {
        Self {
            state: AtomicUsize::new(0),
        }
    }

    pub(crate) fn read(&self) {
        loop {
            if self.try_read() {
                return;
            }
            crate::arch::cpu_relax();
        }
    }

    pub(crate) fn try_read(&self) -> bool {
        let mut cur = self.state.load(Ordering::Relaxed);
        loop {
            if (cur & WRITER_BIT) != 0 {
                return false;
            }
            let Some(next) = cur.checked_add(1) else {
                return false;
            };
            if (next & WRITER_BIT) != 0 {
                return false;
            }
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::Acquire, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    pub(crate) unsafe fn unlock_read(&self) {
        self.state.fetch_sub(1, Ordering::Release);
    }

    pub(crate) fn write(&self) {
        loop {
            if self.try_write() {
                return;
            }
            crate::arch::cpu_relax();
        }
    }

    pub(crate) fn try_write(&self) -> bool {
        self.state
            .compare_exchange(0, WRITER_BIT, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    pub(crate) unsafe fn unlock_write(&self) {
        self.state.store(0, Ordering::Release);
    }
}
