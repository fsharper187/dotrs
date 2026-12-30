#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "windows")]
use windows::RawRwLock;

#[cfg(target_os = "linux")]
use linux::RawRwLock;

#[cfg(any(target_os = "uefi", target_os = "none"))]
use crate::baremetal_common::sync_atomic::RawRwLock;

use core::cell::UnsafeCell;
use core::convert::Infallible;
use core::fmt;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

/// Poison なし・Panic-Free の複数リーダー / 単一ライター読み書きロック
pub struct RwLock<T> {
    raw: RawRwLock,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Send for RwLock<T> {}
unsafe impl<T: Send + Sync> Sync for RwLock<T> {}

impl<T> RwLock<T> {
    /// 指定された初期値を持つ新しい `RwLock` を生成します。
    pub const fn new(value: T) -> Self {
        Self {
            raw: RawRwLock::new(),
            data: UnsafeCell::new(value),
        }
    }

    /// 共有読み取りロックを取得し、現在のスレッドが取得できるまで待機します。
    pub fn read(&self) -> RwLockReadGuard<'_, T> {
        self.raw.read();
        RwLockReadGuard {
            lock: self,
            _not_send: PhantomData,
        }
    }

    /// 共有読み取りロックが即座に取得可能な場合のみ取得します。
    pub fn try_read(&self) -> Option<RwLockReadGuard<'_, T>> {
        if self.raw.try_read() {
            Some(RwLockReadGuard {
                lock: self,
                _not_send: PhantomData,
            })
        } else {
            None
        }
    }

    /// 排他書き込みロックを取得し、取得できるまで待機します。
    pub fn write(&self) -> RwLockWriteGuard<'_, T> {
        self.raw.write();
        RwLockWriteGuard {
            lock: self,
            _not_send: PhantomData,
        }
    }

    /// 排他書き込みロックが即座に取得可能な場合のみ取得します。
    pub fn try_write(&self) -> Option<RwLockWriteGuard<'_, T>> {
        if self.raw.try_write() {
            Some(RwLockWriteGuard {
                lock: self,
                _not_send: PhantomData,
            })
        } else {
            None
        }
    }

    /// 排他借用下で内部データへの可変参照を取得します。
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }

    /// ロックを消費して内部の所有権を取り出します。
    pub fn into_inner(self) -> T {
        let Self { raw: _raw, data } = self;
        data.into_inner()
    }
}

impl<T: Default> Default for RwLock<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T> From<T> for RwLock<T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<T: fmt::Debug> fmt::Debug for RwLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("RwLock");
        match self.try_read() {
            Some(guard) => d.field("data", &*guard),
            None => d.field("data", &format_args!("<locked>")),
        };
        d.finish()
    }
}

/// `RwLock::read` / `try_read` が返す共有読み取りガード
pub struct RwLockReadGuard<'a, T> {
    lock: &'a RwLock<T>,
    _not_send: PhantomData<*mut ()>,
}

unsafe impl<T: Sync> Sync for RwLockReadGuard<'_, T> {}

impl<T> Deref for RwLockReadGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> Drop for RwLockReadGuard<'_, T> {
    fn drop(&mut self) {
        unsafe {
            self.lock.raw.unlock_read();
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for RwLockReadGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

/// `RwLock::write` / `try_write` が返す排他書き込みガード
pub struct RwLockWriteGuard<'a, T> {
    lock: &'a RwLock<T>,
    _not_send: PhantomData<*mut ()>,
}

unsafe impl<T: Sync> Sync for RwLockWriteGuard<'_, T> {}

impl<T> Deref for RwLockWriteGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for RwLockWriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for RwLockWriteGuard<'_, T> {
    fn drop(&mut self) {
        unsafe {
            self.lock.raw.unlock_write();
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for RwLockWriteGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

const UNINIT: u8 = 0;
const RUNNING: u8 = 1;
const COMPLETE: u8 = 2;

/// 1 回限りスレッド安全に初期化可能な同期セル（Poison なし）
pub struct OnceLock<T> {
    state: AtomicU8,
    wait_lock: crate::Mutex<()>,
    wait_cvar: crate::Condvar,
    value: UnsafeCell<MaybeUninit<T>>,
}

unsafe impl<T: Send> Send for OnceLock<T> {}
unsafe impl<T: Send + Sync> Sync for OnceLock<T> {}

impl<T> OnceLock<T> {
    /// 未初期化状態の `OnceLock` を生成します。
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(UNINIT),
            wait_lock: crate::Mutex::new(()),
            wait_cvar: crate::Condvar::new(),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// 初期化済みであれば内部値への参照を返します。
    pub fn get(&self) -> Option<&T> {
        if self.state.load(Ordering::Acquire) == COMPLETE {
            Some(unsafe { (&*self.value.get()).assume_init_ref() })
        } else {
            None
        }
    }

    /// 排他借用下で初期化済みの内部値への可変参照を返します。
    pub fn get_mut(&mut self) -> Option<&mut T> {
        if *self.state.get_mut() == COMPLETE {
            Some(unsafe { self.value.get_mut().assume_init_mut() })
        } else {
            None
        }
    }

    /// 未初期化であれば値を格納して `Ok(())` を返し、既に初期化済みなら渡された値を `Err(value)` で返します。
    pub fn set(&self, value: T) -> Result<(), T> {
        let mut value = Some(value);
        let res = self.get_or_try_init(|| match value.take() {
            Some(v) => Ok(v),
            None => Err(()),
        });
        match res {
            Ok(_) => match value {
                Some(v) => Err(v),
                None => Ok(()),
            },
            Err(()) => match value {
                Some(v) => Err(v),
                None => {
                    // CAS 成功後にのみクロージャが実行されるためここには到達しない
                    crate::exit_process(101)
                }
            },
        }
    }

    /// 未初期化であれば初期化関数を 1 回だけ実行して格納し、内部値への参照を返します。
    pub fn get_or_init<F: FnOnce() -> T>(&self, f: F) -> &T {
        match self.get_or_try_init::<_, Infallible>(|| Ok(f())) {
            Ok(v) => v,
            Err(never) => match never {},
        }
    }

    /// 未初期化であれば失敗し得る初期化関数を実行し、失敗時は Poison せず未初期化状態へ戻します。
    pub fn get_or_try_init<F, E>(&self, f: F) -> Result<&T, E>
    where
        F: FnOnce() -> Result<T, E>,
    {
        if let Some(v) = self.get() {
            return Ok(v);
        }

        let mut f = Some(f);
        loop {
            match self
                .state
                .compare_exchange(UNINIT, RUNNING, Ordering::Acquire, Ordering::Acquire)
            {
                Ok(_) => {
                    let Some(init) = f.take() else {
                        let _guard = self.wait_lock.lock();
                        self.state.store(UNINIT, Ordering::Release);
                        self.wait_cvar.notify_one();
                        crate::exit_process(101);
                    };
                    match init() {
                        Ok(val) => {
                            unsafe {
                                (*self.value.get()).write(val);
                            }
                            let _guard = self.wait_lock.lock();
                            self.state.store(COMPLETE, Ordering::Release);
                            self.wait_cvar.notify_all();
                            drop(_guard);
                            return Ok(unsafe { (&*self.value.get()).assume_init_ref() });
                        }
                        Err(err) => {
                            let _guard = self.wait_lock.lock();
                            self.state.store(UNINIT, Ordering::Release);
                            self.wait_cvar.notify_one();
                            return Err(err);
                        }
                    }
                }
                Err(COMPLETE) => {
                    return Ok(unsafe { (&*self.value.get()).assume_init_ref() });
                }
                Err(RUNNING) => {
                    let mut guard = self.wait_lock.lock();
                    while self.state.load(Ordering::Acquire) == RUNNING {
                        guard = self.wait_cvar.wait(guard);
                    }
                }
                Err(_) => {}
            }
        }
    }

    /// 排他借用下で格納済みの値を取り出し、セルを未初期化状態に戻します。
    pub fn take(&mut self) -> Option<T> {
        if *self.state.get_mut() == COMPLETE {
            *self.state.get_mut() = UNINIT;
            Some(unsafe { self.value.get_mut().assume_init_read() })
        } else {
            None
        }
    }

    /// セルを消費し、初期化済みの値があれば所有権を取り出します。
    pub fn into_inner(mut self) -> Option<T> {
        self.take()
    }
}

impl<T> Drop for OnceLock<T> {
    fn drop(&mut self) {
        if *self.state.get_mut() == COMPLETE {
            unsafe {
                self.value.get_mut().assume_init_drop();
            }
        }
    }
}

impl<T> Default for OnceLock<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> From<T> for OnceLock<T> {
    fn from(value: T) -> Self {
        let cell = Self::new();
        let _ = cell.set(value);
        cell
    }
}

impl<T: Clone> Clone for OnceLock<T> {
    fn clone(&self) -> Self {
        let out = Self::new();
        if let Some(v) = self.get() {
            let _ = out.set(v.clone());
        }
        out
    }
}

impl<T: PartialEq> PartialEq for OnceLock<T> {
    fn eq(&self, other: &Self) -> bool {
        self.get() == other.get()
    }
}

impl<T: Eq> Eq for OnceLock<T> {}

impl<T: fmt::Debug> fmt::Debug for OnceLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OnceLock").field(&self.get()).finish()
    }
}

/// `dotrs-async::AsyncMutex` 等の `.await` 跨ぎ排他ロック向けに安全な可変借用を提供する単一占有スロット
pub struct ExclusiveSlot<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Send for ExclusiveSlot<T> {}
unsafe impl<T: Send> Sync for ExclusiveSlot<T> {}

impl<T> ExclusiveSlot<T> {
    /// 指定した値を保持する未ロック状態の `ExclusiveSlot` を生成します。
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    /// スロットが空いている場合のみ占有権を取得し、既に占有中の場合は `None` を返します。
    pub fn try_enter(&self) -> Option<ExclusiveSlotGuard<'_, T>> {
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(ExclusiveSlotGuard {
                slot: self,
                _marker: PhantomData,
            })
        } else {
            None
        }
    }

    /// 排他借用下で内部データへの可変参照を取得します。
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }

    /// スロットを消費して内部値の所有権を取り出します。
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }
}

impl<T: Default> Default for ExclusiveSlot<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

/// `ExclusiveSlot::try_enter` により取得された占有ガード（`Send` 対応・ドロップ時に自動解放）
pub struct ExclusiveSlotGuard<'a, T> {
    slot: &'a ExclusiveSlot<T>,
    _marker: PhantomData<*mut T>,
}

unsafe impl<T: Send> Send for ExclusiveSlotGuard<'_, T> {}
unsafe impl<T: Sync> Sync for ExclusiveSlotGuard<'_, T> {}

impl<T> Deref for ExclusiveSlotGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        unsafe { &*self.slot.data.get() }
    }
}

impl<T> DerefMut for ExclusiveSlotGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.slot.data.get() }
    }
}

impl<T> Drop for ExclusiveSlotGuard<'_, T> {
    fn drop(&mut self) {
        self.slot.locked.store(false, Ordering::Release);
    }
}

impl<T: fmt::Debug> fmt::Debug for ExclusiveSlotGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}
