use core::fmt;
use core::ops::Deref;

use crate::time::TimeSpan;

/// 初回アクセス時に 1 回だけ初期化関数を実行する遅延評価スレッド安全セル
pub struct LazyLock<T, F = fn() -> T> {
    cell: dotrs_pal::OnceLock<T>,
    init: dotrs_pal::Mutex<Option<F>>,
}

impl<T, F> LazyLock<T, F> {
    /// 指定された初期化クロージャ／関数を保持する未初期化状態の `LazyLock` を生成します。
    pub const fn new(f: F) -> Self {
        Self {
            cell: dotrs_pal::OnceLock::new(),
            init: dotrs_pal::Mutex::new(Some(f)),
        }
    }
}

impl<T, F: FnOnce() -> T> LazyLock<T, F> {
    /// 未初期化であれば初期化を実行し、内部値への共有参照を返します。
    pub fn force(this: &Self) -> &T {
        if let Some(value) = this.cell.get() {
            return value;
        }
        loop {
            match this.cell.get_or_try_init(|| {
                let maybe_init = this.init.lock().take();
                match maybe_init {
                    Some(f) => Ok(f()),
                    None => Err(()),
                }
            }) {
                Ok(value) => return value,
                Err(()) => {
                    if let Some(value) = this.cell.get() {
                        return value;
                    }
                    dotrs_pal::sleep_ms(0);
                }
            }
        }
    }

    /// 既に初期化済みの場合のみ内部値への共有参照を返し、未初期化時は `None` を返します。
    pub fn get(this: &Self) -> Option<&T> {
        this.cell.get()
    }
}

impl<T, F: FnOnce() -> T> Deref for LazyLock<T, F> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        Self::force(self)
    }
}

impl<T: Default> Default for LazyLock<T, fn() -> T> {
    fn default() -> Self {
        Self::new(T::default)
    }
}

impl<T: fmt::Debug, F> fmt::Debug for LazyLock<T, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("LazyLock");
        match self.cell.get() {
            Some(v) => d.field("value", v),
            None => d.field("value", &format_args!("<uninit>")),
        };
        d.finish()
    }
}

/// 現在のスレッドを指定した `TimeSpan` だけ休止します。
/// `timeout <= TimeSpan::ZERO` の場合は待機せず即座に戻ります。
pub fn sleep(timeout: TimeSpan) {
    let total_nanos = timeout.total_nanos();
    if total_nanos <= 0 {
        return;
    }

    // Win32 Sleep(u32::MAX) は INFINITE を意味するため 1 減じた上限で分割する
    const MAX_SLEEP_CHUNK_MS: i128 = (u32::MAX - 1) as i128;
    let mut rem_ms = ((total_nanos - 1) / 1_000_000) + 1;
    while rem_ms > 0 {
        let chunk = rem_ms.min(MAX_SLEEP_CHUNK_MS);
        dotrs_pal::sleep_ms(chunk as u32);
        rem_ms = rem_ms.saturating_sub(chunk);
    }
}
