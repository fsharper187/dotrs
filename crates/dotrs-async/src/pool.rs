use alloc::boxed::Box;
use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::time::Duration;
use dotrs_pal::{Condvar, Mutex};

/// ワーカープールへ投入する非ジェネリック実行ジョブ（単相化肥大防止用）
pub(crate) type Job = Box<dyn FnOnce() + Send + 'static>;

const IDLE_TIMEOUT_MICROS: u64 = 5_000_000;

static MAX_WORKERS: AtomicUsize = AtomicUsize::new(0);

fn max_workers() -> usize {
    let cached = MAX_WORKERS.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    let computed = dotrs_pal::env::processor_count()
        .saturating_mul(8)
        .clamp(32, 256);
    MAX_WORKERS.store(computed, Ordering::Relaxed);
    computed
}

struct PoolState {
    queue: VecDeque<Job>,
    active_workers: usize,
    idle_workers: usize,
}

impl PoolState {
    const fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            active_workers: 0,
            idle_workers: 0,
        }
    }
}

static POOL: Mutex<PoolState> = Mutex::new(PoolState::new());
static POOL_CVAR: Condvar = Condvar::new();
static POOL_SPAWN_FAILED: AtomicBool = AtomicBool::new(false);

pub(crate) fn is_single_threaded() -> bool {
    POOL_SPAWN_FAILED.load(Ordering::Acquire)
}

/// ジョブを共有ワーカースレッドプールへ投入します。
/// ワーカー起動に失敗し、かつ生存ワーカーが 0 の場合のみ元のジョブを `Err(job)` で返します。
pub(crate) fn try_submit(job: Job) -> Result<(), Job> {
    let max = max_workers();
    let mut guard = POOL.lock();
    guard.queue.push_back(job);

    let pending = guard.queue.len();
    if guard.idle_workers >= pending {
        POOL_CVAR.notify_one();
        return Ok(());
    }

    if guard.idle_workers > 0 {
        POOL_CVAR.notify_one();
    }

    if guard.active_workers < max {
        guard.active_workers = guard.active_workers.saturating_add(1);
        if let Some(handle) = dotrs_pal::spawn_thread(worker_loop) {
            POOL_SPAWN_FAILED.store(false, Ordering::Release);
            drop(handle);
            return Ok(());
        }
        guard.active_workers = guard.active_workers.saturating_sub(1);
    }

    if guard.active_workers == 0
        && let Some(unscheduled) = guard.queue.pop_back()
    {
        POOL_SPAWN_FAILED.store(true, Ordering::Release);
        return Err(unscheduled);
    }

    Ok(())
}

/// ジョブを共有ワーカースレッドプールへ投入し、受付可否を返します。
pub(crate) fn submit(job: Job) -> bool {
    try_submit(job).is_ok()
}

fn worker_loop() {
    let mut guard = POOL.lock();
    loop {
        if let Some(job) = guard.queue.pop_front() {
            drop(guard);
            job();
            guard = POOL.lock();
            continue;
        }

        let deadline = dotrs_pal::now_micros().saturating_add(IDLE_TIMEOUT_MICROS);
        guard.idle_workers = guard.idle_workers.saturating_add(1);
        let mut timed_out = false;
        while guard.queue.is_empty() {
            let now = dotrs_pal::now_micros();
            if now >= deadline {
                timed_out = true;
                break;
            }
            let wait_dur = Duration::from_micros(deadline.saturating_sub(now));
            let (next_guard, res) = POOL_CVAR.wait_timeout(guard, wait_dur);
            guard = next_guard;
            if res.timed_out() {
                timed_out = true;
                break;
            }
        }
        guard.idle_workers = guard.idle_workers.saturating_sub(1);

        if timed_out && guard.queue.is_empty() {
            guard.active_workers = guard.active_workers.saturating_sub(1);
            return;
        }
    }
}
