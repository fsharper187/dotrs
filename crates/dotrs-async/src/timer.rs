use crate::{CancellationState, DelayState, cancel_state};
use alloc::collections::BinaryHeap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
use core::time::Duration;
use dotrs_pal::{Condvar, Mutex};

enum TimerTarget {
    Delay(Weak<Mutex<DelayState>>),
    Cancel(Weak<Mutex<CancellationState>>),
}

impl TimerTarget {
    fn is_dead(&self) -> bool {
        match self {
            TimerTarget::Delay(weak) => match weak.upgrade() {
                Some(state) => {
                    let guard = state.lock();
                    guard.aborted || guard.completed
                }
                None => true,
            },
            TimerTarget::Cancel(weak) => match weak.upgrade() {
                Some(state) => state.lock().cancelled,
                None => true,
            },
        }
    }
}

struct TimerEntry {
    deadline_micros: u64,
    seq: u64,
    target: TimerTarget,
}

impl PartialEq for TimerEntry {
    fn eq(&self, other: &Self) -> bool {
        self.deadline_micros == other.deadline_micros && self.seq == other.seq
    }
}

impl Eq for TimerEntry {}

impl PartialOrd for TimerEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for TimerEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .deadline_micros
            .cmp(&self.deadline_micros)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

struct TimerQueue {
    worker_running: bool,
    next_seq: u64,
    heap: BinaryHeap<TimerEntry>,
}

impl TimerQueue {
    const fn new() -> Self {
        Self {
            worker_running: false,
            next_seq: 0,
            heap: BinaryHeap::new(),
        }
    }

    fn ensure_worker(&mut self) -> bool {
        if !self.worker_running && dotrs_pal::spawn_thread(timer_loop).is_some() {
            self.worker_running = true;
        }
        self.worker_running
    }

    fn compact_if_needed(&mut self) {
        let len = self.heap.len();
        if len > 64 {
            let dead_count = self.heap.iter().filter(|e| e.target.is_dead()).count();
            if dead_count.saturating_mul(2) >= len {
                self.heap.retain(|e| !e.target.is_dead());
                TIMER_PENDING_COUNT.store(self.heap.len(), AtomicOrdering::Release);
            }
        }
    }

    fn push_entry(&mut self, deadline_micros: u64, target: TimerTarget) {
        self.compact_if_needed();
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.heap.push(TimerEntry {
            deadline_micros,
            seq,
            target,
        });
        TIMER_PENDING_COUNT.store(self.heap.len(), AtomicOrdering::Release);
        if self.heap.peek().is_some_and(|top| top.seq == seq) {
            TIMER_CVAR.notify_one();
        }
    }
}

static TIMER_QUEUE: Mutex<TimerQueue> = Mutex::new(TimerQueue::new());
static TIMER_CVAR: Condvar = Condvar::new();
static TIMER_PENDING_COUNT: AtomicUsize = AtomicUsize::new(0);
static TIMER_WORKER_UNAVAILABLE: AtomicBool = AtomicBool::new(false);

pub(crate) fn is_worker_unavailable() -> bool {
    TIMER_WORKER_UNAVAILABLE.load(AtomicOrdering::Acquire)
}

pub(crate) fn schedule_delay(deadline_micros: u64, state: &Arc<Mutex<DelayState>>) -> bool {
    let mut guard = TIMER_QUEUE.lock();
    if !guard.ensure_worker() {
        TIMER_WORKER_UNAVAILABLE.store(true, AtomicOrdering::Release);
        return false;
    }
    TIMER_WORKER_UNAVAILABLE.store(false, AtomicOrdering::Release);
    guard.push_entry(deadline_micros, TimerTarget::Delay(Arc::downgrade(state)));
    true
}

pub(crate) fn schedule_cancel(deadline_micros: u64, state: &Arc<Mutex<CancellationState>>) {
    let mut guard = TIMER_QUEUE.lock();
    if guard.ensure_worker() {
        TIMER_WORKER_UNAVAILABLE.store(false, AtomicOrdering::Release);
    } else {
        TIMER_WORKER_UNAVAILABLE.store(true, AtomicOrdering::Release);
    }
    guard.push_entry(deadline_micros, TimerTarget::Cancel(Arc::downgrade(state)));
}

/// ワーカースレッド不在環境向けに、期限切れタイマーを現在スレッド上で消化します。
pub(crate) fn poll_due_timers() {
    if TIMER_PENDING_COUNT.load(AtomicOrdering::Acquire) == 0 {
        return;
    }
    let mut due: Vec<TimerTarget> = Vec::new();
    {
        let mut guard = TIMER_QUEUE.lock();
        let now = dotrs_pal::now_micros();
        loop {
            match guard.heap.peek() {
                Some(top) if top.target.is_dead() => {
                    let _ = guard.heap.pop();
                }
                Some(top) if top.deadline_micros <= now => {
                    if let Some(entry) = guard.heap.pop() {
                        due.push(entry.target);
                    }
                }
                _ => break,
            }
        }
        TIMER_PENDING_COUNT.store(guard.heap.len(), AtomicOrdering::Release);
    }
    for target in due {
        fire_target(target);
    }
}

/// ワーカースレッド不在環境向けに、次に発火予定のタイマー期限（マイクロ秒）を返します。
pub(crate) fn next_deadline_micros() -> Option<u64> {
    if TIMER_PENDING_COUNT.load(AtomicOrdering::Acquire) == 0 {
        return None;
    }
    let mut guard = TIMER_QUEUE.lock();
    loop {
        match guard.heap.peek() {
            Some(top) if top.target.is_dead() => {
                let _ = guard.heap.pop();
            }
            Some(top) => {
                let dl = top.deadline_micros;
                TIMER_PENDING_COUNT.store(guard.heap.len(), AtomicOrdering::Release);
                return Some(dl);
            }
            None => {
                TIMER_PENDING_COUNT.store(0, AtomicOrdering::Release);
                return None;
            }
        }
    }
}

fn fire_target(target: TimerTarget) {
    match target {
        TimerTarget::Delay(weak) => {
            if let Some(state) = weak.upgrade() {
                let waker = {
                    let mut guard = state.lock();
                    if guard.aborted || guard.completed {
                        return;
                    }
                    guard.completed = true;
                    guard.waker.take()
                };
                if let Some(w) = waker {
                    w.wake();
                }
            }
        }
        TimerTarget::Cancel(weak) => {
            if let Some(state) = weak.upgrade() {
                cancel_state(&state);
            }
        }
    }
}

fn timer_loop() {
    let mut guard = TIMER_QUEUE.lock();
    let mut due: Vec<TimerTarget> = Vec::new();
    loop {
        let now = dotrs_pal::now_micros();
        loop {
            match guard.heap.peek() {
                Some(top) if top.target.is_dead() => {
                    let _ = guard.heap.pop();
                }
                Some(top) if top.deadline_micros <= now => {
                    if let Some(entry) = guard.heap.pop() {
                        due.push(entry.target);
                    }
                }
                _ => break,
            }
        }
        TIMER_PENDING_COUNT.store(guard.heap.len(), AtomicOrdering::Release);

        if !due.is_empty() {
            drop(guard);
            for target in due.drain(..) {
                fire_target(target);
            }
            guard = TIMER_QUEUE.lock();
            continue;
        }

        match guard.heap.peek().map(|top| top.deadline_micros) {
            Some(next_deadline) => {
                let wait_dur = Duration::from_micros(next_deadline.saturating_sub(now));
                let (next_guard, _) = TIMER_CVAR.wait_timeout(guard, wait_dur);
                guard = next_guard;
            }
            None => {
                guard = TIMER_CVAR.wait(guard);
            }
        }
    }
}
