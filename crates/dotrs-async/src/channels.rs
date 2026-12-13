use crate::CancellationToken;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use dotrs_pal::Mutex;

/// 有界チャネルが満杯のときの送信側振る舞いポリシー
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BoundedChannelFullMode {
    /// 空きができるかチャネルが閉じられるまで非同期で待機します（`try_send` は `Full` を返します）。
    #[default]
    Wait,
    /// キュー末尾（最新）の要素を破棄して新しい要素を書き込みます。
    DropNewest,
    /// キュー先頭（最古）の要素を破棄して新しい要素を書き込みます。
    DropOldest,
    /// 新しく書き込もうとした要素自体を即座に破棄して成功扱いにします。
    DropWrite,
}

/// 有界チャネル生成オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundedChannelOptions {
    /// 保持可能な最大要素数（`0` 指定時は最小容量 `1` にクランプされます）
    pub capacity: usize,
    /// 満杯時の振る舞いポリシー
    pub full_mode: BoundedChannelFullMode,
}

impl BoundedChannelOptions {
    /// 指定した容量と既定ポリシー（`Wait`）で有界チャネルオプションを生成します（`0` は `1` にクランプ）。
    pub const fn new(capacity: usize) -> Self {
        let clamped = if capacity == 0 { 1 } else { capacity };
        Self {
            capacity: clamped,
            full_mode: BoundedChannelFullMode::Wait,
        }
    }

    /// 満杯時の振る舞いポリシーを指定したオプションを返します。
    pub const fn with_full_mode(mut self, mode: BoundedChannelFullMode) -> Self {
        self.full_mode = mode;
        self
    }
}

/// チャネルへの送信失敗を表すエラー型（未送信の要素 `T` を返却）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelSendError<T> {
    /// 有界チャネルが満杯で即時送信できませんでした。
    Full(T),
    /// チャネルが既に閉じられています。
    Closed(T),
    /// キャンセルトークンにより送信が中断されました。
    Canceled(T),
}

impl<T> ChannelSendError<T> {
    /// 未送信の要素を取り出します。
    pub fn into_inner(self) -> T {
        match self {
            Self::Full(item) | Self::Closed(item) | Self::Canceled(item) => item,
        }
    }
    /// 未送信の要素への参照を返します。
    pub const fn as_ref(&self) -> &T {
        match self {
            Self::Full(item) | Self::Closed(item) | Self::Canceled(item) => item,
        }
    }
    /// 満杯エラー（`Full`）であるかを返します。
    pub const fn is_full(&self) -> bool {
        matches!(self, Self::Full(_))
    }
    /// クローズ済みエラー（`Closed`）であるかを返します。
    pub const fn is_closed(&self) -> bool {
        matches!(self, Self::Closed(_))
    }
    /// キャンセルエラー（`Canceled`）であるかを返します。
    pub const fn is_canceled(&self) -> bool {
        matches!(self, Self::Canceled(_))
    }
}

impl<T> fmt::Display for ChannelSendError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full(_) => f.write_str("チャネルが満杯のため送信できません"),
            Self::Closed(_) => f.write_str("チャネルは既に閉じられています"),
            Self::Canceled(_) => f.write_str("チャネルへの送信がキャンセルされました"),
        }
    }
}

impl<T: fmt::Debug> Error for ChannelSendError<T> {}

/// チャネルからの受信失敗を表すエラー型
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelRecvError {
    /// 受信可能な要素が空です（`try_recv` のみ）。
    Empty,
    /// チャネルが閉じられ、残存要素もすべて読み切られました。
    Closed,
    /// キャンセルトークンにより受信が中断されました。
    Canceled,
}

impl ChannelRecvError {
    /// 空エラー（`Empty`）であるかを返します。
    pub const fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }
    /// クローズ済みエラー（`Closed`）であるかを返します。
    pub const fn is_closed(&self) -> bool {
        matches!(self, Self::Closed)
    }
    /// キャンセルエラー（`Canceled`）であるかを返します。
    pub const fn is_canceled(&self) -> bool {
        matches!(self, Self::Canceled)
    }
}

impl fmt::Display for ChannelRecvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("チャネルに受信可能な要素がありません"),
            Self::Closed => f.write_str("チャネルは既に閉じられています"),
            Self::Canceled => f.write_str("チャネルからの受信がキャンセルされました"),
        }
    }
}

impl Error for ChannelRecvError {}

struct WaiterSlot {
    in_queue: bool,
    notified: bool,
    waker: Option<Waker>,
}

struct WaiterNode {
    id: u64,
    slot: Mutex<WaiterSlot>,
}

enum SendPlan {
    Closed,
    Blocked,
    PushBack,
    EvictAndPush { oldest: bool },
    DropWrite,
}

/// 単相化肥大を抑えるため、型パラメータ `<T>` を持たない非ジェネリック制御コア
struct ChannelControl {
    send_waiters: VecDeque<Arc<WaiterNode>>,
    recv_waiters: VecDeque<Arc<WaiterNode>>,
    sender_count: usize,
    receiver_count: usize,
    closed: bool,
    capacity: Option<usize>,
    full_mode: BoundedChannelFullMode,
    next_id: u64,
}

impl ChannelControl {
    fn has_send_space(&self, buf_len: usize) -> bool {
        match self.capacity {
            None => true,
            Some(cap) => buf_len < cap || self.full_mode != BoundedChannelFullMode::Wait,
        }
    }

    fn waiters_mut(&mut self, is_send: bool) -> &mut VecDeque<Arc<WaiterNode>> {
        if is_send {
            &mut self.send_waiters
        } else {
            &mut self.recv_waiters
        }
    }

    fn register_waiter(
        &mut self,
        waiter_slot: &mut Option<Arc<WaiterNode>>,
        is_send: bool,
        waker: &Waker,
    ) -> Option<Waker> {
        if let Some(node) = waiter_slot.as_ref() {
            let mut slot = node.slot.lock();
            slot.notified = false;
            let old = match &slot.waker {
                Some(existing) if existing.will_wake(waker) => None,
                _ => slot.waker.replace(waker.clone()),
            };
            let push = !slot.in_queue;
            slot.in_queue = true;
            drop(slot);
            if push {
                self.waiters_mut(is_send).push_back(Arc::clone(node));
            }
            return old;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let slot = WaiterSlot {
            in_queue: true,
            notified: false,
            waker: Some(waker.clone()),
        };
        let node = Arc::new(WaiterNode {
            id,
            slot: Mutex::new(slot),
        });
        self.waiters_mut(is_send).push_back(Arc::clone(&node));
        *waiter_slot = Some(node);
        None
    }

    fn take_waiter(
        &mut self,
        w: &mut Option<Arc<WaiterNode>>,
        is_send: bool,
    ) -> Option<(bool, Option<Waker>)> {
        let node = w.take()?;
        let (in_q, notif, old) = {
            let mut slot = node.slot.lock();
            let res = (slot.in_queue, slot.notified, slot.waker.take());
            slot.in_queue = false;
            slot.notified = false;
            res
        };
        if in_q {
            self.waiters_mut(is_send).retain(|x| x.id != node.id);
        }
        Some((notif, old))
    }

    fn detach_waiter(&mut self, w: &mut Option<Arc<WaiterNode>>, is_send: bool) -> Option<Waker> {
        self.take_waiter(w, is_send).and_then(|(_, old)| old)
    }

    fn pop_waiter(waiters: &mut VecDeque<Arc<WaiterNode>>) -> Option<Waker> {
        while let Some(node) = waiters.pop_front() {
            let mut slot = node.slot.lock();
            slot.in_queue = false;
            if let Some(w) = slot.waker.take() {
                slot.notified = true;
                return Some(w);
            }
        }
        None
    }

    fn prepare_send_plan(&self, buf_len: usize) -> SendPlan {
        if self.closed {
            return SendPlan::Closed;
        }
        if self.capacity.is_none_or(|cap| buf_len < cap) {
            return SendPlan::PushBack;
        }
        match self.full_mode {
            BoundedChannelFullMode::Wait => SendPlan::Blocked,
            BoundedChannelFullMode::DropOldest => SendPlan::EvictAndPush { oldest: true },
            BoundedChannelFullMode::DropNewest => SendPlan::EvictAndPush { oldest: false },
            BoundedChannelFullMode::DropWrite => SendPlan::DropWrite,
        }
    }

    fn notify_waiters(&mut self, buf_len: usize) -> (Option<Waker>, Option<Waker>) {
        let rw = (buf_len > 0)
            .then(|| Self::pop_waiter(&mut self.recv_waiters))
            .flatten();
        let sw = (!self.closed && self.has_send_space(buf_len))
            .then(|| Self::pop_waiter(&mut self.send_waiters))
            .flatten();
        (rw, sw)
    }

    fn abort_waiter(
        &mut self,
        w: &mut Option<Arc<WaiterNode>>,
        is_send: bool,
        buf_len: usize,
    ) -> (Option<Waker>, Option<Waker>) {
        let Some((notified, old)) = self.take_waiter(w, is_send) else {
            return (None, None);
        };
        let relay = match (notified, is_send) {
            (true, true) if !self.closed && self.has_send_space(buf_len) => {
                Self::pop_waiter(&mut self.send_waiters)
            }
            (true, false) if buf_len > 0 => Self::pop_waiter(&mut self.recv_waiters),
            _ => None,
        };
        (old, relay)
    }

    fn close_event(&mut self, dec_send: bool, dec_recv: bool) -> (bool, Vec<Waker>) {
        if dec_send {
            self.sender_count = self.sender_count.saturating_sub(1);
        }
        if dec_recv {
            self.receiver_count = self.receiver_count.saturating_sub(1);
        }
        let should_close = match (dec_send, dec_recv) {
            (true, false) => self.sender_count == 0 && !self.closed,
            (false, true) => self.receiver_count == 0,
            _ => !self.closed,
        };
        if !should_close {
            return (false, Vec::new());
        }
        self.closed = true;
        let mut out = Vec::with_capacity(self.send_waiters.len() + self.recv_waiters.len());
        while let Some(w) = Self::pop_waiter(&mut self.send_waiters) {
            out.push(w);
        }
        while let Some(w) = Self::pop_waiter(&mut self.recv_waiters) {
            out.push(w);
        }
        (true, out)
    }

    fn finish_op(old_waker: Option<Waker>, w1: Option<Waker>, w2: Option<Waker>) {
        drop(old_waker);
        if let Some(w) = w1 {
            w.wake();
        }
        if let Some(w) = w2 {
            w.wake();
        }
    }

    fn wake_all(wakers: Vec<Waker>) {
        for w in wakers {
            w.wake();
        }
    }

    fn fmt_endpoint(
        name: &str,
        len: usize,
        cap: Option<usize>,
        closed: bool,
        f: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        f.debug_struct(name)
            .field("len", &len)
            .field("capacity", &cap)
            .field("closed", &closed)
            .finish()
    }
}

struct ChannelInner<T> {
    state: Mutex<(ChannelControl, VecDeque<T>)>,
}

impl<T> ChannelInner<T> {
    fn pair(
        cap: Option<usize>,
        full_mode: BoundedChannelFullMode,
    ) -> (ChannelSender<T>, ChannelReceiver<T>) {
        let ctrl = ChannelControl {
            send_waiters: VecDeque::new(),
            recv_waiters: VecDeque::new(),
            sender_count: 1,
            receiver_count: 1,
            closed: false,
            capacity: cap,
            full_mode,
            next_id: 0,
        };
        let inner = Arc::new(Self {
            state: Mutex::new((ctrl, VecDeque::new())),
        });
        let tx = ChannelSender {
            inner: Arc::clone(&inner),
        };
        (tx, ChannelReceiver { inner })
    }

    fn clone_endpoint(this: &Arc<Self>, is_send: bool) -> Arc<Self> {
        let mut g = this.state.lock();
        if is_send {
            g.0.sender_count = g.0.sender_count.saturating_add(1);
        } else {
            g.0.receiver_count = g.0.receiver_count.saturating_add(1);
        }
        drop(g);
        Arc::clone(this)
    }

    fn apply_send_plan(
        ctrl: &mut ChannelControl,
        buf: &mut VecDeque<T>,
        plan: SendPlan,
        item: T,
    ) -> (Option<T>, Option<Waker>, Option<Waker>) {
        match plan {
            SendPlan::PushBack => {
                buf.push_back(item);
                let (w1, w2) = ctrl.notify_waiters(buf.len());
                (None, w1, w2)
            }
            SendPlan::EvictAndPush { oldest } => {
                let evicted = if oldest {
                    buf.pop_front()
                } else {
                    buf.pop_back()
                };
                buf.push_back(item);
                let rw = ChannelControl::pop_waiter(&mut ctrl.recv_waiters);
                (evicted, rw, None)
            }
            SendPlan::DropWrite | SendPlan::Closed | SendPlan::Blocked => (Some(item), None, None),
        }
    }

    fn try_send(&self, item: T) -> Result<(), ChannelSendError<T>> {
        let (mut evicted, mut w1, mut w2) = (None, None, None);
        let res = {
            let mut guard = self.state.lock();
            let (ctrl, buf) = &mut *guard;
            match ctrl.prepare_send_plan(buf.len()) {
                SendPlan::Closed => Err(ChannelSendError::Closed(item)),
                SendPlan::Blocked => Err(ChannelSendError::Full(item)),
                other => {
                    (evicted, w1, w2) = Self::apply_send_plan(ctrl, buf, other, item);
                    Ok(())
                }
            }
        };
        drop(evicted);
        ChannelControl::finish_op(None, w1, w2);
        res
    }

    fn poll_send_fut(
        &self,
        item_slot: &mut Option<T>,
        waiter: &mut Option<Arc<WaiterNode>>,
        token: Option<&CancellationToken>,
        cx: &Context<'_>,
    ) -> Poll<Result<(), ChannelSendError<T>>> {
        let Some(item) = item_slot.take() else {
            return Poll::Ready(Ok(()));
        };
        if token.is_some_and(|t| t.register_waker(cx.waker())) {
            self.abort_waiter(waiter, true);
            return Poll::Ready(Err(ChannelSendError::Canceled(item)));
        }
        let (mut pending, mut evicted, mut w1, mut w2) = (None, None, None, None);
        let (res, old_waker) = {
            let mut guard = self.state.lock();
            let (ctrl, buf) = &mut *guard;
            match ctrl.prepare_send_plan(buf.len()) {
                SendPlan::Closed => {
                    let old = ctrl.detach_waiter(waiter, true);
                    (Poll::Ready(Err(ChannelSendError::Closed(item))), old)
                }
                SendPlan::Blocked => {
                    pending = Some(item);
                    let old = ctrl.register_waiter(waiter, true, cx.waker());
                    (Poll::Pending, old)
                }
                other => {
                    let old = ctrl.detach_waiter(waiter, true);
                    (evicted, w1, w2) = Self::apply_send_plan(ctrl, buf, other, item);
                    (Poll::Ready(Ok(())), old)
                }
            }
        };
        drop(evicted);
        ChannelControl::finish_op(old_waker, w1, w2);
        if let Some(val) = pending {
            if token.is_some_and(CancellationToken::is_cancellation_requested) {
                self.abort_waiter(waiter, true);
                return Poll::Ready(Err(ChannelSendError::Canceled(val)));
            }
            *item_slot = Some(val);
        }
        res
    }

    fn try_recv(&self) -> Result<T, ChannelRecvError> {
        let (mut w1, mut w2) = (None, None);
        let res = {
            let mut guard = self.state.lock();
            let (ctrl, buf) = &mut *guard;
            if let Some(item) = buf.pop_front() {
                (w1, w2) = ctrl.notify_waiters(buf.len());
                Ok(item)
            } else if ctrl.closed {
                Err(ChannelRecvError::Closed)
            } else {
                Err(ChannelRecvError::Empty)
            }
        };
        ChannelControl::finish_op(None, w1, w2);
        res
    }

    fn poll_recv_fut(
        &self,
        waiter: &mut Option<Arc<WaiterNode>>,
        token: Option<&CancellationToken>,
        cx: &Context<'_>,
    ) -> Poll<Result<T, ChannelRecvError>> {
        if token.is_some_and(|t| t.register_waker(cx.waker())) {
            self.abort_waiter(waiter, false);
            return Poll::Ready(Err(ChannelRecvError::Canceled));
        }
        let (mut w1, mut w2) = (None, None);
        let (poll_res, old_waker) = {
            let mut guard = self.state.lock();
            let (ctrl, buf) = &mut *guard;
            if let Some(item) = buf.pop_front() {
                let old = ctrl.detach_waiter(waiter, false);
                (w1, w2) = ctrl.notify_waiters(buf.len());
                (Poll::Ready(Ok(item)), old)
            } else if ctrl.closed {
                let old = ctrl.detach_waiter(waiter, false);
                (Poll::Ready(Err(ChannelRecvError::Closed)), old)
            } else {
                let old = ctrl.register_waiter(waiter, false, cx.waker());
                (Poll::Pending, old)
            }
        };
        ChannelControl::finish_op(old_waker, w1, w2);
        if poll_res.is_pending() && token.is_some_and(CancellationToken::is_cancellation_requested)
        {
            self.abort_waiter(waiter, false);
            return Poll::Ready(Err(ChannelRecvError::Canceled));
        }
        poll_res
    }

    fn abort_waiter(&self, waiter: &mut Option<Arc<WaiterNode>>, is_send: bool) {
        let (old_waker, relay) = {
            let mut guard = self.state.lock();
            let (ctrl, buf) = &mut *guard;
            ctrl.abort_waiter(waiter, is_send, buf.len())
        };
        ChannelControl::finish_op(old_waker, relay, None);
    }

    fn close(&self) -> bool {
        let (newly_closed, wakers) = self.state.lock().0.close_event(false, false);
        ChannelControl::wake_all(wakers);
        newly_closed
    }

    fn stats(&self) -> (usize, Option<usize>, bool) {
        let guard = self.state.lock();
        (guard.1.len(), guard.0.capacity, guard.0.closed)
    }
}

/// 無界・有界 MPMC 非同期チャネルを作成するファクトリ型
/// （.NET の `System.Threading.Channels.Channel` に相当）
pub struct Channel;

impl Channel {
    /// 容量制限のない無界 MPMC チャネルを生成します。
    pub fn create_unbounded<T>() -> (ChannelSender<T>, ChannelReceiver<T>) {
        ChannelInner::pair(None, BoundedChannelFullMode::Wait)
    }
    /// 指定容量（`Wait` モード）の有界 MPMC チャネルを生成します（`0` 指定時は `1` にクランプ）。
    pub fn create_bounded<T>(capacity: usize) -> (ChannelSender<T>, ChannelReceiver<T>) {
        Self::create_bounded_with_options(BoundedChannelOptions::new(capacity))
    }
    /// オプション指定で有界 MPMC チャネルを生成します（容量 `0` は最小 `1` にクランプ）。
    pub fn create_bounded_with_options<T>(
        options: BoundedChannelOptions,
    ) -> (ChannelSender<T>, ChannelReceiver<T>) {
        let cap = if options.capacity == 0 {
            1
        } else {
            options.capacity
        };
        ChannelInner::pair(Some(cap), options.full_mode)
    }
}

macro_rules! impl_channel_endpoint {
    ($ty:ident, $name:literal, $is_send:expr) => {
        impl<T> Clone for $ty<T> {
            fn clone(&self) -> Self {
                Self {
                    inner: ChannelInner::clone_endpoint(&self.inner, $is_send),
                }
            }
        }
        impl<T> fmt::Debug for $ty<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let (len, cap, closed) = self.inner.stats();
                ChannelControl::fmt_endpoint($name, len, cap, closed, f)
            }
        }
        impl<T> $ty<T> {
            /// チャネルをクローズします（既に閉じられていた場合は `false`）。
            pub fn close(&self) -> bool {
                self.inner.close()
            }
            /// チャネルが既に閉じられているかを返します。
            pub fn is_closed(&self) -> bool {
                self.inner.state.lock().0.closed
            }
            /// 現在バッファ内に待機している要素数を返します。
            pub fn len(&self) -> usize {
                self.inner.state.lock().1.len()
            }
            /// バッファが空であるかを返します。
            pub fn is_empty(&self) -> bool {
                self.inner.state.lock().1.is_empty()
            }
            /// 有界チャネルの容量（無界チャネルの場合は `None`）を返します。
            pub fn capacity(&self) -> Option<usize> {
                self.inner.state.lock().0.capacity
            }
        }
    };
}

/// チャネルへ要素を送信する側（`Clone` 対応 MPMC）
/// （.NET の `ChannelWriter<T>` に相当）
pub struct ChannelSender<T> {
    inner: Arc<ChannelInner<T>>,
}

impl_channel_endpoint!(ChannelSender, "ChannelSender", true);

impl<T> Drop for ChannelSender<T> {
    fn drop(&mut self) {
        let (_, wakers) = self.inner.state.lock().0.close_event(true, false);
        ChannelControl::wake_all(wakers);
    }
}

impl<T> ChannelSender<T> {
    /// 待機せずにチャネルへ要素を即時送信します。
    pub fn try_send(&self, item: T) -> Result<(), ChannelSendError<T>> {
        self.inner.try_send(item)
    }

    /// 要素をチャネルへ非同期で送信します（満杯 `Wait` 時は空きができるまで待機）。
    pub fn send_async(&self, item: T) -> SendFuture<'_, T> {
        SendFuture(SendFutureInner::new(self, None, item))
    }

    /// キャンセル監視付きで要素をチャネルへ非同期送信します（中断時は `Canceled(item)` を返却）。
    pub fn send_with_token_async<'a>(
        &'a self,
        item: T,
        token: &'a CancellationToken,
    ) -> CancellableSendFuture<'a, T> {
        CancellableSendFuture(SendFutureInner::new(self, Some(token), item))
    }
}

/// チャネルから要素を受信する側（`Clone` 対応 MPMC）
/// （.NET の `ChannelReader<T>` に相当）
pub struct ChannelReceiver<T> {
    inner: Arc<ChannelInner<T>>,
}

impl_channel_endpoint!(ChannelReceiver, "ChannelReceiver", false);

impl<T> Drop for ChannelReceiver<T> {
    fn drop(&mut self) {
        let mut drained = VecDeque::new();
        let wakers = {
            let mut guard = self.inner.state.lock();
            let (drop_buf, wakers) = guard.0.close_event(false, true);
            if drop_buf {
                drained = core::mem::take(&mut guard.1);
            }
            wakers
        };
        drop(drained);
        ChannelControl::wake_all(wakers);
    }
}

impl<T> ChannelReceiver<T> {
    /// 待機せずにチャネルから要素の即時受信を試みます。
    pub fn try_recv(&self) -> Result<T, ChannelRecvError> {
        self.inner.try_recv()
    }

    /// 要素を受信するまで非同期で待機します。
    pub fn recv_async(&self) -> RecvFuture<'_, T> {
        RecvFuture(RecvFutureInner::new(self, None))
    }

    /// キャンセル監視付きで要素を受信するまで非同期待機します。
    pub fn recv_with_token_async<'a>(
        &'a self,
        token: &'a CancellationToken,
    ) -> CancellableRecvFuture<'a, T> {
        CancellableRecvFuture(RecvFutureInner::new(self, Some(token)))
    }
}

struct SendFutureInner<'a, T> {
    sender: &'a ChannelSender<T>,
    token: Option<&'a CancellationToken>,
    item: Option<T>,
    waiter: Option<Arc<WaiterNode>>,
}

impl<'a, T> SendFutureInner<'a, T> {
    fn new(sender: &'a ChannelSender<T>, token: Option<&'a CancellationToken>, item: T) -> Self {
        Self {
            sender,
            token,
            item: Some(item),
            waiter: None,
        }
    }
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), ChannelSendError<T>>> {
        self.sender
            .inner
            .poll_send_fut(&mut self.item, &mut self.waiter, self.token, cx)
    }
}

impl<T> Drop for SendFutureInner<'_, T> {
    fn drop(&mut self) {
        self.sender.inner.abort_waiter(&mut self.waiter, true);
    }
}

struct RecvFutureInner<'a, T> {
    receiver: &'a ChannelReceiver<T>,
    token: Option<&'a CancellationToken>,
    waiter: Option<Arc<WaiterNode>>,
}

impl<'a, T> RecvFutureInner<'a, T> {
    fn new(receiver: &'a ChannelReceiver<T>, token: Option<&'a CancellationToken>) -> Self {
        Self {
            receiver,
            token,
            waiter: None,
        }
    }
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<T, ChannelRecvError>> {
        self.receiver
            .inner
            .poll_recv_fut(&mut self.waiter, self.token, cx)
    }
}

impl<T> Drop for RecvFutureInner<'_, T> {
    fn drop(&mut self) {
        self.receiver.inner.abort_waiter(&mut self.waiter, false);
    }
}

macro_rules! impl_channel_future {
    ($(#[$meta:meta])* $name:ident, $inner:ident, $out:ty) => {
        $(#[$meta])*
        pub struct $name<'a, T>($inner<'a, T>);
        impl<T> Unpin for $name<'_, T> {}
        impl<T> Future for $name<'_, T> {
            type Output = $out;
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                self.0.poll(cx)
            }
        }
    };
}

impl_channel_future!(
    /// `ChannelSender::send_async` が返す非同期送信待機 `Future`
    SendFuture, SendFutureInner, Result<(), ChannelSendError<T>>
);
impl_channel_future!(
    /// `ChannelSender::send_with_token_async` が返すキャンセル対応非同期送信待機 `Future`
    CancellableSendFuture, SendFutureInner, Result<(), ChannelSendError<T>>
);
impl_channel_future!(
    /// `ChannelReceiver::recv_async` が返す非同期受信待機 `Future`
    RecvFuture, RecvFutureInner, Result<T, ChannelRecvError>
);
impl_channel_future!(
    /// `ChannelReceiver::recv_with_token_async` が返すキャンセル対応非同期受信待機 `Future`
    CancellableRecvFuture, RecvFutureInner, Result<T, ChannelRecvError>
);
