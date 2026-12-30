use core::alloc::Layout;
use core::mem::{align_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::runtime_ext::{RuntimeError, RuntimeErrorKind};

const MIN_HEAP_BYTES: usize = 64;
const HDR_ALIGN: usize = 16;

#[repr(C, align(16))]
struct BlockHeader {
    /// ヘッダ自身を含むブロック全体のバイト長
    total_size: usize,
    /// 空きブロックなら 1、使用中なら 0
    is_free: usize,
    next: *mut BlockHeader,
    prev: *mut BlockHeader,
}

const HDR_SIZE: usize = size_of::<BlockHeader>();
const PTR_SIZE: usize = size_of::<usize>();
const MIN_SPLIT_SIZE: usize = HDR_SIZE + HDR_ALIGN;

static LOCK: AtomicBool = AtomicBool::new(false);
static HEAP_START: AtomicUsize = AtomicUsize::new(0);
static HEAP_END: AtomicUsize = AtomicUsize::new(0);
static INITIALIZED: AtomicBool = AtomicBool::new(false);

struct LockGuard;

impl LockGuard {
    fn acquire() -> Self {
        while LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            crate::arch::cpu_relax();
        }
        Self
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
    }
}

// LOCK が排他制御を行うため、LOCK 保持中のみ HEAP_HEAD にアクセスする。
static HEAP_HEAD: AtomicUsize = AtomicUsize::new(0);

#[inline]
const fn align_up(addr: usize, align: usize) -> Option<usize> {
    if align == 0 {
        return Some(addr);
    }
    let mask = align.wrapping_sub(1);
    match addr.checked_add(mask) {
        Some(sum) => Some(sum & !mask),
        None => None,
    }
}

#[inline]
const fn align_down(addr: usize, align: usize) -> usize {
    if align == 0 {
        addr
    } else {
        addr & !(align.wrapping_sub(1))
    }
}

#[inline]
pub fn is_heap_initialized() -> bool {
    INITIALIZED.load(Ordering::Acquire)
}

/// 指定アドレスが登録済みベアメタルヒープ領域 `[start, end)` 内にあるかを返します。
#[inline]
pub fn is_in_heap(addr: usize) -> bool {
    if !INITIALIZED.load(Ordering::Acquire) {
        return false;
    }
    let start = HEAP_START.load(Ordering::Acquire);
    let end = HEAP_END.load(Ordering::Acquire);
    addr >= start && addr < end
}

/// 静的バッファをベアメタル用フリーリストアロケータのヒープとして登録します。
pub fn init_heap(region: &'static mut [u8]) -> Result<(), RuntimeError> {
    if region.len() < MIN_HEAP_BYTES {
        return Err(RuntimeError::new(RuntimeErrorKind::InvalidInput));
    }

    let _guard = LockGuard::acquire();
    if INITIALIZED.load(Ordering::Relaxed) {
        return Err(RuntimeError::new(RuntimeErrorKind::AlreadyInitialized));
    }

    let raw_start = region.as_mut_ptr() as usize;
    let raw_end = raw_start
        .checked_add(region.len())
        .ok_or_else(|| RuntimeError::new(RuntimeErrorKind::InvalidInput))?;
    let Some(aligned_start) = align_up(raw_start, HDR_ALIGN) else {
        return Err(RuntimeError::new(RuntimeErrorKind::InvalidInput));
    };
    let aligned_end = align_down(raw_end, HDR_ALIGN);
    let usable_len = aligned_end.saturating_sub(aligned_start);
    if usable_len < MIN_SPLIT_SIZE {
        return Err(RuntimeError::new(RuntimeErrorKind::InvalidInput));
    }

    let head = aligned_start as *mut BlockHeader;
    unsafe {
        ptr::write(
            head,
            BlockHeader {
                total_size: usable_len,
                is_free: 1,
                next: ptr::null_mut(),
                prev: ptr::null_mut(),
            },
        );
    }

    let _ = align_of::<BlockHeader>();
    HEAP_START.store(aligned_start, Ordering::Release);
    HEAP_END.store(aligned_end, Ordering::Release);
    HEAP_HEAD.store(aligned_start, Ordering::Release);
    INITIALIZED.store(true, Ordering::Release);
    Ok(())
}

/// 指定レイアウト（任意の 2^N アライメント対応）でメモリを確保します。
pub fn alloc(layout: Layout) -> *mut u8 {
    if !INITIALIZED.load(Ordering::Acquire) {
        return ptr::null_mut();
    }
    let size = layout.size().max(1);
    let align = layout.align().max(PTR_SIZE);
    if !align.is_power_of_two() {
        return ptr::null_mut();
    }

    let _guard = LockGuard::acquire();
    let mut cur = HEAP_HEAD.load(Ordering::Relaxed) as *mut BlockHeader;

    while !cur.is_null() {
        let blk_start = cur as usize;
        let (blk_size, is_free, blk_next) = unsafe {
            let hdr = &*cur;
            (hdr.total_size, hdr.is_free, hdr.next)
        };

        if is_free == 0 {
            cur = blk_next;
            continue;
        }

        let Some(blk_end) = blk_start.checked_add(blk_size) else {
            cur = blk_next;
            continue;
        };
        let Some(min_user) = blk_start
            .checked_add(HDR_SIZE)
            .and_then(|v| v.checked_add(PTR_SIZE))
        else {
            cur = blk_next;
            continue;
        };
        let Some(user_addr) = align_up(min_user, align) else {
            cur = blk_next;
            continue;
        };
        let Some(user_end) = user_addr.checked_add(size) else {
            cur = blk_next;
            continue;
        };
        let Some(aligned_end) = align_up(user_end, HDR_ALIGN) else {
            cur = blk_next;
            continue;
        };
        if aligned_end > blk_end {
            cur = blk_next;
            continue;
        }

        // 前方に別ヘッダ＋ペイロード分以上の空きがある場合は先頭を分割して無駄を抑える
        let slot_addr = user_addr.saturating_sub(PTR_SIZE);
        let ideal_hdr = align_down(slot_addr, HDR_ALIGN).saturating_sub(HDR_SIZE);
        let target_blk =
            if ideal_hdr > blk_start && ideal_hdr.saturating_sub(blk_start) >= MIN_SPLIT_SIZE {
                let front_size = ideal_hdr.saturating_sub(blk_start);
                let new_blk = ideal_hdr as *mut BlockHeader;
                unsafe {
                    let old_next = (*cur).next;
                    ptr::write(
                        new_blk,
                        BlockHeader {
                            total_size: blk_end.saturating_sub(ideal_hdr),
                            is_free: 1,
                            next: old_next,
                            prev: cur,
                        },
                    );
                    if !old_next.is_null() {
                        (*old_next).prev = new_blk;
                    }
                    (*cur).total_size = front_size;
                    (*cur).next = new_blk;
                }
                new_blk
            } else {
                cur
            };

        let target_start = target_blk as usize;
        let target_end = target_start.saturating_add(unsafe { (*target_blk).total_size });
        let rem = target_end.saturating_sub(aligned_end);
        if rem >= MIN_SPLIT_SIZE {
            let tail = aligned_end as *mut BlockHeader;
            unsafe {
                let old_next = (*target_blk).next;
                ptr::write(
                    tail,
                    BlockHeader {
                        total_size: rem,
                        is_free: 1,
                        next: old_next,
                        prev: target_blk,
                    },
                );
                if !old_next.is_null() {
                    (*old_next).prev = tail;
                }
                (*target_blk).total_size = aligned_end.saturating_sub(target_start);
                (*target_blk).next = tail;
            }
        }

        unsafe {
            (*target_blk).is_free = 0;
            ptr::write(slot_addr as *mut usize, target_start);
        }
        return user_addr as *mut u8;
    }

    ptr::null_mut()
}

/// メモリを解放し、前後の物理的に隣接する空きブロックを結合します。
/// 登録済みヒープ領域外のポインタは破壊せず安全に無視（no-op）します。
pub fn dealloc(ptr: *mut u8, _layout: Layout) {
    if ptr.is_null() {
        return;
    }
    let user_addr = ptr as usize;
    if !is_in_heap(user_addr) {
        return;
    }
    let Some(slot_addr) = user_addr.checked_sub(PTR_SIZE) else {
        return;
    };
    if !is_in_heap(slot_addr) || !slot_addr.is_multiple_of(PTR_SIZE) {
        return;
    }

    let _guard = LockGuard::acquire();
    let start = HEAP_START.load(Ordering::Relaxed);
    let end = HEAP_END.load(Ordering::Relaxed);
    let hdr_addr = unsafe { ptr::read(slot_addr as *const usize) };
    if hdr_addr < start
        || hdr_addr.saturating_add(HDR_SIZE) > end
        || !hdr_addr.is_multiple_of(HDR_ALIGN)
    {
        return;
    }

    let blk = hdr_addr as *mut BlockHeader;
    unsafe {
        if (*blk).is_free != 0 {
            return;
        }
        (*blk).is_free = 1;

        // 後方空きブロックとの結合
        let next = (*blk).next;
        if !next.is_null()
            && (*next).is_free != 0
            && (blk as usize).saturating_add((*blk).total_size) == (next as usize)
        {
            (*blk).total_size = (*blk).total_size.saturating_add((*next).total_size);
            let after = (*next).next;
            (*blk).next = after;
            if !after.is_null() {
                (*after).prev = blk;
            }
        }

        // 前方空きブロックとの結合
        let prev = (*blk).prev;
        if !prev.is_null()
            && (*prev).is_free != 0
            && (prev as usize).saturating_add((*prev).total_size) == (blk as usize)
        {
            (*prev).total_size = (*prev).total_size.saturating_add((*blk).total_size);
            let after = (*blk).next;
            (*prev).next = after;
            if !after.is_null() {
                (*after).prev = prev;
            }
        }
    }
}

/// 既存領域を再確保します。旧ポインタが登録ヒープ範囲外の場合は新規確保とコピーのみ行い旧解放を無視します。
pub fn realloc(ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    if ptr.is_null() {
        return match Layout::from_size_align(new_size, layout.align()) {
            Ok(new_layout) => alloc(new_layout),
            Err(_) => ptr::null_mut(),
        };
    }
    let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
        return ptr::null_mut();
    };
    let new_ptr = alloc(new_layout);
    if new_ptr.is_null() {
        return ptr::null_mut();
    }
    let copy_len = layout.size().min(new_size);
    if copy_len > 0 {
        unsafe {
            ptr::copy_nonoverlapping(ptr, new_ptr, copy_len);
        }
    }
    if is_in_heap(ptr as usize) {
        dealloc(ptr, layout);
    }
    new_ptr
}
