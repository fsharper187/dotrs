use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;

use crate::baremetal_common::freelist_alloc;

use super::abi::{EFI_LOADER_DATA, is_error};
use super::{boot_services, is_boot_mode};

/// UEFI `BootServices->AllocatePool` とベアメタルフリーリストを透過切替するアロケータ。
pub struct UefiSystemAllocator;

unsafe impl GlobalAlloc for UefiSystemAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !is_boot_mode() {
            return freelist_alloc::alloc(layout);
        }

        let Some(bs) = boot_services() else {
            return freelist_alloc::alloc(layout);
        };

        let header_size = size_of::<usize>();
        let align = layout.align().max(header_size);
        let size = layout.size().max(1);
        let Some(extra) = align.checked_add(header_size) else {
            return ptr::null_mut();
        };
        let Some(total) = size.checked_add(extra) else {
            return ptr::null_mut();
        };

        let mut raw_ptr: *mut c_void = ptr::null_mut();
        let status = unsafe { ((*bs).allocate_pool)(EFI_LOADER_DATA, total, &mut raw_ptr) };
        if is_error(status) || raw_ptr.is_null() {
            return ptr::null_mut();
        }

        let raw_addr = raw_ptr as usize;
        let mask = align.wrapping_sub(1);
        let Some(sum) = raw_addr
            .checked_add(header_size)
            .and_then(|v| v.checked_add(mask))
        else {
            let _ = unsafe { ((*bs).free_pool)(raw_ptr) };
            return ptr::null_mut();
        };
        let aligned_addr = sum & !mask;
        unsafe {
            ptr::write((aligned_addr as *mut usize).sub(1), raw_addr);
        }
        aligned_addr as *mut u8
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        if !is_boot_mode() {
            freelist_alloc::dealloc(ptr, layout);
            return;
        }
        let Some(bs) = boot_services() else {
            freelist_alloc::dealloc(ptr, layout);
            return;
        };
        let raw_addr = unsafe { ptr::read((ptr as *const usize).sub(1)) };
        if raw_addr != 0 {
            let _ = unsafe { ((*bs).free_pool)(raw_addr as *mut c_void) };
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if !is_boot_mode() {
            return freelist_alloc::realloc(ptr, layout, new_size);
        }
        if ptr.is_null() {
            return match Layout::from_size_align(new_size, layout.align()) {
                Ok(new_layout) => unsafe { self.alloc(new_layout) },
                Err(_) => ptr::null_mut(),
            };
        }
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return ptr::null_mut();
        };
        let new_ptr = unsafe { self.alloc(new_layout) };
        if new_ptr.is_null() {
            return ptr::null_mut();
        }
        let copy_len = layout.size().min(new_size);
        if copy_len > 0 {
            unsafe {
                ptr::copy_nonoverlapping(ptr, new_ptr, copy_len);
                self.dealloc(ptr, layout);
            }
        }
        new_ptr
    }
}
