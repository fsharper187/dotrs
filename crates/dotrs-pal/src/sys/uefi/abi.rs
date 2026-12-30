use core::ffi::c_void;
use core::mem::offset_of;

pub type EfiStatus = usize;
pub type EfiHandle = *mut c_void;

pub const EFI_SUCCESS: EfiStatus = 0;
pub const EFI_ERROR_BIT: EfiStatus = 1usize << (usize::BITS - 1);
#[cfg(feature = "fs")]
pub const EFI_BUFFER_TOO_SMALL: EfiStatus = EFI_ERROR_BIT | 5;
#[cfg(feature = "fs")]
pub const EFI_NOT_FOUND: EfiStatus = EFI_ERROR_BIT | 14;
#[cfg(feature = "fs")]
pub const EFI_ACCESS_DENIED: EfiStatus = EFI_ERROR_BIT | 15;

pub const EFI_LOADER_DATA: u32 = 2;
pub const EFI_RESET_SHUTDOWN: u32 = 2;

#[cfg(feature = "fs")]
pub const EFI_FILE_MODE_READ: u64 = 0x0000_0000_0000_0001;
#[cfg(feature = "fs")]
pub const EFI_FILE_READ_ONLY: u64 = 0x0000_0000_0000_0001;
#[cfg(feature = "fs")]
pub const EFI_FILE_DIRECTORY: u64 = 0x0000_0000_0000_0010;

/// UEFI 規定の 128 ビット GUID
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EfiGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[cfg(feature = "fs")]
pub const EFI_LOADED_IMAGE_PROTOCOL_GUID: EfiGuid = EfiGuid {
    data1: 0x5B1B_31A1,
    data2: 0x9562,
    data3: 0x11D2,
    data4: [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

#[cfg(feature = "fs")]
pub const EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID: EfiGuid = EfiGuid {
    data1: 0x964E_5B22,
    data2: 0x6459,
    data3: 0x11D2,
    data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

#[cfg(feature = "fs")]
pub const EFI_FILE_INFO_GUID: EfiGuid = EfiGuid {
    data1: 0x0957_6E92,
    data2: 0x6D3F,
    data3: 0x11D2,
    data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

pub const EFI_RNG_PROTOCOL_GUID: EfiGuid = EfiGuid {
    data1: 0x3152_BCA5,
    data2: 0xEADE,
    data3: 0x433D,
    data4: [0x86, 0x2E, 0xC0, 0x1C, 0xDC, 0x29, 0x1F, 0x44],
};

#[inline]
pub const fn is_error(status: EfiStatus) -> bool {
    (status & EFI_ERROR_BIT) != 0
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EfiTableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EfiTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub pad1: u8,
    pub nanosecond: u32,
    pub time_zone: i16,
    pub daylight: u8,
    pub pad2: u8,
}

impl EfiTime {
    pub const fn zeroed() -> Self {
        Self {
            year: 0,
            month: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            pad1: 0,
            nanosecond: 0,
            time_zone: 0,
            daylight: 0,
            pad2: 0,
        }
    }
}

#[repr(C)]
pub struct EfiSimpleTextOutputProtocol {
    pub reset: *mut c_void, // [1]
    pub output_string:
        unsafe extern "efiapi" fn(*mut EfiSimpleTextOutputProtocol, *const u16) -> EfiStatus, // [2]
}

#[repr(C)]
pub struct EfiRuntimeServices {
    pub hdr: EfiTableHeader,
    pub get_time: unsafe extern "efiapi" fn(*mut EfiTime, *mut c_void) -> EfiStatus, // [1]
    pub set_time: *mut c_void,                                                       // [2]
    pub get_wakeup_time: *mut c_void,                                                // [3]
    pub set_wakeup_time: *mut c_void,                                                // [4]
    pub set_virtual_address_map: *mut c_void,                                        // [5]
    pub convert_pointer: *mut c_void,                                                // [6]
    pub get_variable: *mut c_void,                                                   // [7]
    pub get_next_variable_name: *mut c_void,                                         // [8]
    pub set_variable: *mut c_void,                                                   // [9]
    pub get_next_high_monotonic_count: *mut c_void,                                  // [10]
    pub reset_system: unsafe extern "efiapi" fn(u32, EfiStatus, usize, *const c_void) -> !, // [11]
}

#[repr(C)]
pub struct EfiBootServices {
    pub hdr: EfiTableHeader,
    pub raise_tpl: *mut c_void,      // [1]
    pub restore_tpl: *mut c_void,    // [2]
    pub allocate_pages: *mut c_void, // [3]
    pub free_pages: *mut c_void,     // [4]
    pub get_memory_map: *mut c_void, // [5]
    pub allocate_pool: unsafe extern "efiapi" fn(u32, usize, *mut *mut c_void) -> EfiStatus, // [6]
    pub free_pool: unsafe extern "efiapi" fn(*mut c_void) -> EfiStatus, // [7]
    pub create_event: *mut c_void,   // [8]
    pub set_timer: *mut c_void,      // [9]
    pub wait_for_event: *mut c_void, // [10]
    pub signal_event: *mut c_void,   // [11]
    pub close_event: *mut c_void,    // [12]
    pub check_event: *mut c_void,    // [13]
    pub install_protocol_interface: *mut c_void, // [14]
    pub reinstall_protocol_interface: *mut c_void, // [15]
    pub uninstall_protocol_interface: *mut c_void, // [16]
    pub handle_protocol:
        unsafe extern "efiapi" fn(EfiHandle, *const EfiGuid, *mut *mut c_void) -> EfiStatus, // [17]
    pub reserved: *mut c_void,       // [18]
    pub register_protocol_notify: *mut c_void, // [19]
    pub locate_handle: *mut c_void,  // [20]
    pub locate_device_path: *mut c_void, // [21]
    pub install_configuration_table: *mut c_void, // [22]
    pub load_image: *mut c_void,     // [23]
    pub start_image: *mut c_void,    // [24]
    pub exit: unsafe extern "efiapi" fn(EfiHandle, EfiStatus, usize, *const u16) -> EfiStatus, // [25]
    pub unload_image: *mut c_void,                            // [26]
    pub exit_boot_services: *mut c_void,                      // [27]
    pub get_next_monotonic_count: *mut c_void,                // [28]
    pub stall: unsafe extern "efiapi" fn(usize) -> EfiStatus, // [29]
    pub set_watchdog_timer: *mut c_void,                      // [30]
    pub connect_controller: *mut c_void,                      // [31]
    pub disconnect_controller: *mut c_void,                   // [32]
    pub open_protocol: *mut c_void,                           // [33]
    pub close_protocol: *mut c_void,                          // [34]
    pub open_protocol_information: *mut c_void,               // [35]
    pub protocols_per_handle: *mut c_void,                    // [36]
    pub locate_handle_buffer: *mut c_void,                    // [37]
    pub locate_protocol:
        unsafe extern "efiapi" fn(*const EfiGuid, *mut c_void, *mut *mut c_void) -> EfiStatus, // [38]
}

#[repr(C)]
pub struct EfiSystemTable {
    pub hdr: EfiTableHeader,
    pub firmware_vendor: *const u16,
    pub firmware_revision: u32,
    pub console_in_handle: EfiHandle,
    pub con_in: *mut c_void,
    pub console_out_handle: EfiHandle,
    pub con_out: *mut EfiSimpleTextOutputProtocol,
    pub standard_error_handle: EfiHandle,
    pub std_err: *mut EfiSimpleTextOutputProtocol,
    pub runtime_services: *mut EfiRuntimeServices,
    pub boot_services: *mut EfiBootServices,
    pub number_of_table_entries: usize,
    pub configuration_table: *mut c_void,
}

#[cfg(feature = "fs")]
#[repr(C)]
pub struct EfiLoadedImageProtocol {
    pub revision: u32,
    pub parent_handle: EfiHandle,
    pub system_table: *mut EfiSystemTable,
    pub device_handle: EfiHandle,
}

#[cfg(feature = "fs")]
#[repr(C)]
pub struct EfiSimpleFileSystemProtocol {
    pub revision: u64,
    pub open_volume: unsafe extern "efiapi" fn(
        *mut EfiSimpleFileSystemProtocol,
        *mut *mut EfiFileProtocol,
    ) -> EfiStatus,
}

#[cfg(feature = "fs")]
#[repr(C)]
pub struct EfiFileProtocol {
    pub revision: u64,
    pub open: unsafe extern "efiapi" fn(
        *mut EfiFileProtocol,
        *mut *mut EfiFileProtocol,
        *const u16,
        u64,
        u64,
    ) -> EfiStatus,
    pub close: unsafe extern "efiapi" fn(*mut EfiFileProtocol) -> EfiStatus,
    pub delete: *mut c_void,
    pub read: unsafe extern "efiapi" fn(*mut EfiFileProtocol, *mut usize, *mut c_void) -> EfiStatus,
    pub write: *mut c_void,
    pub get_position: unsafe extern "efiapi" fn(*mut EfiFileProtocol, *mut u64) -> EfiStatus,
    pub set_position: unsafe extern "efiapi" fn(*mut EfiFileProtocol, u64) -> EfiStatus,
    pub get_info: unsafe extern "efiapi" fn(
        *mut EfiFileProtocol,
        *const EfiGuid,
        *mut usize,
        *mut c_void,
    ) -> EfiStatus,
    pub set_info: *mut c_void,
    pub flush: *mut c_void,
}

#[cfg(feature = "fs")]
#[repr(C)]
pub struct EfiFileInfo {
    pub size: u64,
    pub file_size: u64,
    pub physical_size: u64,
    pub create_time: EfiTime,
    pub last_access_time: EfiTime,
    pub modification_time: EfiTime,
    pub attribute: u64,
}

#[repr(C)]
pub struct EfiRngProtocol {
    pub get_info: *mut c_void,
    pub get_rng:
        unsafe extern "efiapi" fn(*mut EfiRngProtocol, *const EfiGuid, usize, *mut u8) -> EfiStatus,
}

// UEFI Spec 2.10 の 64 ビット ABI オフセットをコンパイル時に厳密検証（パニック系マクロ不使用）
#[cfg(target_pointer_width = "64")]
const _: () = {
    const fn check_eq(actual: usize, expected: usize) -> usize {
        actual - expected
    }
    let _ = [(); check_eq(offset_of!(EfiBootServices, allocate_pool), 24 + 5 * 8)];
    let _ = [(); check_eq(offset_of!(EfiBootServices, free_pool), 24 + 6 * 8)];
    let _ = [(); check_eq(offset_of!(EfiBootServices, handle_protocol), 24 + 16 * 8)];
    let _ = [(); check_eq(offset_of!(EfiBootServices, reserved), 24 + 17 * 8)];
    let _ = [(); check_eq(offset_of!(EfiBootServices, exit), 24 + 24 * 8)];
    let _ = [(); check_eq(offset_of!(EfiBootServices, stall), 24 + 28 * 8)];
    let _ = [(); check_eq(offset_of!(EfiBootServices, locate_protocol), 24 + 37 * 8)];
    let _ = [(); check_eq(offset_of!(EfiRuntimeServices, get_time), 24)];
    let _ = [(); check_eq(offset_of!(EfiRuntimeServices, reset_system), 24 + 10 * 8)];
    let _ = [(); check_eq(offset_of!(EfiSimpleTextOutputProtocol, output_string), 8)];
    #[cfg(feature = "fs")]
    let _ = [(); check_eq(offset_of!(EfiLoadedImageProtocol, device_handle), 24)];
    let _ = [(); check_eq(core::mem::size_of::<EfiTime>(), 16)];
    #[cfg(feature = "fs")]
    let _ = [(); check_eq(core::mem::size_of::<EfiFileInfo>(), 80)];
};
