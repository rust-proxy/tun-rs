use std::ffi::c_void;
use std::sync::atomic::{AtomicI32, AtomicU32};
pub use windows_sys::core::GUID;
pub use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    SetupDiDestroyDeviceInfoList, HDEVINFO, SP_DEVINFO_DATA,
};
pub use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
pub use windows_sys::Win32::System::Memory::{VirtualFree, MEM_RELEASE};
pub use windows_sys::Win32::System::Registry::RegCloseKey;

pub use windows_sys::core::BOOL;
pub use windows_sys::Win32::System::Registry::HKEY;

pub const WINTUN_MAX_IP_PACKET_SIZE: u32 = 0xFFFF; // 65535
pub const ERROR_VERSION_PARSE_ERROR: u32 = 777;
pub const ERROR_INVALID_DATATYPE: u32 = 1804;

#[inline(always)]
pub fn set_last_error(err: u32) {
    unsafe { windows_sys::Win32::Foundation::SetLastError(err) };
}

#[inline(always)]
pub fn get_last_error() -> u32 {
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

pub const MAX_ADAPTER_NAME: usize = 128;
pub const MAX_DEVICE_ID_LEN: usize = 200;
pub const MAX_REG_PATH: usize = 256;
pub const MAX_GUID_STRING_LEN: usize = 39;
pub const TUN_PACKET_RELEASE: u32 = 0x80000000;
pub const TUN_ALIGNMENT: u32 = std::mem::size_of::<u32>() as u32;

pub const INVALID_HDEVINFO: HDEVINFO = -1isize;

pub const CR_SUCCESS: u32 = 0;
pub const DN_HAS_PROBLEM: u32 = 0x00000400;
pub const CM_PROB_DISABLED: u32 = 22;

pub use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Get_DevNode_Status;

#[inline(always)]
pub fn new_dev_info_data() -> SP_DEVINFO_DATA {
    SP_DEVINFO_DATA {
        cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
        ClassGuid: GUID::from_u128(0),
        DevInst: 0,
        Reserved: 0,
    }
}

pub fn enum_device_info(dev_info: HDEVINFO) -> impl Iterator<Item = SP_DEVINFO_DATA> {
    (0..)
        .map_while(move |index| crate::platform::windows::ffi::enum_device_info(dev_info, index))
        .flatten()
}

pub use windows_sys::Win32::Foundation::LocalFree;
pub use windows_sys::Win32::System::Threading::{OpenProcessToken, ReleaseMutex, SetEvent};

pub use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    SetupDiGetDevicePropertyW, SetupDiSetDevicePropertyW,
};
pub use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
pub use windows_sys::Win32::System::Com::{CLSIDFromString, CoCreateGuid, StringFromGUID2};
pub use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;

#[inline(always)]
pub const fn tun_align(size: u32) -> u32 {
    (size + (TUN_ALIGNMENT - 1)) & !(TUN_ALIGNMENT - 1)
}

pub const TUN_MAX_PACKET_SIZE: u32 =
    tun_align(std::mem::size_of::<TunPacket>() as u32 + WINTUN_MAX_IP_PACKET_SIZE);

#[inline(always)]
pub const fn tun_ring_size(capacity: u32) -> u32 {
    std::mem::size_of::<TunRing>() as u32 + capacity + (TUN_MAX_PACKET_SIZE - TUN_ALIGNMENT)
}

#[inline(always)]
pub const fn tun_ring_wrap(value: u32, capacity: u32) -> u32 {
    value & (capacity - 1)
}

// IOCTL = CTL_CODE(51820U, 0x970U, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
pub const TUN_IOCTL_REGISTER_RINGS: u32 = (51820 << 16) | (3 << 14) | (0x970 << 2);

#[repr(C)]
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum WintunLoggerLevel {
    Info = 0,
    Warn = 1,
    Err = 2,
}

pub use windows_sys::Win32::Foundation::DEVPROPKEY as DevPropKey;

pub(super) use super::super::adapter::DEVPKEY_Wintun_Name as DEVPKEY_WINTUN_NAME;
pub(super) use crate::platform::windows::device::GUID_NETWORK_ADAPTER as GUID_DEVCLASS_NET;
pub use windows_sys::Win32::Devices::DeviceQuery::{
    DevCloseObjectQuery, DEVPROP_FILTER_EXPRESSION, DEVPROP_OPERATOR_EQUALS,
    DEVPROP_OPERATOR_EQUALS_IGNORE_CASE, HDEVQUERY,
};
pub use windows_sys::Win32::Devices::Enumeration::Pnp::{
    SWDeviceCapabilitiesDriverRequired, SWDeviceCapabilitiesNoDisplayInUI, HSWDEVICE,
    SW_DEVICE_CREATE_INFO,
};
pub use windows_sys::Win32::Devices::Properties::{
    DEVPKEY_DeviceInterface_ClassGuid as DEVPKEY_DEVICE_INTERFACE_CLASS_GUID,
    DEVPKEY_DeviceInterface_Enabled as DEVPKEY_DEVICE_INTERFACE_ENABLED,
    DEVPKEY_Device_ClassGuid as DEVPKEY_DEVICE_CLASS_GUID,
    DEVPKEY_Device_DeviceDesc as DEVPKEY_DEVICE_DEVICE_DESC,
    DEVPKEY_Device_FriendlyName as DEVPKEY_DEVICE_FRIENDLY_NAME,
    DEVPKEY_Device_InstanceId as DEVPKEY_DEVICE_INSTANCE_ID,
    DEVPKEY_Device_ProblemCode as DEVPKEY_DEVICE_PROBLEM_CODE,
    DEVPKEY_Device_ProblemStatus as DEVPKEY_DEVICE_PROBLEM_STATUS, DEVPROPCOMPKEY, DEVPROPERTY,
    DEVPROP_STORE_SYSTEM, DEVPROP_TYPE_BOOLEAN, DEVPROP_TYPE_GUID, DEVPROP_TYPE_INT32,
    DEVPROP_TYPE_NTSTATUS, DEVPROP_TYPE_STRING, DEVPROP_TYPE_UINT32,
};
pub const GUID_DEVINTERFACE_NET: GUID = GUID::from_u128(0xcac88484_7515_4c03_82e6_71a87abac361);
pub const DEVPROP_TRUE: i8 = -1;

pub fn system_property(
    key: DevPropKey,
    ty: u32,
    buffer: *const c_void,
    size: usize,
) -> DEVPROPERTY {
    DEVPROPERTY {
        CompKey: DEVPROPCOMPKEY {
            Key: key,
            Store: DEVPROP_STORE_SYSTEM,
            LocaleName: std::ptr::null(),
        },
        Type: ty,
        BufferSize: size as u32,
        Buffer: buffer.cast_mut(),
    }
}

pub fn filter(operator: u32, property: DEVPROPERTY) -> DEVPROP_FILTER_EXPRESSION {
    DEVPROP_FILTER_EXPRESSION {
        Operator: operator,
        Property: property,
    }
}

pub fn create_info(
    instance_id: *const u16,
    hardware_ids: *const u16,
    description: *const u16,
) -> SW_DEVICE_CREATE_INFO {
    SW_DEVICE_CREATE_INFO {
        cbSize: std::mem::size_of::<SW_DEVICE_CREATE_INFO>() as u32,
        pszInstanceId: instance_id,
        pszzHardwareIds: hardware_ids,
        pszDeviceDescription: description,
        CapabilityFlags: (SWDeviceCapabilitiesNoDisplayInUI | SWDeviceCapabilitiesDriverRequired)
            as u32,
        ..Default::default()
    }
}

#[inline(always)]
pub fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

#[repr(C)]
pub struct TunPacket {
    pub size: u32,
}

impl TunPacket {
    #[inline(always)]
    pub unsafe fn data_ptr(ptr: *mut TunPacket) -> *mut u8 {
        unsafe { (ptr as *mut u8).add(std::mem::size_of::<TunPacket>()) }
    }

    #[inline(always)]
    pub unsafe fn from_data_ptr(data: *const u8) -> *mut TunPacket {
        unsafe { (data as *mut u8).sub(std::mem::size_of::<TunPacket>()) as *mut TunPacket }
    }
}

#[repr(C)]
pub struct TunRing {
    pub head: AtomicU32,
    pub tail: AtomicU32,
    pub alertable: AtomicI32,
}

impl TunRing {
    #[inline(always)]
    pub unsafe fn data_ptr(ptr: *mut TunRing) -> *mut u8 {
        unsafe { (ptr as *mut u8).add(std::mem::size_of::<TunRing>()) }
    }
}

pub struct SafeHandle(pub HANDLE);

impl SafeHandle {
    pub fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    #[inline]
    pub fn null() -> Self {
        Self(std::ptr::null_mut())
    }

    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut HANDLE {
        &mut self.0
    }

    #[inline]
    pub fn is_invalid(&self) -> bool {
        self.0.is_null() || self.0 == INVALID_HANDLE_VALUE
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }

    pub fn take(&mut self) -> HANDLE {
        let h = self.0;
        self.0 = std::ptr::null_mut();
        h
    }
}

impl Drop for SafeHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

pub struct NamespaceMutex(pub HANDLE);

impl NamespaceMutex {
    #[inline]
    pub fn new(handle: HANDLE) -> Self {
        Self(handle)
    }
}

impl Drop for NamespaceMutex {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                ReleaseMutex(self.0);
                CloseHandle(self.0);
            }
        }
    }
}

pub use crate::platform::windows::ffi::decode_utf16 as from_wide_null;

#[inline]
pub unsafe fn wide_str_len(ptr: *const u16) -> usize {
    if ptr.is_null() {
        return 0;
    }
    let mut len = 0;
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    len
}

#[inline]
pub unsafe fn from_wide_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe { widestring::U16CStr::from_ptr_str(ptr) }.to_string_lossy()
}

#[inline]
pub fn get_adapter_wintun_name(dev_info: HDEVINFO, dev_info_data: &SP_DEVINFO_DATA) -> String {
    super::super::adapter::get_device_name(dev_info, dev_info_data)
        .unwrap_or_else(|_| "<unknown>".into())
}

unsafe extern "C" {
    fn _wcsicmp(string1: *const u16, string2: *const u16) -> i32;
}

#[inline]
pub unsafe fn wide_eq_ignore_case(a: *const u16, b: *const u16) -> bool {
    if a.is_null() || b.is_null() {
        return a == b;
    }
    unsafe { _wcsicmp(a, b) == 0 }
}

pub fn adapter_has_wintun_name(
    dev_info: HDEVINFO,
    dev_info_data: &SP_DEVINFO_DATA,
    expected_name: *const u16,
) -> bool {
    let mut prop_type: u32 = 0;
    let mut name_buf = [0u16; MAX_ADAPTER_NAME];
    let ok = unsafe {
        SetupDiGetDevicePropertyW(
            dev_info,
            dev_info_data,
            &DEVPKEY_WINTUN_NAME,
            &mut prop_type,
            name_buf.as_mut_ptr() as _,
            (MAX_ADAPTER_NAME * 2) as u32,
            std::ptr::null_mut(),
            0,
        )
    };
    if ok == 0 || prop_type != DEVPROP_TYPE_STRING {
        return false;
    }
    unsafe { wide_eq_ignore_case(name_buf.as_ptr(), expected_name) }
}

pub struct SafeVirtualAlloc {
    ptr: *mut u8,
}

impl SafeVirtualAlloc {
    pub fn new(ptr: *mut u8) -> Self {
        Self { ptr }
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }

    pub fn take(&mut self) -> *mut u8 {
        let p = self.ptr;
        self.ptr = std::ptr::null_mut();
        p
    }
}

impl Drop for SafeVirtualAlloc {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { VirtualFree(self.ptr as _, 0, MEM_RELEASE) };
        }
    }
}

pub struct DeviceInfoSet(pub HDEVINFO);

impl DeviceInfoSet {
    #[inline]
    pub fn new(handle: HDEVINFO) -> Self {
        Self(handle)
    }

    #[inline]
    pub fn is_invalid(&self) -> bool {
        self.0 == INVALID_HDEVINFO || self.0 == 0
    }

    #[inline]
    pub fn raw(&self) -> HDEVINFO {
        self.0
    }

    #[inline]
    pub fn take(&mut self) -> HDEVINFO {
        let h = self.0;
        self.0 = 0;
        h
    }
}

impl Drop for DeviceInfoSet {
    fn drop(&mut self) {
        if self.0 != INVALID_HDEVINFO && self.0 != 0 {
            unsafe { SetupDiDestroyDeviceInfoList(self.0) };
        }
    }
}

pub struct DevQuery(pub HDEVQUERY);

impl DevQuery {
    #[inline]
    pub fn new(h: HDEVQUERY) -> Self {
        Self(h)
    }

    #[inline]
    pub fn as_mut_raw(&mut self) -> *mut HDEVQUERY {
        &mut self.0
    }
}

impl Drop for DevQuery {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { DevCloseObjectQuery(self.0) };
        }
    }
}

pub struct RegKey(pub HKEY);

impl RegKey {
    #[inline]
    pub fn new(key: HKEY) -> Self {
        Self(key)
    }

    #[inline]
    pub fn raw(&self) -> HKEY {
        self.0
    }
}

impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { RegCloseKey(self.0) };
        }
    }
}

#[repr(C)]
pub struct TunRingDescriptor {
    pub ring_size: u32,
    pub ring: *mut TunRing,
    pub tail_moved: HANDLE,
}

#[repr(C)]
pub struct TunRegisterRings {
    pub send: TunRingDescriptor,
    pub receive: TunRingDescriptor,
}

#[derive(Default)]
pub struct SessionReceiveState {
    pub tail: u32,
    pub tail_release: u32,
    pub packets_to_release: u32,
}

#[derive(Default)]
pub struct SessionSendState {
    pub head: u32,
    pub head_release: u32,
    pub packets_to_release: u32,
}

pub struct TunSession {
    pub capacity: u32,
    pub receive: std::sync::Mutex<SessionReceiveState>,
    pub send: std::sync::Mutex<SessionSendState>,
    pub descriptor: TunRegisterRings,
    pub handle: HANDLE,
    pub allocated_region: *mut u8,
}

impl Drop for TunSession {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
                CloseHandle(self.handle);
            }
            if !self.descriptor.send.tail_moved.is_null() {
                CloseHandle(self.descriptor.send.tail_moved);
            }
            if !self.descriptor.receive.tail_moved.is_null() {
                CloseHandle(self.descriptor.receive.tail_moved);
            }
            if !self.allocated_region.is_null() {
                VirtualFree(self.allocated_region as _, 0, MEM_RELEASE);
            }
        }
    }
}

pub struct WintunAdapter {
    pub sw_device: HSWDEVICE,
    pub dev_info: HDEVINFO,
    pub dev_info_data: SP_DEVINFO_DATA,
    pub interface_filename: Vec<u16>,
    pub cfg_instance_id: GUID,
    pub dev_instance_id: [u16; MAX_DEVICE_ID_LEN],
    pub luid_index: u32,
    pub if_type: u32,
}

impl Default for WintunAdapter {
    fn default() -> Self {
        Self {
            sw_device: std::ptr::null_mut(),
            dev_info: 0,
            dev_info_data: new_dev_info_data(),
            interface_filename: Vec::new(),
            cfg_instance_id: GUID::from_u128(0),
            dev_instance_id: [0; MAX_DEVICE_ID_LEN],
            luid_index: 0,
            if_type: 0,
        }
    }
}
