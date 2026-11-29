use super::logger::log_msg;
use super::namespace::get_security_attributes;
use super::types::WintunLoggerLevel;
use crate::platform::windows::ffi::string_from_guid;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;
use windows_sys::core::GUID;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{SetupCopyOEMInfW, SPOST_NONE};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_OUTOFMEMORY, GENERIC_WRITE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY,
};
use windows_sys::Win32::System::Com::CoCreateGuid;
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;

const FILES: [(&str, &[u8]); 3] = [
    ("wintun.cat", include_bytes!("driver/wintun.cat")),
    ("wintun.sys", include_bytes!("driver/wintun.sys")),
    ("wintun.inf", include_bytes!("driver/wintun.inf")),
];

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn staging_directory(security: &SECURITY_ATTRIBUTES) -> io::Result<PathBuf> {
    let mut windows = [0u16; 260];
    let len = unsafe { GetWindowsDirectoryW(windows.as_mut_ptr(), windows.len() as u32) } as usize;
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    if len >= windows.len() {
        return Err(io::Error::from_raw_os_error(
            ERROR_INSUFFICIENT_BUFFER as i32,
        ));
    }
    let mut id = GUID::from_u128(0);
    let hr = unsafe { CoCreateGuid(&mut id) };
    if hr < 0 {
        return Err(io::Error::from_raw_os_error(hr));
    }

    let path = PathBuf::from(OsString::from_wide(&windows[..len]))
        .join("Temp")
        .join(string_from_guid(&id)?);
    if unsafe { CreateDirectoryW(wide_path(&path).as_ptr(), security) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(path)
}

fn write_resource(path: &Path, bytes: &[u8], security: &SECURITY_ATTRIBUTES) -> io::Result<()> {
    let handle = unsafe {
        CreateFileW(
            wide_path(path).as_ptr(),
            GENERIC_WRITE,
            0,
            security,
            CREATE_NEW,
            FILE_ATTRIBUTE_TEMPORARY,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // CreateFileW returns a new, exclusively owned file handle.
    unsafe { File::from_raw_handle(handle) }.write_all(bytes)
}

pub(super) fn install() -> io::Result<()> {
    let security = get_security_attributes()
        .ok_or_else(|| io::Error::from_raw_os_error(ERROR_OUTOFMEMORY as i32))?;
    let dir = scopeguard::guard(staging_directory(&security)?, |path| {
        for (name, _) in FILES {
            let _ = std::fs::remove_file(path.join(name));
        }
        let _ = std::fs::remove_dir(path);
    });
    for (name, bytes) in FILES {
        write_resource(&dir.join(name), bytes, &security)?;
    }
    log_msg(WintunLoggerLevel::Info, "Installing driver");
    let inf = wide_path(&dir.join("wintun.inf"));
    // SetupAPI validates the catalog and copies the driver package into the Driver Store.
    if unsafe {
        SetupCopyOEMInfW(
            inf.as_ptr(),
            ptr::null(),
            SPOST_NONE,
            0,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
