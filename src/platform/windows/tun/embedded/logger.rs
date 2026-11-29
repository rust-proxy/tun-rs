use super::ntdll::NtQueryKey;
use super::types::{
    from_wide_null, get_last_error, set_last_error, WintunLoggerLevel, HKEY, MAX_REG_PATH,
};
use std::sync::atomic::{AtomicBool, Ordering};

static ENABLED: AtomicBool = AtomicBool::new(false);

pub fn enable() {
    ENABLED.store(true, Ordering::Relaxed);
}

pub fn is_logger_active() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

pub fn log_msg(level: WintunLoggerLevel, message: &str) -> u32 {
    let code = get_last_error();
    if is_logger_active() {
        super::super::wintun_log::log_message(level as _, message);
        set_last_error(code);
    }
    code
}

pub fn log_error(error: u32, prefix: &str) -> u32 {
    if is_logger_active() {
        let saved = get_last_error();
        let message = std::io::Error::from_raw_os_error(error as i32);
        log_msg(
            WintunLoggerLevel::Err,
            &format!("{prefix}: {message} ({error:#010x})"),
        );
        set_last_error(saved);
    }
    error
}

pub fn log_last_error(prefix: &str) -> u32 {
    log_error(get_last_error(), prefix)
}

pub fn get_registry_key_path(key: HKEY) -> String {
    let last_error = get_last_error();
    if key.is_null() {
        return "<null>".to_string();
    }

    #[repr(C)]
    struct KeyNameBuf {
        name_length: u32,
        name: [u16; MAX_REG_PATH],
    }

    let mut buf = KeyNameBuf {
        name_length: 0,
        name: [0; MAX_REG_PATH],
    };
    let mut size: u32 = 0;

    let status = unsafe {
        NtQueryKey(
            key as _,
            3, // KeyNameInformation
            &mut buf as *mut _ as *mut _,
            std::mem::size_of::<KeyNameBuf>() as u32,
            &mut size,
        )
    };

    set_last_error(last_error);

    if status == 0 && buf.name_length > 0 {
        let chars_len = (buf.name_length as usize / 2).min(MAX_REG_PATH);
        from_wide_null(&buf.name[..chars_len])
    } else {
        format!("0x{:p}", key)
    }
}
