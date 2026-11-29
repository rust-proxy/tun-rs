#[cfg(all(feature = "wintun-embed", not(docsrs)))]
use super::embedded;
use super::{wintun_log, wintun_raw as raw};
use std::{io, sync::Arc};

pub(super) enum WintunApi {
    External(raw::wintun),
    #[cfg(all(feature = "wintun-embed", not(docsrs)))]
    Native,
}

// Keep the backend paired with its opaque handles for their entire lifetime.
// Only the native arm converts them back to the embedded backend's pointer types.
macro_rules! wintun_call {
    ($name:ident($($arg:ident: $ty:ty),* $(,)?) -> $result:ty, $native:expr) => {
        pub(super) unsafe fn $name(&self, $($arg: $ty),*) -> $result {
            unsafe {
                match self {
                    Self::External(dll) => dll.$name($($arg),*),
                    #[cfg(all(feature = "wintun-embed", not(docsrs)))]
                    Self::Native => $native,
                }
            }
        }
    };
}

#[allow(non_snake_case)]
impl WintunApi {
    pub(super) fn load(path: Option<&str>) -> io::Result<Arc<Self>> {
        #[cfg(all(feature = "wintun-embed", not(docsrs)))]
        if path.is_none() {
            embedded::initialize()?;
            return Ok(Arc::new(Self::Native));
        }
        // SAFETY: an explicit library must implement the Wintun ABI.
        let dll =
            unsafe { raw::wintun::new(path.unwrap_or("wintun.dll")) }.map_err(io::Error::other)?;
        Ok(Arc::new(Self::External(dll)))
    }

    pub(super) fn enable_logger(&self) {
        match self {
            Self::External(dll) => wintun_log::set_default_logger_if_unset(dll),
            #[cfg(all(feature = "wintun-embed", not(docsrs)))]
            Self::Native => embedded::logger::enable(),
        }
    }

    wintun_call!(
        WintunCreateAdapter(
            name: raw::LPCWSTR,
            kind: raw::LPCWSTR,
            guid: *const raw::GUID,
        ) -> raw::WINTUN_ADAPTER_HANDLE,
        {
            let guid = guid.as_ref().map(|id| windows_sys::core::GUID {
                data1: id.Data1,
                data2: id.Data2,
                data3: id.Data3,
                data4: id.Data4,
            });
            let id = guid.as_ref().map_or(std::ptr::null(), std::ptr::from_ref);
            embedded::adapter::wintun_create_adapter(name, kind, id).cast()
        }
    );
    wintun_call!(
        WintunOpenAdapter(name: raw::LPCWSTR) -> raw::WINTUN_ADAPTER_HANDLE,
        embedded::adapter::wintun_open_adapter(name).cast()
    );
    wintun_call!(
        WintunCloseAdapter(adapter: raw::WINTUN_ADAPTER_HANDLE) -> (),
        embedded::adapter::wintun_close_adapter(adapter.cast())
    );
    wintun_call!(
        WintunGetAdapterLUID(adapter: raw::WINTUN_ADAPTER_HANDLE, luid: *mut raw::NET_LUID) -> (),
        {
            (*luid).Value = embedded::adapter::adapter_luid(adapter.cast()).Value;
        }
    );
    wintun_call!(WintunDeleteDriver() -> raw::BOOL, i32::from(embedded::driver::wintun_delete_driver()));
    wintun_call!(WintunGetRunningDriverVersion() -> u32, embedded::driver::wintun_get_running_driver_version());
    wintun_call!(
        WintunStartSession(
            adapter: raw::WINTUN_ADAPTER_HANDLE,
            capacity: u32,
        ) -> raw::WINTUN_SESSION_HANDLE,
        embedded::session::wintun_start_session(adapter.cast(), capacity).cast()
    );
    wintun_call!(
        WintunEndSession(session: raw::WINTUN_SESSION_HANDLE) -> (),
        embedded::session::wintun_end_session(session.cast())
    );
    wintun_call!(
        WintunGetReadWaitEvent(session: raw::WINTUN_SESSION_HANDLE) -> raw::HANDLE,
        embedded::session::wintun_get_read_wait_event(session.cast())
    );
    wintun_call!(
        WintunReceivePacket(session: raw::WINTUN_SESSION_HANDLE, size: *mut u32) -> *mut u8,
        embedded::session::wintun_receive_packet(session.cast(), size)
    );
    wintun_call!(
        WintunReleaseReceivePacket(session: raw::WINTUN_SESSION_HANDLE, packet: *const u8) -> (),
        embedded::session::wintun_release_receive_packet(session.cast(), packet)
    );
    wintun_call!(
        WintunAllocateSendPacket(session: raw::WINTUN_SESSION_HANDLE, size: u32) -> *mut u8,
        embedded::session::wintun_allocate_send_packet(session.cast(), size)
    );
    wintun_call!(
        WintunSendPacket(session: raw::WINTUN_SESSION_HANDLE, packet: *const u8) -> (),
        embedded::session::wintun_send_packet(session.cast(), packet)
    );
}

#[cfg(all(test, feature = "wintun-embed"))]
mod tests {
    use super::WintunApi;

    #[test]
    fn explicit_missing_dll_propagates_load_error() {
        let path = std::env::temp_dir().join(format!("missing-wintun-{}.dll", std::process::id()));
        assert!(WintunApi::load(Some(path.to_str().unwrap())).is_err());
    }
}
