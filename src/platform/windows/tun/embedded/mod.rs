//! Rust Wintun userspace backend adapted from wintun-rs 0.0.6
//! (commit 6d46317a73f078d1422e9cf7ff04cd7930737f0c). See LICENSE-MIT.
//! The bundled amd64 driver package retains its original signed bytes.

pub(super) mod adapter;
pub(super) mod driver;
pub(super) mod logger;
mod namespace;
mod nci;
mod ntdll;
mod registry;
mod resource;
pub(super) mod session;
mod types;

pub(super) fn initialize() -> std::io::Result<()> {
    use std::sync::Once;
    static LEGACY_CLEANUP: Once = Once::new();
    if !namespace::init_security_objects() {
        return Err(std::io::Error::last_os_error());
    }
    LEGACY_CLEANUP.call_once(adapter::adapter_cleanup_legacy_devices);
    Ok(())
}
