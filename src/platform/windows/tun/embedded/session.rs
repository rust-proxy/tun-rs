use std::sync::atomic::{fence, Ordering};
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_HANDLE_EOF, ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS,
    ERROR_OUTOFMEMORY, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Memory::{VirtualAlloc, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE};
use windows_sys::Win32::System::Threading::CreateEventW;
use windows_sys::Win32::System::IO::DeviceIoControl;

use super::adapter::adapter_open_device_object;
use super::logger::{is_logger_active, log_last_error, log_msg};
use super::namespace::get_security_attributes;
use super::types::*;

// The driver uses a mask to wrap offsets in the shared ring.
fn ring_size(capacity: u32) -> Result<u32, u32> {
    if !(super::super::MIN_RING_CAPACITY..=super::super::MAX_RING_CAPACITY).contains(&capacity)
        || !capacity.is_power_of_two()
    {
        return Err(windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER);
    }
    Ok(tun_ring_size(capacity))
}

fn send_record_size(payload_len: u32) -> Option<u32> {
    (payload_len <= WINTUN_MAX_IP_PACKET_SIZE)
        .then(|| tun_align(std::mem::size_of::<TunPacket>() as u32 + payload_len))
}

fn wintun_start_session_inner(
    adapter: *mut WintunAdapter,
    capacity: u32,
) -> Result<*mut TunSession, u32> {
    if adapter.is_null() {
        return Err(ERROR_INVALID_DATA);
    }

    let ring_size = ring_size(capacity)?;
    let total_alloc_size = (ring_size as usize) * 2;

    let raw_region = unsafe {
        VirtualAlloc(
            std::ptr::null_mut(),
            total_alloc_size,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        ) as *mut u8
    };

    if raw_region.is_null() {
        let last_err = get_last_error();
        if is_logger_active() {
            log_last_error(&format!(
                "Failed to allocate ring memory (requested size: 0x{:x})",
                total_alloc_size
            ));
        }
        return Err(last_err);
    }
    let mut allocated_region = SafeVirtualAlloc::new(raw_region);

    let sec_attr = match get_security_attributes() {
        Some(sa) => sa,
        None => {
            return Err(ERROR_OUTOFMEMORY);
        }
    };

    let send_tail_ev = unsafe { CreateEventW(&sec_attr, 0, 0, std::ptr::null()) };
    if send_tail_ev.is_null() {
        return Err(log_last_error("Failed to create send event"));
    }
    let mut send_tail_moved = SafeHandle::new(send_tail_ev);

    let receive_tail_ev = unsafe { CreateEventW(&sec_attr, 0, 0, std::ptr::null()) };
    if receive_tail_ev.is_null() {
        return Err(log_last_error("Failed to create receive event"));
    }
    let mut receive_tail_moved = SafeHandle::new(receive_tail_ev);

    let handle_raw = unsafe { adapter_open_device_object(&*adapter) };
    if handle_raw == INVALID_HANDLE_VALUE || handle_raw.is_null() {
        log_msg(
            WintunLoggerLevel::Err,
            "Failed to open adapter device object",
        );
        return Err(get_last_error());
    }
    let mut handle = SafeHandle::new(handle_raw);

    let send_ring = allocated_region.as_ptr() as *mut TunRing;
    let receive_ring = unsafe { allocated_region.as_ptr().add(ring_size as usize) as *mut TunRing };

    let descriptor = TunRegisterRings {
        send: TunRingDescriptor {
            ring_size,
            ring: send_ring,
            tail_moved: send_tail_moved.raw(),
        },
        receive: TunRingDescriptor {
            ring_size,
            ring: receive_ring,
            tail_moved: receive_tail_moved.raw(),
        },
    };

    let mut bytes_returned: u32 = 0;
    let ioctl_res = unsafe {
        DeviceIoControl(
            handle.raw(),
            TUN_IOCTL_REGISTER_RINGS,
            &descriptor as *const _ as *const _,
            std::mem::size_of::<TunRegisterRings>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };

    if ioctl_res == 0 {
        return Err(log_last_error("Failed to register rings"));
    }

    let session = Box::new(TunSession {
        capacity,
        receive: Default::default(),
        send: Default::default(),
        descriptor: TunRegisterRings {
            send: TunRingDescriptor {
                ring_size,
                ring: send_ring,
                tail_moved: send_tail_moved.take(),
            },
            receive: TunRingDescriptor {
                ring_size,
                ring: receive_ring,
                tail_moved: receive_tail_moved.take(),
            },
        },
        handle: handle.take(),
        allocated_region: allocated_region.take(),
    });

    Ok(Box::into_raw(session))
}

pub fn wintun_start_session(adapter: *mut WintunAdapter, capacity: u32) -> *mut TunSession {
    match wintun_start_session_inner(adapter, capacity) {
        Ok(s) => s,
        Err(e) => {
            set_last_error(e);
            std::ptr::null_mut()
        }
    }
}

pub fn wintun_end_session(session_ptr: *mut TunSession) {
    if !session_ptr.is_null() {
        drop(unsafe { Box::from_raw(session_ptr) });
    }
}

pub fn wintun_get_read_wait_event(session_ptr: *mut TunSession) -> HANDLE {
    if session_ptr.is_null() {
        return std::ptr::null_mut();
    }
    unsafe { (*session_ptr).descriptor.send.tail_moved }
}

pub fn wintun_receive_packet(session_ptr: *mut TunSession, packet_size: *mut u32) -> *mut u8 {
    if session_ptr.is_null() || packet_size.is_null() {
        set_last_error(ERROR_INVALID_DATA);
        return std::ptr::null_mut();
    }

    let session = unsafe { &*session_ptr };
    let mut state = session.send.lock().unwrap_or_else(|e| e.into_inner());

    if state.head >= session.capacity {
        drop(state);
        set_last_error(ERROR_HANDLE_EOF);
        return std::ptr::null_mut();
    }

    let ring = unsafe { &*session.descriptor.send.ring };
    let buff_tail = ring.tail.load(Ordering::Acquire);

    if buff_tail >= session.capacity {
        drop(state);
        set_last_error(ERROR_HANDLE_EOF);
        return std::ptr::null_mut();
    }

    if state.head == buff_tail {
        drop(state);
        set_last_error(ERROR_NO_MORE_ITEMS);
        return std::ptr::null_mut();
    }

    let buff_content = tun_ring_wrap(buff_tail.wrapping_sub(state.head), session.capacity);
    if buff_content < std::mem::size_of::<TunPacket>() as u32 {
        drop(state);
        set_last_error(ERROR_INVALID_DATA);
        return std::ptr::null_mut();
    }

    let buff_packet = unsafe {
        (TunRing::data_ptr(session.descriptor.send.ring)).add(state.head as usize) as *mut TunPacket
    };

    let current_size = unsafe { (*buff_packet).size };
    if current_size > WINTUN_MAX_IP_PACKET_SIZE {
        drop(state);
        set_last_error(ERROR_INVALID_DATA);
        return std::ptr::null_mut();
    }

    let aligned_packet_size = tun_align(std::mem::size_of::<TunPacket>() as u32 + current_size);
    if aligned_packet_size > buff_content {
        drop(state);
        set_last_error(ERROR_INVALID_DATA);
        return std::ptr::null_mut();
    }

    unsafe { *packet_size = current_size };
    state.head = tun_ring_wrap(state.head + aligned_packet_size, session.capacity);
    state.packets_to_release += 1;
    drop(state);
    unsafe { TunPacket::data_ptr(buff_packet) }
}

pub fn wintun_release_receive_packet(session_ptr: *mut TunSession, packet: *const u8) {
    if session_ptr.is_null() || packet.is_null() {
        return;
    }

    let session = unsafe { &*session_ptr };
    let mut state = session.send.lock().unwrap_or_else(|e| e.into_inner());

    let released_buff_packet = unsafe { TunPacket::from_data_ptr(packet) };
    unsafe {
        (*released_buff_packet).size |= TUN_PACKET_RELEASE;
    }

    while state.packets_to_release > 0 {
        let buff_packet = unsafe {
            (TunRing::data_ptr(session.descriptor.send.ring)).add(state.head_release as usize)
                as *const TunPacket
        };

        let current_size = unsafe { (*buff_packet).size };
        if (current_size & TUN_PACKET_RELEASE) == 0 {
            break;
        }

        let aligned_packet_size = tun_align(
            std::mem::size_of::<TunPacket>() as u32 + (current_size & !TUN_PACKET_RELEASE),
        );
        state.head_release =
            tun_ring_wrap(state.head_release + aligned_packet_size, session.capacity);
        state.packets_to_release -= 1;
    }

    let ring = unsafe { &*session.descriptor.send.ring };
    ring.head.store(state.head_release, Ordering::Release);
}

pub fn wintun_allocate_send_packet(session_ptr: *mut TunSession, packet_size: u32) -> *mut u8 {
    if session_ptr.is_null() {
        set_last_error(ERROR_INVALID_DATA);
        return std::ptr::null_mut();
    }

    let session = unsafe { &*session_ptr };
    let mut state = session.receive.lock().unwrap_or_else(|e| e.into_inner());

    if state.tail >= session.capacity {
        drop(state);
        set_last_error(ERROR_HANDLE_EOF);
        return std::ptr::null_mut();
    }

    let Some(aligned_packet_size) = send_record_size(packet_size) else {
        drop(state);
        set_last_error(ERROR_INVALID_DATA);
        return std::ptr::null_mut();
    };
    let ring = unsafe { &*session.descriptor.receive.ring };
    let buff_head = ring.head.load(Ordering::Acquire);

    if buff_head >= session.capacity {
        drop(state);
        set_last_error(ERROR_HANDLE_EOF);
        return std::ptr::null_mut();
    }

    let buff_space = tun_ring_wrap(
        buff_head
            .wrapping_sub(state.tail)
            .wrapping_sub(TUN_ALIGNMENT),
        session.capacity,
    );

    if aligned_packet_size > buff_space {
        drop(state);
        set_last_error(ERROR_BUFFER_OVERFLOW);
        return std::ptr::null_mut();
    }

    let buff_packet = unsafe {
        (TunRing::data_ptr(session.descriptor.receive.ring)).add(state.tail as usize)
            as *mut TunPacket
    };

    unsafe {
        (*buff_packet).size = packet_size | TUN_PACKET_RELEASE;
    }
    state.tail = tun_ring_wrap(state.tail + aligned_packet_size, session.capacity);
    state.packets_to_release += 1;
    drop(state);
    unsafe { TunPacket::data_ptr(buff_packet) }
}

pub fn wintun_send_packet(session_ptr: *mut TunSession, packet: *const u8) {
    if session_ptr.is_null() || packet.is_null() {
        return;
    }

    let session = unsafe { &*session_ptr };
    let mut state = session.receive.lock().unwrap_or_else(|e| e.into_inner());

    let released_buff_packet = unsafe { TunPacket::from_data_ptr(packet) };
    unsafe {
        (*released_buff_packet).size &= !TUN_PACKET_RELEASE;
    }

    while state.packets_to_release > 0 {
        let buff_packet = unsafe {
            (TunRing::data_ptr(session.descriptor.receive.ring)).add(state.tail_release as usize)
                as *const TunPacket
        };

        let current_size = unsafe { (*buff_packet).size };
        if (current_size & TUN_PACKET_RELEASE) != 0 {
            break;
        }

        let aligned_packet_size = tun_align(std::mem::size_of::<TunPacket>() as u32 + current_size);
        state.tail_release =
            tun_ring_wrap(state.tail_release + aligned_packet_size, session.capacity);
        state.packets_to_release -= 1;
    }

    let ring = unsafe { &*session.descriptor.receive.ring };
    let cur_tail = ring.tail.load(Ordering::Relaxed);
    if cur_tail != state.tail_release {
        ring.tail.store(state.tail_release, Ordering::Release);
        fence(Ordering::SeqCst);

        let alertable = ring.alertable.load(Ordering::Acquire);
        if alertable != 0 {
            unsafe { SetEvent(session.descriptor.receive.tail_moved) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_ring_sizes_match_the_supported_powers_of_two() {
        use super::super::super::{MAX_RING_CAPACITY, MIN_RING_CAPACITY};
        for capacity in [MIN_RING_CAPACITY, MAX_RING_CAPACITY] {
            assert_eq!(ring_size(capacity), Ok(tun_ring_size(capacity)));
        }
        for capacity in [
            0,
            MIN_RING_CAPACITY - 1,
            MIN_RING_CAPACITY + 1,
            MAX_RING_CAPACITY * 2,
        ] {
            assert!(ring_size(capacity).is_err());
        }
    }

    #[test]
    fn send_record_accepts_only_driver_sized_payloads() {
        assert_eq!(send_record_size(0), Some(4));
        assert_eq!(send_record_size(65535), Some(65540));
        assert_eq!(send_record_size(65536), None);
        assert_eq!(send_record_size(u32::MAX), None);
    }
}
