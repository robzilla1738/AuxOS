#![allow(clippy::expect_used)]

use auxos_native_drivers::{
    DISPLAY_FRAME_BYTES, DISPLAY_HEIGHT, DISPLAY_MAX_BUFFERS, DISPLAY_WIDTH, DriverKind,
    DriverState, IoError, MAX_DRIVERS, MAX_USB_INPUT_EVENTS, NET_MAX_FRAME_BYTES, NET_TX_DEPTH,
    NVME_BACKING_SECTORS, NVME_QUEUE_DEPTH, NativeSupervisor, NvmePoll, PHYSICAL_BLOCKER_REASON,
    PHYSICAL_QUALIFICATION_STATUS, PowerState, QUALIFICATION_STATUS, QuarantineReason,
    ReclaimReport, ResourceUsage, RestartPolicy, SECTOR_SIZE, TASK_ID, UsbDeviceInfo,
    UsbDeviceKind, UsbInputEvent, UsbInputEventKind, WIRED_NET_MAC, WIRED_NET_MTU, digest_bytes,
};

fn supervisor(max_restarts: u8, window_ticks: u64, backoff_ticks: u64) -> NativeSupervisor {
    let mut supervisor = NativeSupervisor::new(RestartPolicy {
        max_restarts,
        window_ticks,
        backoff_ticks,
    })
    .expect("valid simulated restart policy");
    supervisor
        .bring_up_all()
        .expect("bring up all simulated drivers");
    supervisor
}

fn check_nvme_block_requests() {
    let mut sup = supervisor(3, 100, 5);
    let nvme = sup.handle(DriverKind::Nvme).expect("nvme handle");
    let usb = sup.handle(DriverKind::UsbInput).expect("usb handle");
    assert_eq!(nvme.kind(), DriverKind::Nvme);
    assert_eq!(nvme.generation(), 1);
    assert_eq!(sup.nvme_status(usb), Err(IoError::HandleKindMismatch));

    let initial = sup.nvme_status(nvme).expect("nvme status");
    assert_eq!(initial.queue_depth, NVME_QUEUE_DEPTH);
    assert_eq!(initial.backing_sectors, NVME_BACKING_SECTORS);
    assert_eq!(initial.queue_used, 0);
    assert_eq!(sup.resource_usage(DriverKind::Nvme), ResourceUsage::ZERO);

    let mut data = [0u8; 2 * SECTOR_SIZE];
    for (index, byte) in data.iter_mut().enumerate() {
        *byte = u8::try_from((index * 7 + 3) % 256).expect("byte fits");
    }
    let write_id = sup
        .nvme_submit_write(nvme, 3, &data, 10)
        .expect("submit write");
    assert_eq!(write_id, 1);
    let mut scratch = [0u8; 2 * SECTOR_SIZE];
    assert_eq!(
        sup.nvme_poll(nvme, write_id, &mut scratch),
        Ok(NvmePoll::Pending)
    );
    let tick = sup.advance_ticks(1).expect("complete write");
    assert_eq!(tick.completed_operations, 1);
    assert_eq!(tick.timed_out_operations, 0);
    assert_eq!(
        sup.nvme_poll(nvme, write_id, &mut scratch),
        Ok(NvmePoll::Completed { bytes: data.len() })
    );
    let after_write = sup.nvme_status(nvme).expect("nvme status");
    assert_eq!(after_write.writes_committed, 1);
    assert_eq!(after_write.queue_used, 0);
    assert_eq!(sup.resource_usage(DriverKind::Nvme), ResourceUsage::ZERO);

    let read_id = sup.nvme_submit_read(nvme, 3, 2, 10).expect("submit read");
    assert_eq!(read_id, 2);
    assert_eq!(
        sup.nvme_poll(nvme, read_id, &mut scratch),
        Ok(NvmePoll::Pending)
    );
    assert_eq!(
        sup.advance_ticks(1)
            .expect("complete read")
            .completed_operations,
        1
    );
    let mut tiny = [0u8; 4];
    assert_eq!(
        sup.nvme_poll(nvme, read_id, &mut tiny),
        Err(IoError::BufferTooSmall)
    );
    let mut read_back = [0u8; 2 * SECTOR_SIZE];
    assert_eq!(
        sup.nvme_poll(nvme, read_id, &mut read_back),
        Ok(NvmePoll::Completed { bytes: data.len() })
    );
    assert_eq!(read_back.as_slice(), data.as_slice());

    let flush_id = sup.nvme_submit_flush(nvme, 10).expect("submit flush");
    assert_eq!(flush_id, 3);
    assert_eq!(
        sup.advance_ticks(1)
            .expect("complete flush")
            .completed_operations,
        1
    );
    let mut empty = [0u8; 0];
    assert_eq!(
        sup.nvme_poll(nvme, flush_id, &mut empty),
        Ok(NvmePoll::Completed { bytes: 0 })
    );
    let status = sup.nvme_status(nvme).expect("nvme status");
    assert_eq!(status.flushes_completed, 1);
    assert_eq!(status.requests_submitted, 3);
    assert_eq!(status.requests_completed, 3);

    assert_eq!(
        sup.nvme_submit_read(nvme, 0, 0, 10),
        Err(IoError::NvmeInvalidLength)
    );
    assert_eq!(
        sup.nvme_submit_read(nvme, 0, 5, 10),
        Err(IoError::NvmeInvalidLength)
    );
    assert_eq!(
        sup.nvme_submit_read(nvme, NVME_BACKING_SECTORS - 1, 2, 10),
        Err(IoError::NvmeOutOfRange)
    );
    assert_eq!(
        sup.nvme_submit_read(nvme, u64::MAX, 1, 10),
        Err(IoError::NvmeOutOfRange)
    );
    assert_eq!(
        sup.nvme_submit_read(nvme, 0, 1, 0),
        Err(IoError::InvalidArgument)
    );
    assert_eq!(
        sup.nvme_submit_write(nvme, 0, &[0u8; 100], 10),
        Err(IoError::NvmeInvalidLength)
    );
    assert_eq!(
        sup.sim_nvme_set_latency(nvme, 0),
        Err(IoError::InvalidArgument)
    );
    assert_eq!(
        sup.nvme_poll(nvme, 999, &mut empty),
        Err(IoError::NvmeInvalidRequest)
    );

    for index in 0..NVME_QUEUE_DEPTH {
        let id = sup
            .nvme_submit_read(nvme, 0, 1, 10)
            .expect("fill bounded queue");
        assert_eq!(id, u32::try_from(index + 4).expect("id fits"));
    }
    assert_eq!(
        sup.nvme_submit_read(nvme, 0, 1, 10),
        Err(IoError::NvmeQueueFull)
    );
    let full = sup.resource_usage(DriverKind::Nvme);
    assert_eq!(full.pending_operations, NVME_QUEUE_DEPTH as u32);
    assert_eq!(
        full.reserved_bytes,
        u64::try_from(NVME_QUEUE_DEPTH * SECTOR_SIZE).expect("bytes fit")
    );

    let restart = sup
        .restart_driver(DriverKind::Nvme)
        .expect("restart nvme driver");
    assert_eq!(restart.kind, DriverKind::Nvme);
    assert_eq!(restart.generation, 2);
    assert_eq!(
        restart.reclaimed.pending_operations,
        NVME_QUEUE_DEPTH as u32
    );
    assert_eq!(restart.reclaimed.reserved_bytes, full.reserved_bytes);
    assert_eq!(sup.resource_usage(DriverKind::Nvme), ResourceUsage::ZERO);
    assert_eq!(sup.nvme_status(nvme), Err(IoError::StaleHandle));

    let next_nvme = sup.handle(DriverKind::Nvme).expect("new nvme handle");
    assert_eq!(next_nvme.generation(), 2);
    let read_after_restart = sup
        .nvme_submit_read(next_nvme, 3, 2, 10)
        .expect("read persisted namespace");
    assert_eq!(
        sup.advance_ticks(1)
            .expect("complete read")
            .completed_operations,
        1
    );
    let mut persisted = [0u8; 2 * SECTOR_SIZE];
    assert_eq!(
        sup.nvme_poll(next_nvme, read_after_restart, &mut persisted),
        Ok(NvmePoll::Completed { bytes: data.len() })
    );
    assert_eq!(persisted.as_slice(), data.as_slice());
}

fn check_usb_attach_detach_unplug_restart() {
    let mut sup = supervisor(3, 100, 5);
    let usb = sup.handle(DriverKind::UsbInput).expect("usb handle");
    let nvme = sup.handle(DriverKind::Nvme).expect("nvme handle");
    assert_eq!(sup.usb_status(nvme), Err(IoError::HandleKindMismatch));
    let initial = sup.usb_status(usb).expect("usb status");
    assert_eq!(initial.attached, [None, None]);
    assert_eq!(initial.queued_events, 0);
    assert_eq!(initial.queue_capacity, MAX_USB_INPUT_EVENTS);

    let keyboard = sup
        .sim_usb_attach(usb, UsbDeviceKind::Keyboard)
        .expect("attach keyboard");
    let mouse = sup
        .sim_usb_attach(usb, UsbDeviceKind::Mouse)
        .expect("attach mouse");
    assert_eq!(keyboard, 1);
    assert_eq!(mouse, 2);
    assert_eq!(
        sup.sim_usb_attach(usb, UsbDeviceKind::Keyboard),
        Err(IoError::UsbDeviceLimit)
    );
    let status = sup.usb_status(usb).expect("usb status");
    assert_eq!(status.attaches, 2);
    assert_eq!(
        status.attached[0],
        Some(UsbDeviceInfo {
            id: keyboard,
            kind: UsbDeviceKind::Keyboard
        })
    );
    assert_eq!(
        status.attached[1],
        Some(UsbDeviceInfo {
            id: mouse,
            kind: UsbDeviceKind::Mouse
        })
    );

    let key_press = UsbInputEventKind::Key {
        code: 30,
        pressed: true,
    };
    let key_release = UsbInputEventKind::Key {
        code: 30,
        pressed: false,
    };
    let move_event = UsbInputEventKind::PointerMove { dx: -3, dy: 4 };
    assert_eq!(
        sup.sim_usb_input(usb, 99, key_press),
        Err(IoError::UsbDeviceNotAttached)
    );
    assert_eq!(sup.sim_usb_input(usb, keyboard, key_press), Ok(()));
    assert_eq!(sup.sim_usb_input(usb, mouse, move_event), Ok(()));
    assert_eq!(sup.sim_usb_input(usb, keyboard, key_release), Ok(()));
    assert_eq!(sup.resource_usage(DriverKind::UsbInput).queued_items, 3);

    let detach = sup.sim_usb_detach(usb, keyboard).expect("unplug keyboard");
    assert_eq!(detach.device_id, keyboard);
    assert_eq!(detach.queued_events_purged, 2);
    let queued = sup.usb_poll_input(usb).expect("poll input");
    assert_eq!(
        queued,
        Some(UsbInputEvent {
            device_id: mouse,
            input: move_event
        })
    );
    assert_eq!(sup.usb_poll_input(usb).expect("empty poll"), None);
    assert_eq!(
        sup.sim_usb_detach(usb, keyboard),
        Err(IoError::UsbDeviceNotAttached)
    );
    let status = sup.usb_status(usb).expect("usb status");
    assert_eq!(status.detaches, 1);
    assert_eq!(status.events_purged, 2);
    assert_eq!(status.events_delivered, 1);
    assert_eq!(status.reports_received, 3);
    assert_eq!(status.attached[0], None);
    assert_eq!(
        status.attached[1],
        Some(UsbDeviceInfo {
            id: mouse,
            kind: UsbDeviceKind::Mouse
        })
    );

    for code in 0..MAX_USB_INPUT_EVENTS {
        let key = UsbInputEventKind::Key {
            code: u8::try_from(code).expect("code fits"),
            pressed: true,
        };
        assert_eq!(sup.sim_usb_input(usb, mouse, key), Ok(()));
    }
    assert_eq!(
        sup.sim_usb_input(
            usb,
            mouse,
            UsbInputEventKind::Button {
                button: 0,
                pressed: true
            }
        ),
        Err(IoError::UsbInputQueueFull)
    );

    let restart = sup
        .restart_driver(DriverKind::UsbInput)
        .expect("restart usb driver");
    assert_eq!(restart.generation, 2);
    assert_eq!(restart.reclaimed.queued_items, MAX_USB_INPUT_EVENTS as u32);
    assert_eq!(
        sup.resource_usage(DriverKind::UsbInput),
        ResourceUsage::ZERO
    );
    assert_eq!(sup.usb_status(usb), Err(IoError::StaleHandle));

    let next_usb = sup.handle(DriverKind::UsbInput).expect("new usb handle");
    assert_eq!(next_usb.generation(), 2);
    let status = sup.usb_status(next_usb).expect("usb status");
    assert_eq!(status.attached[0], None);
    assert_eq!(
        status.attached[1],
        Some(UsbDeviceInfo {
            id: mouse,
            kind: UsbDeviceKind::Mouse
        })
    );
    assert_eq!(status.queued_events, 0);
    let button = UsbInputEventKind::Button {
        button: 1,
        pressed: true,
    };
    assert_eq!(sup.sim_usb_input(next_usb, mouse, button), Ok(()));
    assert_eq!(
        sup.usb_poll_input(next_usb).expect("poll after restart"),
        Some(UsbInputEvent {
            device_id: mouse,
            input: button
        })
    );

    let keyboard_again = sup
        .sim_usb_attach(next_usb, UsbDeviceKind::Keyboard)
        .expect("reattach keyboard");
    assert_eq!(keyboard_again, 3);
    assert_ne!(keyboard_again, keyboard);
    let second_restart = sup
        .restart_driver(DriverKind::UsbInput)
        .expect("second usb restart");
    assert_eq!(second_restart.generation, 3);
    let third_handle = sup.handle(DriverKind::UsbInput).expect("third usb handle");
    assert_eq!(third_handle.generation(), 3);
    let status = sup.usb_status(third_handle).expect("usb status");
    assert_eq!(
        status.attached[0],
        Some(UsbDeviceInfo {
            id: keyboard_again,
            kind: UsbDeviceKind::Keyboard
        })
    );
    assert_eq!(
        status.attached[1],
        Some(UsbDeviceInfo {
            id: mouse,
            kind: UsbDeviceKind::Mouse
        })
    );
    assert_eq!(
        sup.resource_usage(DriverKind::UsbInput),
        ResourceUsage::ZERO
    );
}

fn check_wired_net_link_queues_restart() {
    let mut sup = supervisor(2, 50, 4);
    let net = sup.handle(DriverKind::WiredNet).expect("net handle");
    let status = sup.net_status(net).expect("net status");
    assert!(status.link_up);
    assert_eq!(status.mac, WIRED_NET_MAC);
    assert_eq!(status.mtu, WIRED_NET_MTU);
    assert_eq!(status.tx_queue_capacity, NET_TX_DEPTH);
    assert_eq!(status.tx_queued, 0);
    assert_eq!(status.rx_queued, 0);

    let too_long = [7u8; NET_MAX_FRAME_BYTES + 1];
    assert_eq!(sup.net_transmit(net, &[], 10), Err(IoError::NetFrameEmpty));
    assert_eq!(
        sup.net_transmit(net, &too_long, 10),
        Err(IoError::NetFrameTooLarge)
    );
    assert_eq!(
        sup.net_transmit(net, b"x", 0),
        Err(IoError::InvalidArgument)
    );
    assert_eq!(sup.sim_net_receive(net, &[]), Err(IoError::NetFrameEmpty));
    assert_eq!(
        sup.sim_net_receive(net, &too_long),
        Err(IoError::NetFrameTooLarge)
    );
    assert_eq!(
        sup.sim_net_set_tx_latency(net, 0),
        Err(IoError::InvalidArgument)
    );

    let frame_a = [0xA1u8; 12];
    let frame_b = b"hello-net";
    assert_eq!(sup.sim_net_receive(net, &frame_a), Ok(()));
    assert_eq!(sup.sim_net_receive(net, frame_b), Ok(()));
    assert_eq!(sup.resource_usage(DriverKind::WiredNet).queued_items, 2);
    let mut small = [0u8; 4];
    assert_eq!(
        sup.net_receive(net, &mut small),
        Err(IoError::BufferTooSmall)
    );
    let mut out = [0u8; NET_MAX_FRAME_BYTES];
    assert_eq!(sup.net_receive(net, &mut out), Ok(Some(frame_a.len())));
    assert_eq!(out.get(..frame_a.len()), Some(frame_a.as_slice()));
    assert_eq!(sup.net_receive(net, &mut out), Ok(Some(frame_b.len())));
    assert_eq!(out.get(..frame_b.len()), Some(&frame_b[..]));
    assert_eq!(sup.net_receive(net, &mut out), Ok(None));
    assert_eq!(
        sup.resource_usage(DriverKind::WiredNet),
        ResourceUsage::ZERO
    );

    let payloads = [
        [1u8, 2, 3, 4],
        [5, 6, 7, 8],
        [9, 10, 11, 12],
        [13, 14, 15, 16],
    ];
    for (index, payload) in payloads.iter().enumerate() {
        let id = sup
            .net_transmit(net, payload, 10)
            .expect("enqueue bounded frame");
        assert_eq!(id, u32::try_from(index + 1).expect("id fits"));
    }
    assert_eq!(
        sup.net_transmit(net, b"overflow", 10),
        Err(IoError::NetQueueFull)
    );
    let full = sup.resource_usage(DriverKind::WiredNet);
    assert_eq!(full.pending_operations, NET_TX_DEPTH as u32);
    assert_eq!(
        full.reserved_bytes,
        u64::try_from(NET_TX_DEPTH * 4).expect("bytes fit")
    );
    let tick = sup.advance_ticks(1).expect("complete transmits");
    assert_eq!(tick.completed_operations, NET_TX_DEPTH as u32);
    let status = sup.net_status(net).expect("net status");
    assert_eq!(status.tx_queued, 0);
    assert_eq!(status.frames_transmitted, NET_TX_DEPTH as u64);
    assert_eq!(status.last_tx_len, Some(4));
    assert_eq!(
        status.last_tx_digest,
        Some(digest_bytes(&payloads[NET_TX_DEPTH - 1]))
    );
    let last_id = u32::try_from(NET_TX_DEPTH).expect("id fits");
    assert_eq!(status.last_tx_id, Some(last_id));
    assert_eq!(
        sup.resource_usage(DriverKind::WiredNet),
        ResourceUsage::ZERO
    );

    let pending_tx = b"pending-tx";
    let queued_rx = b"queued-rx";
    let tx_id = sup
        .net_transmit(net, pending_tx, 10)
        .expect("pending tx before link loss");
    assert_eq!(tx_id, 5);
    assert_eq!(sup.sim_net_receive(net, queued_rx), Ok(()));
    let link_loss = sup.sim_net_set_link(net, false).expect("unplug cable");
    assert!(!link_loss.link_up);
    assert_eq!(link_loss.tx_dropped, 1);
    assert_eq!(link_loss.rx_dropped, 1);
    assert_eq!(
        link_loss.bytes_dropped,
        u64::try_from(pending_tx.len() + queued_rx.len()).expect("bytes fit")
    );
    assert_eq!(
        sup.resource_usage(DriverKind::WiredNet),
        ResourceUsage::ZERO
    );
    assert_eq!(
        sup.net_transmit(net, b"down", 10),
        Err(IoError::NetLinkDown)
    );
    assert_eq!(sup.sim_net_receive(net, b"down"), Err(IoError::NetLinkDown));
    assert_eq!(sup.net_receive(net, &mut out), Err(IoError::NetLinkDown));
    let repeat_down = sup.sim_net_set_link(net, false).expect("repeat link down");
    assert_eq!(repeat_down.tx_dropped, 0);
    assert_eq!(repeat_down.rx_dropped, 0);
    assert_eq!(repeat_down.bytes_dropped, 0);
    assert!(
        sup.sim_net_set_link(net, true)
            .expect("replug cable")
            .link_up
    );
    let status = sup.net_status(net).expect("net status");
    assert_eq!(status.tx_dropped, 1);
    assert_eq!(status.rx_dropped, 1);

    let restart_payload = b"restart-me";
    let _pending = sup
        .net_transmit(net, restart_payload, 10)
        .expect("tx reclaimed by restart");
    let restart = sup
        .restart_driver(DriverKind::WiredNet)
        .expect("restart net driver");
    assert_eq!(restart.generation, 2);
    assert_eq!(restart.reclaimed.pending_operations, 1);
    assert_eq!(
        restart.reclaimed.reserved_bytes,
        u64::try_from(restart_payload.len()).expect("bytes fit")
    );
    assert_eq!(
        sup.resource_usage(DriverKind::WiredNet),
        ResourceUsage::ZERO
    );
    assert_eq!(sup.net_status(net), Err(IoError::StaleHandle));
    let next_net = sup.handle(DriverKind::WiredNet).expect("new net handle");
    assert_eq!(next_net.generation(), 2);
    assert!(sup.net_status(next_net).expect("net status").link_up);

    let _link_down = sup
        .sim_net_set_link(next_net, false)
        .expect("link down before restart");
    let second_restart = sup
        .restart_driver(DriverKind::WiredNet)
        .expect("second net restart");
    assert_eq!(second_restart.generation, 3);
    let third_net = sup.handle(DriverKind::WiredNet).expect("third net handle");
    assert!(!sup.net_status(third_net).expect("net status").link_up);
    assert!(
        sup.sim_net_set_link(third_net, true)
            .expect("link up")
            .link_up
    );
    assert_eq!(sup.sim_net_set_tx_latency(third_net, 10), Ok(()));
    let slow_id = sup
        .net_transmit(third_net, b"slow", 3)
        .expect("slow transmit");
    assert!(slow_id > 0);
    let timeout_tick = sup.advance_ticks(3).expect("net timeout tick");
    assert_eq!(timeout_tick.timed_out_operations, 1);
    assert_eq!(timeout_tick.reclaimed.pending_operations, 1);
    assert_eq!(timeout_tick.reclaimed.reserved_bytes, 4);
    let status = sup.driver_status(DriverKind::WiredNet);
    assert_eq!(status.state, DriverState::PendingRestart);
    assert_eq!(status.timeouts, 1);
    assert_eq!(status.resources, ResourceUsage::ZERO);
    assert_eq!(status.pending_restart_at, Some(sup.now_ticks() + 4));
    assert_eq!(sup.net_status(third_net), Err(IoError::DriverNotReady));
    let restart_tick = sup.advance_ticks(4).expect("net automatic restart");
    assert_eq!(restart_tick.restart_count, 1);
    assert_eq!(restart_tick.restarted[0], Some(DriverKind::WiredNet));
    let fourth_net = sup.handle(DriverKind::WiredNet).expect("fourth net handle");
    assert_eq!(fourth_net.generation(), 4);
    assert_eq!(sup.net_status(third_net), Err(IoError::StaleHandle));
    let status = sup.net_status(fourth_net).expect("net status");
    assert!(status.link_up);
    assert_eq!(status.tx_latency_ticks, 10);
}

fn check_display_scanout_fences_reclamation() {
    let mut sup = supervisor(2, 50, 4);
    let display = sup.handle(DriverKind::Display).expect("display handle");
    let initial = sup.display_status(display).expect("display status");
    assert_eq!(initial.width, DISPLAY_WIDTH);
    assert_eq!(initial.height, DISPLAY_HEIGHT);
    assert_eq!(initial.max_buffers, DISPLAY_MAX_BUFFERS);
    assert_eq!(initial.allocated_buffers, 0);
    assert_eq!(initial.pending_scanouts, 0);

    let buffer_a = sup
        .display_allocate_buffer(display)
        .expect("allocate buffer a");
    let buffer_b = sup
        .display_allocate_buffer(display)
        .expect("allocate buffer b");
    let buffer_c = sup
        .display_allocate_buffer(display)
        .expect("allocate buffer c");
    assert_eq!(buffer_a, 1);
    assert_eq!(buffer_b, 2);
    assert_eq!(buffer_c, 3);
    assert_eq!(
        sup.display_allocate_buffer(display),
        Err(IoError::DisplayBufferLimit)
    );

    let mut pattern_a = [0u8; DISPLAY_FRAME_BYTES];
    for (index, byte) in pattern_a.iter_mut().enumerate() {
        *byte = u8::try_from((index * 7 + 3) % 256).expect("byte fits");
    }
    let pattern_b = [0x5Au8; DISPLAY_FRAME_BYTES];
    assert_eq!(
        sup.display_write_buffer(display, buffer_a, 0, &pattern_a),
        Ok(())
    );
    assert_eq!(
        sup.display_write_buffer(display, buffer_a, DISPLAY_FRAME_BYTES, &[]),
        Ok(())
    );
    assert_eq!(
        sup.display_write_buffer(display, buffer_a, DISPLAY_FRAME_BYTES, &[1u8]),
        Err(IoError::DisplayBounds)
    );
    assert_eq!(
        sup.display_write_buffer(display, buffer_a, usize::MAX, &[1u8]),
        Err(IoError::DisplayBounds)
    );
    assert_eq!(
        sup.display_write_buffer(display, 99, 0, &[1u8]),
        Err(IoError::DisplayInvalidBuffer)
    );
    assert_eq!(
        sup.display_release_buffer(display, 99),
        Err(IoError::DisplayInvalidBuffer)
    );

    let fence_a = sup
        .display_present(display, buffer_a, 10)
        .expect("present a");
    assert_eq!(fence_a, 1);
    assert_eq!(
        sup.display_fence_status(display, fence_a),
        Ok(auxos_native_drivers::DisplayFenceStatus::Pending)
    );
    assert_eq!(
        sup.display_write_buffer(display, buffer_a, 0, &[0u8]),
        Err(IoError::DisplayBufferBusy)
    );
    assert_eq!(
        sup.display_release_buffer(display, buffer_a),
        Err(IoError::DisplayBufferBusy)
    );
    assert_eq!(
        sup.display_write_buffer(display, buffer_b, 0, &pattern_b),
        Ok(())
    );
    let fence_b = sup
        .display_present(display, buffer_b, 10)
        .expect("present b");
    assert_eq!(fence_b, 2);
    assert_eq!(
        sup.display_present(display, buffer_c, 10),
        Err(IoError::DisplayQueueFull)
    );
    let status = sup.display_status(display).expect("display status");
    assert_eq!(status.allocated_buffers, 3);
    assert_eq!(status.pending_scanouts, 2);
    let usage = sup.resource_usage(DriverKind::Display);
    assert_eq!(usage.pending_operations, 2);
    assert_eq!(usage.owned_buffers, 3);
    assert_eq!(
        usage.reserved_bytes,
        u64::try_from(3 * DISPLAY_FRAME_BYTES).expect("bytes fit")
    );

    assert_eq!(
        sup.advance_ticks(1)
            .expect("first scanout tick")
            .completed_operations,
        1
    );
    assert_eq!(
        sup.display_fence_status(display, fence_a),
        Ok(auxos_native_drivers::DisplayFenceStatus::Signaled { at_tick: 1 })
    );
    assert_eq!(
        sup.display_fence_status(display, fence_b),
        Ok(auxos_native_drivers::DisplayFenceStatus::Pending)
    );
    assert_eq!(
        sup.display_write_buffer(display, buffer_a, 0, &[0xFFu8]),
        Ok(())
    );
    let status = sup.display_status(display).expect("display status");
    assert_eq!(status.pending_scanouts, 1);
    assert_eq!(status.last_fence_id, Some(fence_a));
    assert_eq!(status.last_frame_digest, Some(digest_bytes(&pattern_a)));
    assert_eq!(status.last_frame_tick, Some(1));

    assert_eq!(
        sup.advance_ticks(1)
            .expect("second scanout tick")
            .completed_operations,
        1
    );
    assert_eq!(
        sup.display_fence_status(display, fence_b),
        Ok(auxos_native_drivers::DisplayFenceStatus::Signaled { at_tick: 2 })
    );
    let status = sup.display_status(display).expect("display status");
    assert_eq!(status.pending_scanouts, 0);
    assert_eq!(status.last_fence_id, Some(fence_b));
    assert_eq!(status.last_frame_digest, Some(digest_bytes(&pattern_b)));
    assert_eq!(status.last_frame_tick, Some(2));
    assert_eq!(
        sup.display_fence_status(display, fence_a),
        Ok(auxos_native_drivers::DisplayFenceStatus::Signaled { at_tick: 1 })
    );
    assert_eq!(
        sup.display_fence_status(display, 999),
        Err(IoError::DisplayInvalidFence)
    );

    assert_eq!(sup.display_release_buffer(display, buffer_a), Ok(()));
    assert_eq!(sup.display_release_buffer(display, buffer_b), Ok(()));
    assert_eq!(sup.display_release_buffer(display, buffer_c), Ok(()));
    assert_eq!(sup.resource_usage(DriverKind::Display), ResourceUsage::ZERO);
    assert_eq!(
        sup.display_release_buffer(display, buffer_a),
        Err(IoError::DisplayInvalidBuffer)
    );

    assert_eq!(sup.sim_display_set_scanout_latency(display, 5), Ok(()));
    assert_eq!(
        sup.sim_display_set_scanout_latency(display, 0),
        Err(IoError::InvalidArgument)
    );
    let buffer_d = sup
        .display_allocate_buffer(display)
        .expect("allocate buffer d");
    assert_eq!(buffer_d, 4);
    let fence_d = sup
        .display_present(display, buffer_d, 2)
        .expect("present d");
    assert_eq!(fence_d, 3);
    let timeout_tick = sup.advance_ticks(2).expect("display timeout tick");
    assert_eq!(timeout_tick.timed_out_operations, 1);
    assert_eq!(timeout_tick.reclaimed.pending_operations, 1);
    assert_eq!(timeout_tick.reclaimed.owned_buffers, 1);
    assert_eq!(timeout_tick.reclaimed.fences_cancelled, 1);
    assert_eq!(
        timeout_tick.reclaimed.reserved_bytes,
        u64::try_from(DISPLAY_FRAME_BYTES).expect("bytes fit")
    );
    let status = sup.driver_status(DriverKind::Display);
    assert_eq!(status.state, DriverState::PendingRestart);
    assert_eq!(status.timeouts, 1);
    assert_eq!(status.resources, ResourceUsage::ZERO);
    assert_eq!(
        sup.display_fence_status(display, fence_d),
        Err(IoError::DriverNotReady)
    );
    let restart_tick = sup.advance_ticks(4).expect("display automatic restart");
    assert_eq!(restart_tick.restart_count, 1);
    assert_eq!(restart_tick.restarted[0], Some(DriverKind::Display));
    let next_display = sup.handle(DriverKind::Display).expect("new display handle");
    assert_eq!(next_display.generation(), 2);
    assert_eq!(sup.display_status(display), Err(IoError::StaleHandle));
    let status = sup.display_status(next_display).expect("display status");
    assert_eq!(status.allocated_buffers, 0);
    assert_eq!(status.pending_scanouts, 0);
    assert_eq!(status.frames_presented, 2);
    assert_eq!(
        sup.display_fence_status(next_display, fence_d),
        Err(IoError::DisplayInvalidFence)
    );
    let buffer_e = sup
        .display_allocate_buffer(next_display)
        .expect("allocate after restart");
    assert_eq!(buffer_e, 5);
    assert_eq!(
        sup.display_present(next_display, buffer_e, 0),
        Err(IoError::InvalidArgument)
    );
}

fn check_bounded_failure_timeout_reclamation() {
    let mut fresh = NativeSupervisor::new(RestartPolicy::default()).expect("new supervisor");
    assert_eq!(fresh.power_state(), PowerState::On);
    assert_eq!(fresh.now_ticks(), 0);
    assert_eq!(fresh.handle(DriverKind::Nvme), Err(IoError::DriverNotReady));
    let first = fresh.bring_up(DriverKind::Nvme).expect("bring up nvme");
    assert_eq!(first.generation(), 1);
    assert_eq!(
        fresh.bring_up(DriverKind::Nvme),
        Err(IoError::DriverNotOffline)
    );
    assert_eq!(
        fresh.restart_driver(DriverKind::UsbInput),
        Err(IoError::DriverNotReady)
    );

    let mut sup = supervisor(2, 20, 5);
    let nvme = sup.handle(DriverKind::Nvme).expect("nvme handle");
    assert_eq!(sup.sim_nvme_set_latency(nvme, 10), Ok(()));
    let first_id = sup.nvme_submit_read(nvme, 0, 1, 3).expect("slow request");
    let second_id = sup
        .nvme_submit_read(nvme, 1, 2, 8)
        .expect("second slow request");
    assert!(first_id < second_id);
    assert_eq!(sup.resource_usage(DriverKind::Nvme).pending_operations, 2);
    let timeout_tick = sup.advance_ticks(3).expect("first timeout");
    assert_eq!(timeout_tick.completed_operations, 0);
    assert_eq!(timeout_tick.timed_out_operations, 1);
    assert_eq!(timeout_tick.reclaimed.pending_operations, 2);
    assert_eq!(
        timeout_tick.reclaimed.reserved_bytes,
        u64::try_from(3 * SECTOR_SIZE).expect("bytes fit")
    );
    assert_eq!(timeout_tick.restart_count, 0);
    let status = sup.driver_status(DriverKind::Nvme);
    assert_eq!(status.state, DriverState::PendingRestart);
    assert_eq!(status.generation, 1);
    assert_eq!(status.failures, 1);
    assert_eq!(status.timeouts, 1);
    assert_eq!(status.pending_restart_at, Some(8));
    assert_eq!(status.resources, ResourceUsage::ZERO);
    assert_eq!(sup.nvme_status(nvme), Err(IoError::DriverNotReady));
    assert_eq!(
        sup.sim_inject_device_fault(nvme),
        Err(IoError::DriverNotReady)
    );
    assert_eq!(
        sup.advance_ticks(4)
            .expect("still backing off")
            .restart_count,
        0
    );
    assert_eq!(
        sup.driver_status(DriverKind::Nvme).state,
        DriverState::PendingRestart
    );
    let restart_tick = sup.advance_ticks(1).expect("first automatic restart");
    assert_eq!(restart_tick.restart_count, 1);
    assert_eq!(restart_tick.restarted[0], Some(DriverKind::Nvme));
    let status = sup.driver_status(DriverKind::Nvme);
    assert_eq!(status.state, DriverState::Ready);
    assert_eq!(status.generation, 2);
    assert_eq!(status.restarts, 1);
    assert_eq!(status.failures, 1);
    assert_eq!(status.pending_restart_at, None);
    assert_eq!(status.resources, ResourceUsage::ZERO);
    assert_eq!(sup.nvme_status(nvme), Err(IoError::StaleHandle));
    assert_eq!(sup.sim_inject_device_fault(nvme), Err(IoError::StaleHandle));
    let second_handle = sup.handle(DriverKind::Nvme).expect("second handle");
    assert_eq!(second_handle.generation(), 2);
    let outcome = sup
        .sim_inject_device_fault(second_handle)
        .expect("inject second fault");
    assert!(!outcome.quarantined);
    assert_eq!(outcome.pending_restart_at, Some(13));
    assert_eq!(outcome.reclaimed, ReclaimReport::ZERO);
    let status = sup.driver_status(DriverKind::Nvme);
    assert_eq!(status.state, DriverState::PendingRestart);
    assert_eq!(status.failures, 2);
    assert_eq!(status.timeouts, 1);
    assert_eq!(status.pending_restart_at, Some(13));
    assert_eq!(
        sup.sim_inject_device_fault(second_handle),
        Err(IoError::DriverNotReady)
    );
    let restart_tick = sup.advance_ticks(5).expect("second automatic restart");
    assert_eq!(restart_tick.restart_count, 1);
    let status = sup.driver_status(DriverKind::Nvme);
    assert_eq!(status.state, DriverState::Ready);
    assert_eq!(status.generation, 3);
    assert_eq!(status.restarts, 2);
    assert_eq!(status.failures, 2);
    let third_handle = sup.handle(DriverKind::Nvme).expect("third handle");
    assert_eq!(third_handle.generation(), 3);
    let outcome = sup
        .sim_inject_device_fault(third_handle)
        .expect("third fault exhausts budget");
    assert!(outcome.quarantined);
    assert_eq!(outcome.pending_restart_at, None);
    assert_eq!(outcome.reclaimed, ReclaimReport::ZERO);
    let status = sup.driver_status(DriverKind::Nvme);
    assert_eq!(status.state, DriverState::Quarantined);
    assert_eq!(
        status.quarantine_reason,
        Some(QuarantineReason::RestartBudgetExhausted)
    );
    assert_eq!(status.resources, ResourceUsage::ZERO);
    assert_eq!(status.generation, 3);
    assert_eq!(
        sup.handle(DriverKind::Nvme),
        Err(IoError::DriverQuarantined)
    );
    assert_eq!(
        sup.nvme_status(third_handle),
        Err(IoError::DriverQuarantined)
    );
    assert_eq!(
        sup.restart_driver(DriverKind::Nvme),
        Err(IoError::DriverQuarantined)
    );
    assert_eq!(
        sup.advance_ticks(100)
            .expect("no restart after quarantine")
            .restart_count,
        0
    );
    assert_eq!(
        sup.driver_status(DriverKind::Nvme).state,
        DriverState::Quarantined
    );
    assert_eq!(sup.stats().faults, 3);
    assert_eq!(sup.stats().timeouts, 1);
    assert_eq!(sup.stats().automatic_restarts, 2);
    assert_eq!(sup.stats().operator_restarts, 0);
    assert_eq!(sup.stats().quarantines, 1);
    assert_eq!(
        sup.handle(DriverKind::Display)
            .expect("other driver unaffected")
            .generation(),
        1
    );

    let mut windowed = supervisor(1, 10, 2);
    let first = windowed.handle(DriverKind::Nvme).expect("window nvme");
    assert!(
        !windowed
            .sim_inject_device_fault(first)
            .expect("first window fault")
            .quarantined
    );
    let restart_tick = windowed.advance_ticks(2).expect("window restart one");
    assert_eq!(restart_tick.restart_count, 1);
    let second = windowed
        .handle(DriverKind::Nvme)
        .expect("second window nvme");
    assert_eq!(second.generation(), 2);
    assert_eq!(
        windowed
            .advance_ticks(10)
            .expect("advance past window")
            .now_ticks,
        12
    );
    let outcome = windowed
        .sim_inject_device_fault(second)
        .expect("fault after window expiry");
    assert!(!outcome.quarantined);
    assert_eq!(outcome.pending_restart_at, Some(14));
    let restart_tick = windowed.advance_ticks(2).expect("window restart two");
    assert_eq!(restart_tick.restart_count, 1);
    let status = windowed.driver_status(DriverKind::Nvme);
    assert_eq!(status.state, DriverState::Ready);
    assert_eq!(status.generation, 3);
    assert_eq!(windowed.stats().quarantines, 0);

    let mut overflow = supervisor(1, 10, 2);
    let huge = overflow
        .advance_ticks(u64::MAX)
        .expect("advance to max tick");
    assert_eq!(huge.now_ticks, u64::MAX);
    assert_eq!(overflow.advance_ticks(1), Err(IoError::CounterExhausted));
    assert_eq!(overflow.now_ticks(), u64::MAX);
}

fn check_power_off_and_reclamation() {
    let mut sup = supervisor(2, 50, 4);
    let nvme = sup.handle(DriverKind::Nvme).expect("nvme handle");
    let usb = sup.handle(DriverKind::UsbInput).expect("usb handle");
    let net = sup.handle(DriverKind::WiredNet).expect("net handle");
    let display = sup.handle(DriverKind::Display).expect("display handle");

    assert_eq!(sup.sim_nvme_set_latency(nvme, 50), Ok(()));
    assert_eq!(sup.sim_net_set_tx_latency(net, 50), Ok(()));
    assert_eq!(sup.sim_display_set_scanout_latency(display, 50), Ok(()));

    let _nvme_pending = sup.nvme_submit_read(nvme, 0, 2, 100).expect("nvme pending");
    let keyboard = sup
        .sim_usb_attach(usb, UsbDeviceKind::Keyboard)
        .expect("attach keyboard");
    assert_eq!(
        sup.sim_usb_input(
            usb,
            keyboard,
            UsbInputEventKind::Key {
                code: 4,
                pressed: true
            }
        ),
        Ok(())
    );
    let tx_frame = b"poweroff";
    let rx_frame = b"rx-frame";
    let _tx = sup.net_transmit(net, tx_frame, 100).expect("pending tx");
    assert_eq!(sup.sim_net_receive(net, rx_frame), Ok(()));
    let buffer = sup
        .display_allocate_buffer(display)
        .expect("allocate display buffer");
    assert_eq!(
        sup.display_write_buffer(display, buffer, 0, &[1u8; DISPLAY_FRAME_BYTES]),
        Ok(())
    );
    let _fence = sup
        .display_present(display, buffer, 100)
        .expect("pending scanout");

    let total = sup.total_resource_usage();
    assert_eq!(total.pending_operations, 3);
    assert_eq!(total.queued_items, 2);
    assert_eq!(total.owned_buffers, 1);
    assert_eq!(
        total.reserved_bytes,
        u64::try_from(2 * SECTOR_SIZE).expect("bytes fit")
            + u64::try_from(tx_frame.len()).expect("bytes fit")
            + u64::try_from(rx_frame.len()).expect("bytes fit")
            + u64::try_from(DISPLAY_FRAME_BYTES).expect("bytes fit")
    );

    let report = sup.power_off().expect("orderly simulated power off");
    assert_eq!(report.tick, 0);
    assert_eq!(report.drivers_quiesced, MAX_DRIVERS as u8);
    assert_eq!(report.reclaimed.pending_operations, 3);
    assert_eq!(report.reclaimed.queued_items, 2);
    assert_eq!(report.reclaimed.owned_buffers, 1);
    assert_eq!(report.reclaimed.fences_cancelled, 1);
    assert_eq!(report.reclaimed.reserved_bytes, total.reserved_bytes);
    assert_eq!(sup.power_state(), PowerState::Off);
    assert_eq!(sup.total_resource_usage(), ResourceUsage::ZERO);
    let power = sup.power_status();
    assert_eq!(power.state, PowerState::Off);
    assert_eq!(power.power_off_count, 1);
    assert_eq!(power.last_power_off_tick, Some(0));
    for kind in DriverKind::ALL {
        let status = sup.driver_status(kind);
        assert_eq!(status.state, DriverState::Stopped);
        assert_eq!(status.resources, ResourceUsage::ZERO);
    }

    assert_eq!(sup.handle(DriverKind::Nvme), Err(IoError::PoweredOff));
    assert_eq!(sup.bring_up(DriverKind::Nvme), Err(IoError::PoweredOff));
    assert_eq!(sup.bring_up_all(), Err(IoError::PoweredOff));
    assert_eq!(sup.advance_ticks(1), Err(IoError::PoweredOff));
    assert_eq!(
        sup.restart_driver(DriverKind::Nvme),
        Err(IoError::PoweredOff)
    );
    assert_eq!(sup.nvme_status(nvme), Err(IoError::PoweredOff));
    assert_eq!(
        sup.nvme_submit_read(nvme, 0, 1, 1),
        Err(IoError::PoweredOff)
    );
    assert_eq!(
        sup.sim_usb_attach(usb, UsbDeviceKind::Mouse),
        Err(IoError::PoweredOff)
    );
    assert_eq!(sup.sim_net_set_link(net, false), Err(IoError::PoweredOff));
    assert_eq!(
        sup.display_allocate_buffer(display),
        Err(IoError::PoweredOff)
    );
    assert_eq!(sup.power_off(), Err(IoError::AlreadyPoweredOff));
    assert_eq!(sup.power_status(), power);
}

fn check_contract_labels() {
    assert_eq!(TASK_ID, "IO");
    assert_eq!(QUALIFICATION_STATUS, "simulated_fixture");
    assert_eq!(PHYSICAL_QUALIFICATION_STATUS, "blocked");
    assert_eq!(PHYSICAL_BLOCKER_REASON, "no_physical_devices_qualified");
    assert_eq!(DriverKind::ALL.len(), MAX_DRIVERS);
    assert_eq!(digest_bytes(b"auxos"), digest_bytes(b"auxos"));
    assert_ne!(digest_bytes(b"auxos"), digest_bytes(b"auxOS"));
    assert!(matches!(
        NativeSupervisor::new(RestartPolicy {
            max_restarts: 0,
            window_ticks: 0,
            backoff_ticks: 0
        }),
        Err(IoError::InvalidConfiguration)
    ));
    assert!(matches!(
        NativeSupervisor::new(RestartPolicy {
            max_restarts: 9,
            window_ticks: 10,
            backoff_ticks: 1
        }),
        Err(IoError::InvalidConfiguration)
    ));
    let mut zero_budget = NativeSupervisor::new(RestartPolicy {
        max_restarts: 0,
        window_ticks: 10,
        backoff_ticks: 1,
    })
    .expect("zero restart budget is valid");
    assert_eq!(zero_budget.power_state(), PowerState::On);
    assert_eq!(
        zero_budget.advance_ticks(0).expect("zero tick").now_ticks,
        0
    );
}

#[test]
fn nvme_block_requests_and_restart() {
    check_nvme_block_requests();
}

#[test]
fn usb_attach_detach_unplug_and_restart() {
    check_usb_attach_detach_unplug_restart();
}

#[test]
fn wired_net_link_queue_and_restart() {
    check_wired_net_link_queues_restart();
}

#[test]
fn display_scanout_fence_and_reclamation() {
    check_display_scanout_fences_reclamation();
}

#[test]
fn bounded_failure_timeout_restart_budget_and_quarantine() {
    check_bounded_failure_timeout_reclamation();
}

#[test]
fn power_off_quiesces_and_reclaims_resources() {
    check_power_off_and_reclamation();
}

#[test]
fn io_drill_contract() {
    check_contract_labels();
    check_nvme_block_requests();
    check_usb_attach_detach_unplug_restart();
    check_wired_net_link_queues_restart();
    check_display_scanout_fences_reclamation();
    check_bounded_failure_timeout_reclamation();
    check_power_off_and_reclamation();
    println!(
        "IO_DRILL status=pass_simulated qualification={} physical_devices=blocked nvme_block=1 usb_attach_detach_restart=1 wired_net_link_queue=1 display_scanout_fence=1 power_off=1 driver_restart=1 bounded_failure=1 resource_reclamation=1 task={} blocker={}",
        QUALIFICATION_STATUS, TASK_ID, PHYSICAL_BLOCKER_REASON
    );
}

#[test]
fn display_completions_record_latest_by_tick() {
    let mut sup = supervisor(3, 100, 5);
    let display = sup.handle(DriverKind::Display).expect("display handle");
    let buffer_a = sup.display_allocate_buffer(display).expect("buffer a");
    let buffer_b = sup.display_allocate_buffer(display).expect("buffer b");
    let buffer_c = sup.display_allocate_buffer(display).expect("buffer c");
    let pattern_a = [0x11u8; DISPLAY_FRAME_BYTES];
    let pattern_b = [0x22u8; DISPLAY_FRAME_BYTES];
    let pattern_c = [0x33u8; DISPLAY_FRAME_BYTES];
    assert_eq!(
        sup.display_write_buffer(display, buffer_a, 0, &pattern_a),
        Ok(())
    );
    assert_eq!(
        sup.display_write_buffer(display, buffer_b, 0, &pattern_b),
        Ok(())
    );
    assert_eq!(
        sup.display_write_buffer(display, buffer_c, 0, &pattern_c),
        Ok(())
    );

    let fence_a = sup
        .display_present(display, buffer_a, 100)
        .expect("present a");
    assert_eq!(sup.sim_display_set_scanout_latency(display, 3), Ok(()));
    let fence_b = sup
        .display_present(display, buffer_b, 100)
        .expect("present b");
    let first = sup.advance_ticks(1).expect("complete a");
    assert_eq!(first.completed_operations, 1);
    assert_eq!(
        sup.display_fence_status(display, fence_a),
        Ok(auxos_native_drivers::DisplayFenceStatus::Signaled { at_tick: 1 })
    );

    assert_eq!(sup.sim_display_set_scanout_latency(display, 5), Ok(()));
    let fence_c = sup
        .display_present(display, buffer_c, 100)
        .expect("present c");
    let second = sup.advance_ticks(8).expect("complete b and c");
    assert_eq!(second.completed_operations, 2);
    assert_eq!(
        sup.display_fence_status(display, fence_b),
        Ok(auxos_native_drivers::DisplayFenceStatus::Signaled { at_tick: 4 })
    );
    assert_eq!(
        sup.display_fence_status(display, fence_c),
        Ok(auxos_native_drivers::DisplayFenceStatus::Signaled { at_tick: 9 })
    );
    let status = sup.display_status(display).expect("display status");
    assert_eq!(status.pending_scanouts, 0);
    assert_eq!(status.frames_presented, 3);
    assert_eq!(status.last_fence_id, Some(fence_c));
    assert_eq!(status.last_frame_tick, Some(9));
    assert_eq!(status.last_frame_digest, Some(digest_bytes(&pattern_c)));
}

#[test]
fn network_tx_completions_record_latest_by_tick() {
    let mut sup = supervisor(3, 100, 5);
    let net = sup.handle(DriverKind::WiredNet).expect("net handle");
    let id_a = sup.net_transmit(net, b"aaaa", 100).expect("tx a");
    assert_eq!(sup.sim_net_set_tx_latency(net, 3), Ok(()));
    let id_b = sup.net_transmit(net, b"bbbb", 100).expect("tx b");
    let first = sup.advance_ticks(1).expect("complete a");
    assert_eq!(first.completed_operations, 1);
    assert_eq!(
        sup.net_status(net).expect("net status").last_tx_id,
        Some(id_a)
    );

    assert_eq!(sup.sim_net_set_tx_latency(net, 5), Ok(()));
    let id_c = sup.net_transmit(net, b"cccc", 100).expect("tx c");
    let second = sup.advance_ticks(5).expect("complete b and c");
    assert_eq!(second.completed_operations, 2);
    let status = sup.net_status(net).expect("net status");
    assert_eq!(status.tx_queued, 0);
    assert_eq!(status.frames_transmitted, 3);
    assert_eq!(status.last_tx_id, Some(id_c));
    assert_eq!(status.last_tx_len, Some(4));
    assert_eq!(status.last_tx_digest, Some(digest_bytes(b"cccc")));
    let _ = (id_a, id_b);
}

#[test]
fn nvme_overlapping_writes_complete_in_tick_order() {
    let mut sup = supervisor(3, 100, 5);
    let nvme = sup.handle(DriverKind::Nvme).expect("nvme handle");
    let first_payload = [0xAAu8; SECTOR_SIZE];
    let second_payload = [0xBBu8; SECTOR_SIZE];
    assert_eq!(sup.sim_nvme_set_latency(nvme, 10), Ok(()));
    let first_id = sup
        .nvme_submit_write(nvme, 0, &first_payload, 100)
        .expect("first write");
    assert_eq!(sup.sim_nvme_set_latency(nvme, 3), Ok(()));
    let second_id = sup
        .nvme_submit_write(nvme, 0, &second_payload, 100)
        .expect("second write");
    assert!(first_id < second_id);
    let writes = sup.advance_ticks(10).expect("complete both writes");
    assert_eq!(writes.completed_operations, 2);

    assert_eq!(sup.sim_nvme_set_latency(nvme, 1), Ok(()));
    let read_id = sup.nvme_submit_read(nvme, 0, 1, 100).expect("read back");
    assert_eq!(
        sup.advance_ticks(1)
            .expect("complete read")
            .completed_operations,
        1
    );
    let mut read_back = [0u8; SECTOR_SIZE];
    assert_eq!(
        sup.nvme_poll(nvme, read_id, &mut read_back),
        Ok(NvmePoll::Completed { bytes: SECTOR_SIZE })
    );
    assert_eq!(read_back, first_payload);
}
