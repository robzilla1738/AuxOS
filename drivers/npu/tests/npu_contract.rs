use auxos_npu_probe::matrix::{
    CANDIDATES, CAPABILITY_MATRIX_JSON, PHYSICAL_BLOCKERS, ProbeError, UnsupportedReason,
    candidate, probe_board, write_capability_matrix_json,
};
use auxos_npu_probe::protocol::{
    CounterReading, DevicePhase, FIRMWARE_PROTOCOL_MAJOR, FIRMWARE_PROTOCOL_MINOR,
    FIRMWARE_VERSION, FirmwareIntegrity, HOST_PROTOCOL_MAJOR, HOST_PROTOCOL_MINOR,
    MAX_DEVICE_MEMORY_BYTES, MAX_MAPPED_BUFFERS, MAX_MAPPED_BYTES, MAX_MODEL_BYTES,
    MAX_OPERAND_BYTES, MAX_OPS_PER_LOAD, NpuError, OP_QUANTIZED_MATMUL, OP_RELU, OP_SOFTMAX,
    OP_VECTOR_ADD, ProtocolLimits, SIM_MODEL_HEADER, SUPPORTED_OPS, SimulatedNpu,
};
use auxos_npu_probe::{
    Capability, CapabilityStatus, DiagnosticSeverity, PROTOCOL_ID, PhysicalQualification,
    Qualification, SCHEMA_VERSION, SIMULATION_LABEL, TASK_ID,
};

fn model_image(payload_len: usize) -> Vec<u8> {
    let mut image = SIM_MODEL_HEADER.to_vec();
    image.resize(SIM_MODEL_HEADER.len() + payload_len, 0x5a);
    image
}

fn ready_device() -> Result<SimulatedNpu, NpuError> {
    let mut device = SimulatedNpu::new();
    let _firmware = device.initialize_firmware(HOST_PROTOCOL_MAJOR, HOST_PROTOCOL_MINOR)?;
    Ok(device)
}

#[test]
fn capability_matrix_matches_platform_boards_and_checked_in_json() {
    let mut rendered = String::new();
    assert!(write_capability_matrix_json(&mut rendered).is_ok());
    assert_eq!(rendered, CAPABILITY_MATRIX_JSON);
    assert_eq!(SCHEMA_VERSION, 1);
    assert_eq!(TASK_ID, "NPROBE");
    assert_eq!(CANDIDATES.len(), 3);
    assert!(!CAPABILITY_MATRIX_JSON.contains("\"qualified\""));
    assert!(CAPABILITY_MATRIX_JSON.contains("\"physical_qualification\": \"blocked\""));
    assert!(CAPABILITY_MATRIX_JSON.contains("\"qualifies_hardware\": false"));
    assert_eq!(PHYSICAL_BLOCKERS.len(), 2);
    assert!(
        PHYSICAL_BLOCKERS
            .iter()
            .any(|blocker| blocker.code == "no_physical_npu_attached")
    );
    assert!(
        PHYSICAL_BLOCKERS
            .iter()
            .any(|blocker| blocker.code == "physical_qualification_requires_npu_task")
    );

    assert!(candidate("primary-x86_64").is_some());
    if let Some(primary) = candidate("primary-x86_64") {
        assert_eq!(
            primary.name,
            "Intel AI Boost NPU (Arrow Lake-S Integrated NPU, ivpu)"
        );
        assert_eq!(primary.pci_vendor_id, Some("0x8086"));
        assert_eq!(primary.pci_device_id, Some("pending_physical_probe"));
        assert_eq!(primary.identity_status, "pending_physical_probe");
        assert_eq!(primary.qualification, Qualification::PendingPhysicalProbe);
        assert_eq!(
            primary.board_source,
            "platform/boards/boards/primary-x86_64.json"
        );
        assert_eq!(primary.capabilities.len(), Capability::ALL.len());
        assert_eq!(
            primary
                .capabilities
                .iter()
                .map(|entry| entry.capability)
                .collect::<Vec<_>>(),
            Capability::ALL.to_vec()
        );
        assert!(
            primary
                .capabilities
                .iter()
                .all(|entry| entry.status == CapabilityStatus::PendingPhysicalProbe)
        );
        assert!(
            primary
                .blockers
                .iter()
                .any(|blocker| blocker.code == "physical_qualification_requires_npu_task")
        );
        assert!(primary.firmware_requirement.contains("unverified"));
    }

    assert!(candidate("alternate-x86_64").is_some());
    if let Some(alternate) = candidate("alternate-x86_64") {
        assert_eq!(alternate.name, "AMD Ryzen AI XDNA 2 NPU (50 TOPS, amdxdna)");
        assert_eq!(alternate.pci_vendor_id, Some("0x1022"));
        assert_eq!(alternate.qualification, Qualification::PendingPhysicalProbe);
        assert_eq!(
            alternate.board_source,
            "platform/boards/boards/alternate-x86_64.json"
        );
        assert!(
            alternate
                .capabilities
                .iter()
                .all(|entry| entry.status == CapabilityStatus::PendingPhysicalProbe)
        );
        assert!(alternate.isolation_model.contains("iommu_backed"));
        assert!(alternate.reset_capability.contains("unverified"));
    }

    assert!(candidate("qemu-q35-reference").is_some());
    if let Some(qemu) = candidate("qemu-q35-reference") {
        assert_eq!(qemu.qualification, Qualification::Unsupported);
        assert_eq!(qemu.pci_vendor_id, None);
        assert_eq!(qemu.identity_status, "documented_spec");
        assert_eq!(
            qemu.board_source,
            "platform/boards/boards/qemu-q35-reference.json"
        );
        assert!(
            qemu.capabilities
                .iter()
                .all(|entry| entry.status == CapabilityStatus::Unsupported)
        );
        assert!(
            qemu.blockers
                .iter()
                .any(|blocker| blocker.code == "no_physical_npu_in_qemu_q35")
        );
        assert!(CAPABILITY_MATRIX_JSON.contains("platform/boards/boards/primary-x86_64.json"));
        assert!(CAPABILITY_MATRIX_JSON.contains("platform/boards/boards/alternate-x86_64.json"));
        assert!(CAPABILITY_MATRIX_JSON.contains("platform/boards/boards/qemu-q35-reference.json"));
    }
}

#[test]
fn probe_board_returns_explicit_unsupported_results_with_diagnostics() -> Result<(), ProbeError> {
    let qemu = probe_board("qemu-q35-reference")?;
    assert_eq!(qemu.reason, UnsupportedReason::NoPhysicalNpuPresent);
    assert_eq!(qemu.qualification, Qualification::Unsupported);
    assert_eq!(qemu.physical_qualification, PhysicalQualification::Blocked);
    assert_eq!(qemu.matrix_id, "qemu-q35-reference:npu");
    assert!(qemu.has_diagnostic("no_physical_npu_in_qemu_q35"));
    assert!(qemu.has_diagnostic("emulated_vm_not_qualification_eligible"));
    assert!(qemu.has_diagnostic("simulation_is_not_qualification"));
    assert!(
        qemu.diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
    );

    let primary = probe_board("primary-x86_64")?;
    assert_eq!(
        primary.reason,
        UnsupportedReason::PhysicalHardwareUnavailable
    );
    assert_eq!(primary.qualification, Qualification::Unsupported);
    assert_eq!(
        primary.physical_qualification,
        PhysicalQualification::Blocked
    );
    assert!(primary.has_diagnostic("no_physical_npu_attached"));
    assert!(primary.has_diagnostic("pci_identity_pending_physical_probe"));
    assert!(primary.has_diagnostic("firmware_unverified"));
    assert!(primary.has_diagnostic("simulation_is_not_qualification"));
    assert!(primary.summary.contains("pending_physical_probe"));
    assert!(!primary.has_diagnostic("no_physical_npu_in_qemu_q35"));

    let alternate = probe_board("alternate-x86_64")?;
    assert_eq!(
        alternate.reason,
        UnsupportedReason::PhysicalHardwareUnavailable
    );
    assert_eq!(alternate.qualification, Qualification::Unsupported);
    assert!(alternate.has_diagnostic("no_physical_npu_attached"));
    assert!(alternate.has_diagnostic("pci_identity_pending_physical_probe"));
    assert!(alternate.has_diagnostic("firmware_unverified"));
    assert!(alternate.summary.contains("alternate"));

    assert_eq!(probe_board("unknown-board"), Err(ProbeError::UnknownBoard));
    assert_eq!(probe_board(""), Err(ProbeError::UnknownBoard));
    assert_eq!(probe_board("PRIMARY-X86_64"), Err(ProbeError::UnknownBoard));
    assert_eq!(ProbeError::UnknownBoard.as_str(), "unknown_board");
    assert_eq!(ProbeError::UnknownBoard.to_string(), "unknown_board");
    Ok(())
}

#[test]
fn simulation_probe_is_labeled_and_declares_bounded_capabilities() {
    let device = SimulatedNpu::new();
    let probe = device.probe();
    assert_eq!(probe.label, SIMULATION_LABEL);
    assert_eq!(probe.protocol, PROTOCOL_ID);
    assert_eq!(probe.qualification, Qualification::SimulationOnly);
    assert_eq!(probe.physical_qualification, PhysicalQualification::Blocked);
    assert_eq!(
        probe.firmware.integrity,
        FirmwareIntegrity::SimulatedFixtureOnly
    );
    assert_eq!(probe.firmware.version, FIRMWARE_VERSION);
    assert_eq!(probe.firmware.protocol_major, FIRMWARE_PROTOCOL_MAJOR);
    assert_eq!(probe.firmware.protocol_minor, FIRMWARE_PROTOCOL_MINOR);
    assert_eq!(probe.capabilities.len(), Capability::ALL.len());
    assert_eq!(
        probe
            .capabilities
            .iter()
            .map(|entry| entry.capability)
            .collect::<Vec<_>>(),
        Capability::ALL.to_vec()
    );
    assert!(
        probe
            .capabilities
            .iter()
            .all(|entry| entry.status == CapabilityStatus::SimulatedSupported)
    );
    assert_eq!(probe.supported_ops, SUPPORTED_OPS);
    assert_eq!(probe.limits, ProtocolLimits::CURRENT);
    assert!(
        probe
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "simulation_only"
                && diagnostic.severity == DiagnosticSeverity::Warning)
    );
    assert!(probe.diagnostics.iter().any(|diagnostic| diagnostic.code
        == "physical_qualification_blocked"
        && diagnostic.severity == DiagnosticSeverity::Error));
    assert!(
        probe
            .blockers
            .iter()
            .any(|blocker| blocker.code == "no_physical_npu_attached")
    );
    assert!(
        probe
            .blockers
            .iter()
            .any(|blocker| blocker.code == "physical_qualification_requires_npu_task")
    );
    assert_eq!(device.phase(), DevicePhase::Discovered);
    assert_eq!(device.firmware_info(), None);
}

#[test]
fn firmware_and_model_operation_protocol_enforces_limits_and_labels() -> Result<(), NpuError> {
    let mut device = SimulatedNpu::new();
    let image = model_image(48);
    assert_eq!(device.load_model(&image), Err(NpuError::FirmwareNotReady));
    assert_eq!(device.unload_model(), Err(NpuError::ModelNotLoaded));
    assert_eq!(
        device.execute_op(OP_VECTOR_ADD, &[1, 2, 3]),
        Err(NpuError::ModelNotLoaded)
    );
    assert_eq!(device.map_buffer(64), Err(NpuError::FirmwareNotReady));

    assert_eq!(
        device.initialize_firmware(FIRMWARE_PROTOCOL_MAJOR + 1, HOST_PROTOCOL_MINOR),
        Err(NpuError::FirmwareProtocolMismatch {
            host_major: 2,
            device_major: 1
        })
    );
    assert_eq!(
        device.initialize_firmware(FIRMWARE_PROTOCOL_MAJOR, FIRMWARE_PROTOCOL_MINOR + 1),
        Err(NpuError::FirmwareMinorUnsupported {
            host_minor: 1,
            device_minor: 0
        })
    );
    assert_eq!(device.phase(), DevicePhase::Discovered);
    let firmware = device.initialize_firmware(HOST_PROTOCOL_MAJOR, HOST_PROTOCOL_MINOR)?;
    assert_eq!(firmware.version, FIRMWARE_VERSION);
    assert_eq!(firmware.protocol_major, FIRMWARE_PROTOCOL_MAJOR);
    assert_eq!(firmware.protocol_minor, HOST_PROTOCOL_MINOR);
    assert_eq!(firmware.integrity, FirmwareIntegrity::SimulatedFixtureOnly);
    assert_eq!(device.firmware_info(), Some(firmware));
    assert_eq!(device.phase(), DevicePhase::FirmwareReady);
    assert_eq!(
        device.initialize_firmware(HOST_PROTOCOL_MAJOR, HOST_PROTOCOL_MINOR),
        Err(NpuError::FirmwareAlreadyInitialized)
    );

    assert_eq!(
        device.load_model(&[0u8; 4]),
        Err(NpuError::ModelImageTooShort)
    );
    assert_eq!(
        device.load_model(&[0u8; 9]),
        Err(NpuError::InvalidModelMagic)
    );
    let mut bad_version = SIM_MODEL_HEADER;
    bad_version[8] = 2;
    assert_eq!(
        device.load_model(&bad_version),
        Err(NpuError::UnsupportedModelVersion(2))
    );
    let mut oversize = image.clone();
    oversize.resize(MAX_MODEL_BYTES + 1, 0);
    assert_eq!(device.load_model(&oversize), Err(NpuError::ModelTooLarge));
    assert_eq!(device.phase(), DevicePhase::FirmwareReady);
    assert_eq!(device.device_memory_usage().total_bytes, 0);

    let info = device.load_model(&image)?;
    assert_eq!(info.bytes, image.len() as u64);
    assert_eq!(info.qualification, Qualification::SimulationOnly);
    assert_ne!(info.digest, 0);
    assert_eq!(device.phase(), DevicePhase::ModelLoaded);
    assert_eq!(device.device_memory_usage().model_bytes, image.len() as u64);
    assert_eq!(device.load_model(&image), Err(NpuError::ModelAlreadyLoaded));

    assert_eq!(
        device.execute_op(0x7f, &[1, 2, 3]),
        Err(NpuError::UnsupportedOp(0x7f))
    );
    assert_eq!(NpuError::UnsupportedOp(0x7f).code(), "unsupported_opcode");
    assert_eq!(
        NpuError::UnsupportedOp(0x7f).diagnostic().code,
        "unsupported_opcode"
    );
    assert_eq!(
        NpuError::UnsupportedOp(0x7f).to_string(),
        "unsupported_opcode:0x7f"
    );
    assert_eq!(device.execute_op(OP_RELU, &[]), Err(NpuError::OperandEmpty));
    let large_operand = vec![1u8; MAX_OPERAND_BYTES + 1];
    assert_eq!(
        device.execute_op(OP_RELU, &large_operand),
        Err(NpuError::OperandTooLarge)
    );

    let receipt_a = device.execute_op(OP_QUANTIZED_MATMUL, &[1, 2, 3, 4])?;
    let receipt_b = device.execute_op(OP_QUANTIZED_MATMUL, &[1, 2, 3, 4])?;
    let receipt_c = device.execute_op(OP_VECTOR_ADD, &[1, 2, 3, 4])?;
    assert_eq!(receipt_a, receipt_b);
    assert_ne!(receipt_a.trace_digest, receipt_c.trace_digest);
    assert_eq!(receipt_a.opcode, OP_QUANTIZED_MATMUL);
    assert_eq!(receipt_a.op_name, "quantized_matmul");
    assert_eq!(receipt_a.input_bytes, 4);
    assert_eq!(receipt_a.qualification, Qualification::SimulationOnly);
    assert_eq!(receipt_c.op_name, "vector_add");

    for op in SUPPORTED_OPS {
        let receipt = device.execute_op(op.code, &[9])?;
        assert_eq!(receipt.op_name, op.name);
    }

    let telemetry = device.telemetry();
    assert_eq!(telemetry.qualification, Qualification::SimulationOnly);
    assert_eq!(telemetry.phase, DevicePhase::ModelLoaded);
    assert!(matches!(
        telemetry.ops_executed,
        CounterReading::Simulated(7)
    ));
    assert_eq!(telemetry.ops_executed.label(), "simulated");
    assert!(matches!(
        telemetry.model_loads,
        CounterReading::Simulated(1)
    ));
    assert_eq!(telemetry.model_loads.label(), "simulated");
    assert_eq!(telemetry.engine_cycles, CounterReading::Unavailable);
    assert_eq!(telemetry.engine_cycles.label(), "unavailable");
    assert_eq!(telemetry.engine_cycles.value(), None);
    assert_eq!(telemetry.energy_joules, CounterReading::Unavailable);
    assert_eq!(telemetry.energy_joules.to_string(), "unavailable");
    assert_eq!(telemetry.queue_wait_ns, CounterReading::Unavailable);
    assert_eq!(telemetry.transfer_bytes, CounterReading::Unavailable);
    assert_eq!(
        telemetry.resident_bytes,
        CounterReading::Simulated(image.len() as u64)
    );
    assert_eq!(CounterReading::Measured(5).label(), "measured");
    assert_eq!(CounterReading::Measured(5).value(), Some(5));
    assert_eq!(CounterReading::Estimated(5).label(), "estimated");
    assert_eq!(CounterReading::Estimated(5).value(), Some(5));

    let unload = device.unload_model()?;
    assert_eq!(unload.released_bytes, image.len() as u64);
    assert_eq!(unload.phase, DevicePhase::FirmwareReady);
    assert_eq!(unload.qualification, Qualification::SimulationOnly);
    assert_eq!(device.unload_model(), Err(NpuError::ModelNotLoaded));
    assert_eq!(
        device.execute_op(OP_SOFTMAX, &[1]),
        Err(NpuError::ModelNotLoaded)
    );
    assert_eq!(device.device_memory_usage().total_bytes, 0);
    assert_eq!(
        device.telemetry().resident_bytes,
        CounterReading::Simulated(0)
    );
    Ok(())
}

#[test]
fn operation_quota_and_protocol_size_limits_fail_closed() -> Result<(), NpuError> {
    let mut device = ready_device()?;
    let max_image = model_image(MAX_MODEL_BYTES - SIM_MODEL_HEADER.len());
    assert_eq!(max_image.len(), MAX_MODEL_BYTES);
    let info = device.load_model(&max_image)?;
    assert_eq!(info.bytes, MAX_MODEL_BYTES as u64);
    assert_eq!(
        device.execute_op(0x7f, &[1, 2]),
        Err(NpuError::UnsupportedOp(0x7f))
    );
    assert_eq!(device.execute_op(OP_RELU, &[]), Err(NpuError::OperandEmpty));
    let oversized_operand = vec![0u8; MAX_OPERAND_BYTES + 1];
    assert_eq!(
        device.execute_op(OP_RELU, &oversized_operand),
        Err(NpuError::OperandTooLarge)
    );
    for _ in 0..MAX_OPS_PER_LOAD {
        let receipt = device.execute_op(OP_SOFTMAX, &[1, 2])?;
        assert_eq!(receipt.opcode, OP_SOFTMAX);
    }
    assert_eq!(
        device.execute_op(OP_SOFTMAX, &[1, 2]),
        Err(NpuError::OpQuotaExceeded)
    );
    let unload = device.unload_model()?;
    assert_eq!(unload.phase, DevicePhase::FirmwareReady);
    let reloaded = device.load_model(&model_image(8))?;
    assert_eq!(reloaded.qualification, Qualification::SimulationOnly);
    let receipt = device.execute_op(OP_SOFTMAX, &[1, 2])?;
    assert_eq!(receipt.opcode, OP_SOFTMAX);
    Ok(())
}

#[test]
fn memory_isolation_teardown_and_reset_enforce_bounded_protocol() -> Result<(), NpuError> {
    let mut device = SimulatedNpu::new();
    let initial_reset = device.reset()?;
    assert_eq!(initial_reset.phase, DevicePhase::Discovered);
    assert_eq!(initial_reset.qualification, Qualification::SimulationOnly);
    assert_eq!(
        initial_reset.physical_qualification,
        PhysicalQualification::Blocked
    );
    let _firmware = device.initialize_firmware(HOST_PROTOCOL_MAJOR, HOST_PROTOCOL_MINOR)?;

    assert_eq!(device.map_buffer(0), Err(NpuError::BufferEmpty));
    assert_eq!(
        device.map_buffer(MAX_MAPPED_BYTES + 1),
        Err(NpuError::BufferTooLarge)
    );
    let h1 = device.map_buffer(128)?;
    let h2 = device.map_buffer(128)?;
    let h3 = device.map_buffer(128)?;
    let h4 = device.map_buffer(128)?;
    assert_eq!(device.map_buffer(1), Err(NpuError::BufferLimitExceeded));
    assert_eq!(
        device.device_memory_usage().active_buffers,
        MAX_MAPPED_BUFFERS
    );
    assert_eq!(
        device.device_memory_usage().mapped_bytes,
        (MAX_MAPPED_BUFFERS as u64) * 128
    );
    assert_eq!(device.unmap_buffer(h1)?, 128);
    assert_eq!(device.unmap_buffer(h1), Err(NpuError::InvalidBufferHandle));
    assert_eq!(device.device_memory_usage().active_buffers, 3);
    assert_eq!(device.unmap_buffer(h2)?, 128);
    assert_eq!(device.unmap_buffer(h3)?, 128);
    assert_eq!(device.unmap_buffer(h4)?, 128);

    let max_buffer = device.map_buffer(MAX_MAPPED_BYTES)?;
    assert_eq!(
        device.map_buffer(1),
        Err(NpuError::DeviceMemoryLimitExceeded)
    );
    assert_eq!(device.unmap_buffer(max_buffer)?, MAX_MAPPED_BYTES);

    let pinned_buffer = device.map_buffer(40 * 1024)?;
    let large_model = model_image(60 * 1024 - SIM_MODEL_HEADER.len());
    assert!(large_model.len() as u64 <= MAX_MODEL_BYTES as u64);
    assert!(large_model.len() as u64 + 40 * 1024 > MAX_DEVICE_MEMORY_BYTES);
    assert_eq!(
        device.load_model(&large_model),
        Err(NpuError::DeviceMemoryLimitExceeded)
    );
    assert_eq!(device.phase(), DevicePhase::FirmwareReady);
    assert_eq!(device.device_memory_usage().model_bytes, 0);
    assert_eq!(device.unmap_buffer(pinned_buffer)?, 40 * 1024);

    let model = model_image(32);
    let loaded = device.load_model(&model)?;
    assert_eq!(loaded.bytes, model.len() as u64);
    let buffer = device.map_buffer(512)?;
    assert_eq!(
        device.reset(),
        Err(NpuError::ResetBlockedActiveResources {
            model_loaded: true,
            active_buffers: 1,
            mapped_bytes: 512
        })
    );
    assert_eq!(device.phase(), DevicePhase::ModelLoaded);
    assert_eq!(
        device.device_memory_usage().total_bytes,
        model.len() as u64 + 512
    );
    assert_eq!(device.unmap_buffer(buffer)?, 512);
    assert_eq!(
        device.reset(),
        Err(NpuError::ResetBlockedActiveResources {
            model_loaded: true,
            active_buffers: 0,
            mapped_bytes: 0
        })
    );
    let buffer = device.map_buffer(256)?;
    let before_teardown = device.telemetry();

    let teardown = device.teardown();
    assert_eq!(teardown.model_bytes_released, model.len() as u64);
    assert_eq!(teardown.mapped_bytes_released, 256);
    assert_eq!(teardown.buffers_released, 1);
    assert_eq!(teardown.bytes_released, model.len() as u64 + 256);
    assert_eq!(teardown.leaked_bytes, 0);
    assert_eq!(teardown.phase, DevicePhase::Discovered);
    assert_eq!(teardown.qualification, Qualification::SimulationOnly);
    assert_eq!(
        teardown.physical_qualification,
        PhysicalQualification::Blocked
    );
    assert_eq!(device.phase(), DevicePhase::Discovered);
    assert_eq!(device.firmware_info(), None);
    assert_eq!(device.device_memory_usage().total_bytes, 0);
    assert_eq!(device.device_memory_usage().active_buffers, 0);
    assert_eq!(
        device.unmap_buffer(buffer),
        Err(NpuError::InvalidBufferHandle)
    );
    assert_eq!(device.load_model(&model), Err(NpuError::FirmwareNotReady));

    let telemetry = device.telemetry();
    assert_eq!(telemetry.qualification, Qualification::SimulationOnly);
    assert_eq!(telemetry.bytes_released.label(), "simulated");
    assert!(matches!(
        (before_teardown.bytes_released, telemetry.bytes_released),
        (CounterReading::Simulated(before), CounterReading::Simulated(after))
            if after == before + model.len() as u64 + 256
    ));
    assert_eq!(telemetry.resident_bytes, CounterReading::Simulated(0));
    assert_eq!(telemetry.engine_cycles, CounterReading::Unavailable);
    assert_eq!(telemetry.energy_joules, CounterReading::Unavailable);

    let reset_after_teardown = device.reset()?;
    assert_eq!(reset_after_teardown.phase, DevicePhase::Discovered);
    assert_eq!(
        reset_after_teardown.qualification,
        Qualification::SimulationOnly
    );
    assert_eq!(
        reset_after_teardown.physical_qualification,
        PhysicalQualification::Blocked
    );
    assert!(matches!(
        device.telemetry().resets,
        CounterReading::Simulated(2)
    ));

    let _firmware = device.initialize_firmware(HOST_PROTOCOL_MAJOR, HOST_PROTOCOL_MINOR)?;
    let reset_ready = device.reset()?;
    assert_eq!(reset_ready.phase, DevicePhase::Discovered);
    assert_eq!(device.phase(), DevicePhase::Discovered);
    let _firmware = device.initialize_firmware(HOST_PROTOCOL_MAJOR, HOST_PROTOCOL_MINOR)?;
    let clean_teardown = device.teardown();
    assert_eq!(clean_teardown.bytes_released, 0);
    assert_eq!(clean_teardown.buffers_released, 0);
    assert_eq!(clean_teardown.leaked_bytes, 0);

    assert_eq!(
        NpuError::ResetBlockedActiveResources {
            model_loaded: true,
            active_buffers: 1,
            mapped_bytes: 8
        }
        .code(),
        "reset_blocked_active_resources"
    );
    Ok(())
}

#[test]
fn reset_blocks_on_active_buffers_without_model_and_firmware_teardown_fails_closed()
-> Result<(), NpuError> {
    let mut device = ready_device()?;
    let handle = device.map_buffer(128)?;
    assert_eq!(
        device.reset(),
        Err(NpuError::ResetBlockedActiveResources {
            model_loaded: false,
            active_buffers: 1,
            mapped_bytes: 128
        })
    );
    assert_eq!(device.phase(), DevicePhase::FirmwareReady);
    assert_eq!(device.device_memory_usage().mapped_bytes, 128);
    assert!(device.firmware_info().is_some());
    assert_eq!(device.unmap_buffer(handle)?, 128);
    let reset = device.reset()?;
    assert_eq!(reset.phase, DevicePhase::Discovered);
    assert_eq!(device.firmware_info(), None);
    assert_eq!(device.map_buffer(64), Err(NpuError::FirmwareNotReady));
    assert_eq!(
        device.load_model(&model_image(8)),
        Err(NpuError::FirmwareNotReady)
    );
    assert_eq!(
        device.unmap_buffer(handle),
        Err(NpuError::InvalidBufferHandle)
    );

    let mut torn_down = ready_device()?;
    let model = torn_down.load_model(&model_image(16))?;
    let buffer = torn_down.map_buffer(256)?;
    let teardown = torn_down.teardown();
    assert_eq!(teardown.leaked_bytes, 0);
    assert_eq!(teardown.bytes_released, model.bytes + 256);
    assert_eq!(torn_down.phase(), DevicePhase::Discovered);
    assert_eq!(torn_down.firmware_info(), None);
    assert_eq!(torn_down.map_buffer(64), Err(NpuError::FirmwareNotReady));
    assert_eq!(
        torn_down.execute_op(OP_RELU, &[1]),
        Err(NpuError::ModelNotLoaded)
    );
    assert_eq!(
        torn_down.unmap_buffer(buffer),
        Err(NpuError::InvalidBufferHandle)
    );
    assert_eq!(torn_down.device_memory_usage().total_bytes, 0);
    Ok(())
}

#[test]
fn npu_drill_emits_simulated_marker_with_physical_qualification_blocked() -> Result<(), NpuError> {
    let mut rendered = String::new();
    assert!(write_capability_matrix_json(&mut rendered).is_ok());
    assert_eq!(rendered, CAPABILITY_MATRIX_JSON);
    assert_eq!(CANDIDATES.len(), 3);

    assert!(matches!(
        probe_board("qemu-q35-reference"),
        Ok(result)
            if result.reason == UnsupportedReason::NoPhysicalNpuPresent
                && result.qualification == Qualification::Unsupported
                && result.physical_qualification == PhysicalQualification::Blocked
    ));
    assert!(matches!(
        probe_board("primary-x86_64"),
        Ok(result)
            if result.reason == UnsupportedReason::PhysicalHardwareUnavailable
                && result.physical_qualification == PhysicalQualification::Blocked
    ));
    assert!(matches!(
        probe_board("alternate-x86_64"),
        Ok(result)
            if result.reason == UnsupportedReason::PhysicalHardwareUnavailable
                && result.physical_qualification == PhysicalQualification::Blocked
    ));
    assert_eq!(probe_board("missing"), Err(ProbeError::UnknownBoard));

    let mut device = SimulatedNpu::new();
    let probe = device.probe();
    assert_eq!(probe.label, SIMULATION_LABEL);
    assert_eq!(probe.qualification, Qualification::SimulationOnly);
    assert_eq!(probe.physical_qualification, PhysicalQualification::Blocked);
    assert_eq!(probe.supported_ops.len(), 4);
    let _firmware = device.initialize_firmware(HOST_PROTOCOL_MAJOR, HOST_PROTOCOL_MINOR)?;
    let model = model_image(24);
    let loaded = device.load_model(&model)?;
    assert_eq!(loaded.qualification, Qualification::SimulationOnly);
    let buffer = device.map_buffer(128)?;
    let receipt = device.execute_op(OP_QUANTIZED_MATMUL, &[1, 2, 3])?;
    assert_eq!(receipt.qualification, Qualification::SimulationOnly);
    let operations = device.telemetry();
    assert!(matches!(
        operations.ops_executed,
        CounterReading::Simulated(1)
    ));
    assert_eq!(operations.engine_cycles, CounterReading::Unavailable);
    assert_eq!(device.unmap_buffer(buffer)?, 128);
    let unload = device.unload_model()?;
    assert_eq!(unload.phase, DevicePhase::FirmwareReady);
    let teardown = device.teardown();
    assert_eq!(teardown.leaked_bytes, 0);
    assert_eq!(teardown.phase, DevicePhase::Discovered);
    let reset = device.reset()?;
    assert_eq!(reset.physical_qualification, probe.physical_qualification);

    println!(
        "NPU_DRILL status=pass_simulated mode={} qualification={} physical_qualification={} probe=1 unsupported=1 capability_matrix=1 model_ops=1 memory_isolation=1 teardown=1 telemetry=1 reset=1 protocol_limits=1",
        probe.label,
        operations.qualification.as_str(),
        probe.physical_qualification.as_str()
    );
    Ok(())
}
