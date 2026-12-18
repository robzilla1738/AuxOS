//! Fence ordering, device-loss fallback/restart, protected-surface, edit-preservation and
//! CPU-vs-simulated-accelerated tolerance contract tests.

use auxos_graphics::{
    BackendInfo, BackendKind, Color, CpuFallbackBackend, DeviceLossPoint, DeviceLossReason,
    DeviceStatus, EditField, EditStore, FenceRole, FrameBuffer, GraphicsError, PaintOp,
    PresentationBackend, ProtectedSurface, RenderArtifact, RendererMode, RuneFrame, RunePresenter,
    SemanticNode, SimulatedAcceleratedBackend, TolerancePolicy, compare_rendering,
    present_frame_with_backend, render_protected_reference,
};
use auxos_surface_platform::inspector::{InspectorState, PROTECTED_APPROVAL_RECT};
use auxos_surface_platform::semantic::{TinyText, write_snapshot_projection};
use core::fmt::Write as _;

fn must_ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T, E: core::fmt::Debug>(result: Result<T, E>) -> E {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn tiny(text: &str) -> TinyText {
    let mut out = TinyText::empty();
    let result = out.write_str(text);
    assert!(result.is_ok());
    out
}

fn edited_store() -> EditStore {
    let mut edits = EditStore::new();
    must_ok(edits.set(EditField::InspectorNote, "Preserve my note"));
    must_ok(edits.set(EditField::DocumentSnippet, "Local diff edited"));
    edits
}

fn sample_frame(frame_id: u64) -> RuneFrame {
    let state = InspectorState::new();
    let edits = edited_store();
    must_ok(RuneFrame::from_inspector(
        frame_id,
        &state,
        &edits,
        frame_id.saturating_mul(16),
    ))
}

fn presenter_with_edits() -> RunePresenter {
    let mut presenter = RunePresenter::new();
    must_ok(presenter.set_edit(EditField::InspectorNote, "Preserve my note"));
    must_ok(presenter.set_edit(EditField::DocumentSnippet, "Local diff edited"));
    presenter
}

fn artifact_has_edit(artifact: &RenderArtifact, field: EditField, text: &str) -> bool {
    let mut index = 0usize;
    while index < artifact.semantics.nodes.len() {
        let node = &artifact.semantics.nodes[index];
        if node.key == field.key() && node.text.as_str() == text {
            return true;
        }
        index += 1;
    }
    false
}

fn artifact_has_text_run(artifact: &RenderArtifact, text: &str) -> bool {
    let mut index = 0usize;
    while index < artifact.text_runs.len() {
        let run = &artifact.text_runs[index];
        if run.text == text && run.coverage_pixels > 0 {
            return true;
        }
        index += 1;
    }
    false
}

fn count_nonzero(values: &[u8]) -> usize {
    let mut count = 0usize;
    let mut index = 0usize;
    while index < values.len() {
        if values[index] != 0 {
            count += 1;
        }
        index += 1;
    }
    count
}

fn first_mask_index(mask: &[u8]) -> usize {
    let mut index = 0usize;
    while index < mask.len() {
        if mask[index] != 0 {
            return index;
        }
        index += 1;
    }
    unreachable!()
}

fn bump_channel(pixels: &mut FrameBuffer, pixel_index: usize, delta: u8) {
    let offset = pixel_index * 4;
    let bytes = pixels.pixels_mut();
    if let Some(value) = bytes.get(offset).copied() {
        let updated = if value <= 255 - delta {
            value + delta
        } else {
            value - delta
        };
        if let Some(slot) = bytes.get_mut(offset) {
            *slot = updated;
        }
    }
}

#[test]
fn explicit_fence_order_rejects_out_of_order_work_and_stale_epochs() {
    let frame = sample_frame(1);
    let mut sim = SimulatedAcceleratedBackend::new();
    assert_eq!(sim.info().kind(), BackendKind::SoftwareSimulatedAccelerated);
    assert_eq!(sim.info().label(), "software_simulated_accelerated_fixture");
    assert!(sim.info().simulated_accelerated());
    assert!(!sim.info().physical_acceleration());
    assert_eq!(sim.info().qualification_status(), "blocked");
    assert_eq!(sim.status(), DeviceStatus::Ready);
    assert_eq!(sim.epoch(), 1);

    let target = must_ok(sim.begin_frame(1));
    let acquire = target.acquire_fence();
    assert_eq!(acquire.epoch(), 1);
    assert_eq!(acquire.sequence(), 1);
    assert_eq!(acquire.role(), FenceRole::Acquire);
    assert_eq!(sim.fence_signaled(acquire), Ok(false));

    // Rendering before the acquire fence is signaled is rejected.
    assert_eq!(
        must_err(sim.submit_render(target, &frame)),
        GraphicsError::FenceNotSignaled
    );
    assert_eq!(must_ok(sim.advance_next_fence()), Some(acquire));
    assert_eq!(sim.fence_signaled(acquire), Ok(true));
    assert_eq!(must_ok(sim.advance_next_fence()), None);

    let submission = must_ok(sim.submit_render(target, &frame));
    let complete = submission.complete_fence();
    assert_eq!(complete.sequence(), 2);
    assert_eq!(complete.role(), FenceRole::RenderComplete);
    assert_eq!(sim.fence_signaled(complete), Ok(false));

    // Presenting before render completion is rejected.
    assert_eq!(
        must_err(sim.prepare_present(submission)),
        GraphicsError::FenceNotSignaled
    );
    must_ok(sim.wait_fence(complete));
    assert_eq!(sim.fence_signaled(complete), Ok(true));

    let request = must_ok(sim.prepare_present(submission));
    let release = request.release_fence();
    assert_eq!(release.sequence(), 3);
    assert_eq!(release.role(), FenceRole::Release);
    assert_eq!(sim.fence_signaled(release), Ok(false));

    let mut front = FrameBuffer::new();
    // Scanout before the release fence is rejected and the front buffer stays untouched.
    assert_eq!(
        must_err(sim.commit_present(request, &mut front)),
        GraphicsError::FenceNotSignaled
    );
    assert!(front.pixels().iter().all(|&byte| byte == 0));
    must_ok(sim.wait_fence(release));
    assert_eq!(sim.fence_signaled(release), Ok(true));

    let (receipt, artifact) = must_ok(sim.commit_present(request, &mut front));
    assert_eq!(
        receipt.backend().kind(),
        BackendKind::SoftwareSimulatedAccelerated
    );
    assert_eq!(receipt.epoch(), 1);
    assert_eq!(receipt.acquire_fence(), acquire);
    assert_eq!(receipt.complete_fence(), complete);
    assert_eq!(receipt.release_fence(), release);
    assert_eq!(receipt.bytes_written(), auxos_graphics::FRAME_BYTES);
    assert_eq!(front, artifact.pixels);
    assert_eq!(artifact.frame_id, 1);

    let records = sim.fence_records();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].fence(), acquire);
    assert_eq!(records[1].fence(), complete);
    assert_eq!(records[2].fence(), release);
    assert!(records[0].signaled() && records[1].signaled() && records[2].signaled());
    let signaled = sim.signaled_fences();
    assert_eq!(signaled.len(), 3);
    assert_eq!(signaled[0], acquire);
    assert_eq!(signaled[1], complete);
    assert_eq!(signaled[2], release);

    // The next frame continues the sequence; reset increments the epoch and stales old fences.
    let next_target = must_ok(sim.begin_frame(2));
    assert_eq!(next_target.acquire_fence().sequence(), 4);
    assert_eq!(sim.fence_signaled(next_target.acquire_fence()), Ok(false));
    must_ok(sim.reset());
    assert_eq!(sim.epoch(), 2);
    assert_eq!(
        must_err(sim.fence_signaled(next_target.acquire_fence())),
        GraphicsError::StaleFence
    );
    assert_eq!(
        must_err(sim.submit_render(next_target, &frame)),
        GraphicsError::StaleFrameTarget
    );
    assert_eq!(sim.status(), DeviceStatus::Ready);

    // CPU fallback backend issues the same ordered fence roles and signals them synchronously.
    let mut cpu = CpuFallbackBackend::new();
    assert_eq!(cpu.info().kind(), BackendKind::CpuReferenceFallback);
    assert_eq!(cpu.info().label(), "cpu_reference_renderer");
    assert!(!cpu.info().simulated_accelerated());
    assert!(!cpu.info().physical_acceleration());
    let mut cpu_front = FrameBuffer::new();
    let (cpu_receipt, cpu_artifact) =
        must_ok(present_frame_with_backend(&mut cpu, &frame, &mut cpu_front));
    assert_eq!(cpu_receipt.epoch(), 1);
    assert_eq!(cpu_receipt.acquire_fence().role(), FenceRole::Acquire);
    assert_eq!(
        cpu_receipt.complete_fence().role(),
        FenceRole::RenderComplete
    );
    assert_eq!(cpu_receipt.release_fence().role(), FenceRole::Release);
    assert_eq!(cpu_receipt.acquire_fence().sequence(), 1);
    assert_eq!(cpu_receipt.complete_fence().sequence(), 2);
    assert_eq!(cpu_receipt.release_fence().sequence(), 3);
    assert!(must_ok(cpu.fence_signaled(cpu_receipt.release_fence())));
    assert_eq!(cpu_front, cpu_artifact.pixels);
    assert_eq!(cpu.fence_records().len(), 3);
    assert_eq!(cpu.signaled_fences().len(), 3);
    assert_eq!(must_ok(cpu.advance_next_fence()), None);
    must_ok(cpu.reset());
    assert_eq!(cpu.epoch(), 2);
    assert_eq!(
        must_err(cpu.wait_fence(cpu_receipt.complete_fence())),
        GraphicsError::StaleFence
    );
}

#[test]
fn device_loss_falls_back_to_cpu_and_restart_preserves_protected_surface_and_edits() {
    let protected = ProtectedSurface::system();
    let reference_band = render_protected_reference(&protected).crop_bgra(PROTECTED_APPROVAL_RECT);
    assert!(!reference_band.is_empty());
    let points = [
        DeviceLossPoint::Acquire,
        DeviceLossPoint::RenderComplete,
        DeviceLossPoint::Release,
        DeviceLossPoint::Commit,
    ];
    for point in points {
        let mut presenter = presenter_with_edits();
        let first = must_ok(presenter.render_frame());
        assert_eq!(
            first.backend.kind(),
            BackendKind::SoftwareSimulatedAccelerated
        );
        assert!(!first.fallback_used);
        assert!(first.recovered_loss.is_none());
        assert!(artifact_has_edit(
            &first.artifact,
            EditField::InspectorNote,
            "Preserve my note"
        ));
        assert!(artifact_has_text_run(&first.artifact, "Preserve my note"));
        let band_after_first = presenter.front().crop_bgra(PROTECTED_APPROVAL_RECT);
        assert_eq!(band_after_first, reference_band);
        assert_eq!(presenter.protected_band(), reference_band.as_slice());

        presenter.arm_device_loss(point, DeviceLossReason::DeviceHang);
        let fallback = must_ok(presenter.render_frame());
        assert!(fallback.fallback_used);
        assert_eq!(fallback.recovered_loss, Some(DeviceLossReason::DeviceHang));
        assert_eq!(fallback.backend.kind(), BackendKind::CpuReferenceFallback);
        assert_eq!(
            fallback.receipt.backend().kind(),
            BackendKind::CpuReferenceFallback
        );
        assert_eq!(
            presenter.renderer_mode().loss_reason(),
            Some(DeviceLossReason::DeviceHang)
        );
        assert_eq!(presenter.renderer().loss_count(), 1);
        assert_eq!(presenter.renderer().fallback_frames(), 1);
        assert!(artifact_has_edit(
            &fallback.artifact,
            EditField::DocumentSnippet,
            "Local diff edited"
        ));
        assert!(artifact_has_text_run(
            &fallback.artifact,
            "Local diff edited"
        ));
        assert_eq!(*presenter.front(), fallback.artifact.pixels);
        assert_eq!(
            presenter.front().crop_bgra(PROTECTED_APPROVAL_RECT),
            band_after_first
        );

        // Fallback stays latched without counting a second loss.
        let fallback_again = must_ok(presenter.render_frame());
        assert!(fallback_again.fallback_used);
        assert!(fallback_again.recovered_loss.is_none());
        assert_eq!(
            fallback_again.backend.kind(),
            BackendKind::CpuReferenceFallback
        );
        assert_eq!(presenter.renderer().loss_count(), 1);
        assert_eq!(presenter.renderer().fallback_frames(), 2);
        assert_eq!(
            presenter.front().crop_bgra(PROTECTED_APPROVAL_RECT),
            reference_band
        );

        let front_before_restart = presenter.front().clone();
        let edits_before_restart = presenter.edits().clone();
        let mode_before_restart = presenter.renderer_mode();
        let restart = must_ok(presenter.restart_renderer());
        assert_eq!(restart.restart_count, 1);
        assert_eq!(restart.previous_mode, mode_before_restart);
        assert!(restart.previous_mode.is_fallback());
        assert!(restart.new_epoch > 1);
        assert_eq!(*presenter.front(), front_before_restart);
        assert_eq!(presenter.edits(), &edits_before_restart);
        assert_eq!(
            presenter.front().crop_bgra(PROTECTED_APPROVAL_RECT),
            band_after_first
        );
        assert_eq!(
            presenter.renderer_mode(),
            RendererMode::SoftwareSimulatedAccelerated
        );

        let restarted = must_ok(presenter.render_frame());
        assert_eq!(
            restarted.backend.kind(),
            BackendKind::SoftwareSimulatedAccelerated
        );
        assert!(!restarted.fallback_used);
        assert!(restarted.recovered_loss.is_none());
        assert_eq!(restarted.receipt.epoch(), restart.new_epoch);
        assert!(artifact_has_edit(
            &restarted.artifact,
            EditField::InspectorNote,
            "Preserve my note"
        ));
        assert!(artifact_has_edit(
            &restarted.artifact,
            EditField::DocumentSnippet,
            "Local diff edited"
        ));
        assert!(artifact_has_text_run(
            &restarted.artifact,
            "Preserve my note"
        ));
        assert!(artifact_has_text_run(
            &restarted.artifact,
            "Local diff edited"
        ));
        assert_eq!(*presenter.front(), restarted.artifact.pixels);
        assert_eq!(
            presenter.front().crop_bgra(PROTECTED_APPROVAL_RECT),
            reference_band
        );
        assert_eq!(presenter.edit(EditField::InspectorNote), "Preserve my note");
        assert_eq!(
            presenter.edit(EditField::DocumentSnippet),
            "Local diff edited"
        );
        assert_eq!(presenter.renderer().restart_count(), 1);
        assert_eq!(presenter.renderer().accelerated_frames(), 2);
        assert_eq!(presenter.renderer().fallback_frames(), 2);
    }

    // Immediate loss injection also falls back with edits and protected surface intact.
    let mut presenter = presenter_with_edits();
    let first = must_ok(presenter.render_frame());
    assert_eq!(
        first.backend.kind(),
        BackendKind::SoftwareSimulatedAccelerated
    );
    let band_before = presenter.front().crop_bgra(PROTECTED_APPROVAL_RECT);
    must_ok(presenter.inject_device_loss(DeviceLossReason::HardwareRemoved));
    let fallback = must_ok(presenter.render_frame());
    assert!(fallback.fallback_used);
    assert_eq!(
        fallback.recovered_loss,
        Some(DeviceLossReason::HardwareRemoved)
    );
    assert_eq!(fallback.backend.kind(), BackendKind::CpuReferenceFallback);
    assert_eq!(presenter.renderer().loss_count(), 1);
    assert_eq!(
        presenter.front().crop_bgra(PROTECTED_APPROVAL_RECT),
        band_before
    );
    assert_eq!(
        presenter.front().crop_bgra(PROTECTED_APPROVAL_RECT),
        reference_band
    );
    assert!(artifact_has_edit(
        &fallback.artifact,
        EditField::InspectorNote,
        "Preserve my note"
    ));
}

#[test]
fn cpu_and_simulated_accelerated_renders_compare_within_semantic_text_image_tolerances() {
    let state = InspectorState::new();
    let edits = edited_store();
    let frame = must_ok(RuneFrame::from_inspector(7, &state, &edits, 7 * 16));
    let protected = ProtectedSurface::system();
    let mut cpu = CpuFallbackBackend::new();
    let mut sim = SimulatedAcceleratedBackend::new();
    let mut cpu_front = FrameBuffer::new();
    let mut sim_front = FrameBuffer::new();
    let (cpu_receipt, cpu_artifact) =
        must_ok(present_frame_with_backend(&mut cpu, &frame, &mut cpu_front));
    let (sim_receipt, sim_artifact) =
        must_ok(present_frame_with_backend(&mut sim, &frame, &mut sim_front));
    assert_eq!(
        cpu_receipt.backend().kind(),
        BackendKind::CpuReferenceFallback
    );
    assert_eq!(
        sim_receipt.backend().kind(),
        BackendKind::SoftwareSimulatedAccelerated
    );
    assert_eq!(cpu_front, sim_front);
    assert_eq!(cpu_front, cpu_artifact.pixels);

    let policy = TolerancePolicy::default();
    let report = compare_rendering(&cpu_artifact, &sim_artifact, &protected, policy);
    assert!(report.frames_compatible);
    assert!(report.semantic_exact);
    assert!(report.text_runs_match);
    assert!(report.text_ok);
    assert!(report.image_ok);
    assert!(report.protected_exact);
    assert!(report.passed);
    assert_eq!(report.image_max_channel_delta, 0);
    assert_eq!(report.image_mismatch_permille, 0);
    assert_eq!(report.text_max_channel_delta, 0);
    assert_eq!(report.text_mismatch_permille, 0);
    assert_eq!(report.text_max_coverage_delta_permille, 0);
    assert!(compare_rendering(&cpu_artifact, &cpu_artifact, &protected, policy).passed);

    let mut expected_projection = String::new();
    write_snapshot_projection(&state, "renderer_frame", 7 * 16, &mut expected_projection);
    assert_eq!(
        cpu_artifact.semantics.platform_projection,
        expected_projection
    );
    assert_eq!(
        sim_artifact.semantics.platform_projection,
        expected_projection
    );
    assert_eq!(cpu_artifact.semantics, sim_artifact.semantics);

    let expected_texts = [
        "AuxOS Grant Inspector",
        "Read Document",
        "Preserve my note",
        "Local diff edited",
        "SYSTEM PROTECTED APPROVAL REGION",
        "Hardware-authenticated input only. Untrusted overlap forbidden.",
    ];
    let mut text_index = 0usize;
    while text_index < expected_texts.len() {
        assert!(
            artifact_has_text_run(&cpu_artifact, expected_texts[text_index]),
            "missing CPU text run {}",
            expected_texts[text_index]
        );
        assert!(
            artifact_has_text_run(&sim_artifact, expected_texts[text_index]),
            "missing accelerated text run {}",
            expected_texts[text_index]
        );
        text_index += 1;
    }
    let image_pixels = count_nonzero(&sim_artifact.image_mask);
    let text_pixels = count_nonzero(&sim_artifact.text_mask);
    assert!(image_pixels > 100);
    assert!(text_pixels > 100);
    let reference_band = render_protected_reference(&protected).crop_bgra(PROTECTED_APPROVAL_RECT);
    assert_eq!(
        sim_artifact.pixels.crop_bgra(PROTECTED_APPROVAL_RECT),
        reference_band
    );

    // Image tolerance: bounded single-pixel delta passes, larger delta or mass perturbation fails.
    let mut image_small = sim_artifact.clone();
    let image_index = first_mask_index(&image_small.image_mask);
    bump_channel(&mut image_small.pixels, image_index, 2);
    let image_small_report = compare_rendering(&cpu_artifact, &image_small, &protected, policy);
    assert!(image_small_report.image_ok);
    assert!(image_small_report.passed);
    assert_eq!(image_small_report.image_max_channel_delta, 2);

    let mut image_spike = sim_artifact.clone();
    let image_spike_index = first_mask_index(&image_spike.image_mask);
    bump_channel(&mut image_spike.pixels, image_spike_index, 8);
    let image_spike_report = compare_rendering(&cpu_artifact, &image_spike, &protected, policy);
    assert!(!image_spike_report.image_ok);
    assert!(!image_spike_report.passed);
    assert!(image_spike_report.image_max_channel_delta >= 8);

    let mut image_many = sim_artifact.clone();
    let target_changes = image_pixels / 30 + 2;
    let mut changed = 0usize;
    let mut mask_index = 0usize;
    while mask_index < image_many.image_mask.len() && changed < target_changes {
        if image_many.image_mask[mask_index] != 0 {
            bump_channel(&mut image_many.pixels, mask_index, 2);
            changed += 1;
        }
        mask_index += 1;
    }
    assert_eq!(changed, target_changes);
    let image_many_report = compare_rendering(&cpu_artifact, &image_many, &protected, policy);
    assert!(!image_many_report.image_ok);
    assert!(!image_many_report.passed);
    assert_eq!(image_many_report.image_max_channel_delta, 2);
    assert!(image_many_report.image_mismatch_permille > policy.image_max_mismatch_permille);

    // Text tolerance: bounded single-pixel delta passes; channel, coverage and content changes fail.
    let mut text_small = sim_artifact.clone();
    let text_index_value = first_mask_index(&text_small.text_mask);
    bump_channel(&mut text_small.pixels, text_index_value, 2);
    let text_small_report = compare_rendering(&cpu_artifact, &text_small, &protected, policy);
    assert!(text_small_report.text_ok);
    assert!(text_small_report.passed);
    assert_eq!(text_small_report.text_max_channel_delta, 2);

    let mut text_spike = sim_artifact.clone();
    let text_spike_index = first_mask_index(&text_spike.text_mask);
    bump_channel(&mut text_spike.pixels, text_spike_index, 8);
    let text_spike_report = compare_rendering(&cpu_artifact, &text_spike, &protected, policy);
    assert!(!text_spike_report.text_ok);
    assert!(!text_spike_report.passed);

    let mut text_coverage = sim_artifact.clone();
    let mut mask_cursor = 0usize;
    while mask_cursor < text_coverage.text_mask.len() {
        if text_coverage.text_mask[mask_cursor] != 0 && mask_cursor.is_multiple_of(2) {
            text_coverage.text_mask[mask_cursor] = 0;
        }
        mask_cursor += 1;
    }
    let text_coverage_report = compare_rendering(&cpu_artifact, &text_coverage, &protected, policy);
    assert!(!text_coverage_report.text_ok);
    assert!(!text_coverage_report.passed);
    assert!(
        text_coverage_report.text_max_coverage_delta_permille
            > policy.text_max_coverage_delta_permille
    );

    // Semantic output is exact and strict.
    let mut semantic_bad = sim_artifact.clone();
    semantic_bad.semantics.nodes[0].text = tiny("TAMPERED");
    let semantic_bad_report = compare_rendering(&cpu_artifact, &semantic_bad, &protected, policy);
    assert!(!semantic_bad_report.semantic_exact);
    assert!(!semantic_bad_report.passed);
    assert!(semantic_bad_report.text_ok);
    assert!(semantic_bad_report.image_ok);

    // Protected surface is exact and strict.
    let mut protected_bad = sim_artifact.clone();
    let protected_pixel = 396 * 640 + 600;
    bump_channel(&mut protected_bad.pixels, protected_pixel, 12);
    let protected_bad_report = compare_rendering(&cpu_artifact, &protected_bad, &protected, policy);
    assert!(!protected_bad_report.protected_exact);
    assert!(protected_bad_report.frames_compatible);
    assert!(!protected_bad_report.passed);

    let mut wrong_frame = sim_artifact.clone();
    wrong_frame.frame_id = 8;
    let wrong_frame_report = compare_rendering(&cpu_artifact, &wrong_frame, &protected, policy);
    assert!(!wrong_frame_report.frames_compatible);
    assert!(!wrong_frame_report.passed);
}

#[test]
fn untrusted_ops_cannot_damage_protected_surface_and_edit_store_is_bounded() {
    let state = InspectorState::new();
    let edits = edited_store();
    let protected = ProtectedSurface::system();
    let mut frame = must_ok(RuneFrame::from_inspector(3, &state, &edits, 48));
    must_ok(frame.push_op(PaintOp::Fill {
        rect: [0.0, 0.0, 640.0, 400.0],
        color: Color::rgb(255, 0, 255),
    }));
    must_ok(frame.push_op(PaintOp::Text {
        origin: [14.0, 334.0],
        text: tiny("TAMPERED PROTECTED SURFACE"),
        color: Color::rgb(255, 255, 255),
    }));
    let mut backend = CpuFallbackBackend::new();
    let mut front = FrameBuffer::new();
    let (_, artifact) = must_ok(present_frame_with_backend(&mut backend, &frame, &mut front));
    let reference_band = render_protected_reference(&protected).crop_bgra(PROTECTED_APPROVAL_RECT);
    assert_eq!(
        artifact.pixels.crop_bgra(PROTECTED_APPROVAL_RECT),
        reference_band
    );
    assert_eq!(front.crop_bgra(PROTECTED_APPROVAL_RECT), reference_band);

    let mut malicious_coverage = None;
    let mut index = 0usize;
    while index < artifact.text_runs.len() {
        if artifact.text_runs[index].text == "TAMPERED PROTECTED SURFACE" {
            malicious_coverage = Some(artifact.text_runs[index].coverage_pixels);
        }
        index += 1;
    }
    assert_eq!(malicious_coverage, Some(0));

    assert_eq!(protected.rect(), PROTECTED_APPROVAL_RECT);
    assert_eq!(protected.title(), "SYSTEM PROTECTED APPROVAL REGION");
    assert_eq!(
        protected.detail(),
        "Hardware-authenticated input only. Untrusted overlap forbidden."
    );

    let mut edits = EditStore::new();
    let oversized = "x".repeat(65);
    assert_eq!(
        must_err(edits.set(EditField::InspectorNote, &oversized)),
        GraphicsError::EditTooLarge
    );
    must_ok(edits.set(EditField::InspectorNote, "within limit"));
    assert_eq!(edits.as_str(EditField::InspectorNote), "within limit");
}

#[test]
fn extreme_text_origins_do_not_overflow_or_damage_protected_surface() {
    let state = InspectorState::new();
    let edits = EditStore::new();
    let protected = ProtectedSurface::system();
    let reference_band = render_protected_reference(&protected).crop_bgra(protected.rect());
    let origins = [
        [f32::MAX, f32::MAX],
        [f32::MIN, f32::MIN],
        [f32::INFINITY, f32::NEG_INFINITY],
        [f32::NAN, f32::NAN],
    ];
    for origin in origins {
        let mut frame = must_ok(RuneFrame::from_inspector(3, &state, &edits, 48));
        must_ok(frame.push_op(PaintOp::Text {
            origin,
            text: tiny("A"),
            color: Color::rgb(255, 255, 255),
        }));
        let mut backend = CpuFallbackBackend::new();
        let mut front = FrameBuffer::new();
        let (_, artifact) = must_ok(present_frame_with_backend(&mut backend, &frame, &mut front));
        assert_eq!(artifact.pixels.crop_bgra(protected.rect()), reference_band);
        assert_eq!(front.crop_bgra(protected.rect()), reference_band);
        let mut run_index = usize::MAX;
        let mut index = 0usize;
        while index < artifact.text_runs.len() {
            if artifact.text_runs[index].text == "A" {
                run_index = index;
            }
            index += 1;
        }
        assert!(run_index < artifact.text_runs.len());
        if origin[0].is_finite() && origin[1].is_finite() {
            assert_eq!(artifact.text_runs[run_index].coverage_pixels, 0);
        }
    }
}

#[test]
fn compare_enforces_uncovered_pixels_origin_bounds_and_exact_tolerance_edges() {
    let state = InspectorState::new();
    let edits = edited_store();
    let frame = must_ok(RuneFrame::from_inspector(7, &state, &edits, 7 * 16));
    let protected = ProtectedSurface::system();
    let mut cpu = CpuFallbackBackend::new();
    let mut sim = SimulatedAcceleratedBackend::new();
    let mut cpu_front = FrameBuffer::new();
    let mut sim_front = FrameBuffer::new();
    let (_, cpu_artifact) = must_ok(present_frame_with_backend(&mut cpu, &frame, &mut cpu_front));
    let (_, sim_artifact) = must_ok(present_frame_with_backend(&mut sim, &frame, &mut sim_front));
    let policy = TolerancePolicy::default();

    // Background/fill pixels outside declared text/image layers and outside the protected band
    // have no tolerance allowance and must match exactly.
    let mut background_bad = sim_artifact.clone();
    let background_index = 5 * auxos_graphics::RASTER_WIDTH as usize + 5;
    assert_eq!(background_bad.text_mask[background_index], 0);
    assert_eq!(background_bad.image_mask[background_index], 0);
    bump_channel(&mut background_bad.pixels, background_index, 40);
    let background_report = compare_rendering(&cpu_artifact, &background_bad, &protected, policy);
    assert!(!background_report.frames_compatible);
    assert!(background_report.semantic_exact);
    assert!(background_report.text_ok);
    assert!(background_report.image_ok);
    assert!(background_report.protected_exact);
    assert!(!background_report.passed);

    // Image channel tolerance is inclusive at exactly 4 and fails at 5.
    let mut image_four = sim_artifact.clone();
    let image_four_index = first_mask_index(&image_four.image_mask);
    bump_channel(&mut image_four.pixels, image_four_index, 4);
    let image_four_report = compare_rendering(&cpu_artifact, &image_four, &protected, policy);
    assert_eq!(image_four_report.image_max_channel_delta, 4);
    assert!(image_four_report.image_ok);
    assert!(image_four_report.passed);

    let mut image_five = sim_artifact.clone();
    let image_five_index = first_mask_index(&image_five.image_mask);
    bump_channel(&mut image_five.pixels, image_five_index, 5);
    let image_five_report = compare_rendering(&cpu_artifact, &image_five, &protected, policy);
    assert_eq!(image_five_report.image_max_channel_delta, 5);
    assert!(!image_five_report.image_ok);
    assert!(!image_five_report.passed);

    // Text channel tolerance is inclusive at exactly 2 and fails at 3.
    let mut text_two = sim_artifact.clone();
    let text_two_index = first_mask_index(&text_two.text_mask);
    bump_channel(&mut text_two.pixels, text_two_index, 2);
    let text_two_report = compare_rendering(&cpu_artifact, &text_two, &protected, policy);
    assert_eq!(text_two_report.text_max_channel_delta, 2);
    assert!(text_two_report.text_ok);
    assert!(text_two_report.passed);

    let mut text_three = sim_artifact.clone();
    let text_three_index = first_mask_index(&text_three.text_mask);
    bump_channel(&mut text_three.pixels, text_three_index, 3);
    let text_three_report = compare_rendering(&cpu_artifact, &text_three, &protected, policy);
    assert_eq!(text_three_report.text_max_channel_delta, 3);
    assert!(!text_three_report.text_ok);
    assert!(!text_three_report.passed);

    // Text run origin tolerance is inclusive at 1 px and fails at 2 px.
    let mut origin_one = sim_artifact.clone();
    origin_one.text_runs[0].origin[0] += 1;
    let origin_one_report = compare_rendering(&cpu_artifact, &origin_one, &protected, policy);
    assert!(origin_one_report.text_runs_match);
    assert!(origin_one_report.text_ok);
    assert!(origin_one_report.passed);

    let mut origin_two = sim_artifact.clone();
    origin_two.text_runs[0].origin[1] += 2;
    let origin_two_report = compare_rendering(&cpu_artifact, &origin_two, &protected, policy);
    assert!(!origin_two_report.text_runs_match);
    assert!(!origin_two_report.text_ok);
    assert!(!origin_two_report.passed);

    // Text run content and count must match exactly.
    let mut label_bad = sim_artifact.clone();
    label_bad.text_runs[0].text.push('X');
    let label_bad_report = compare_rendering(&cpu_artifact, &label_bad, &protected, policy);
    assert!(!label_bad_report.text_runs_match);
    assert!(!label_bad_report.passed);

    let mut extra_run = sim_artifact.clone();
    let mut extra = extra_run.text_runs[0].clone();
    extra.text = String::from("EXTRA RUN");
    extra_run.text_runs.push(extra);
    let extra_run_report = compare_rendering(&cpu_artifact, &extra_run, &protected, policy);
    assert!(!extra_run_report.text_runs_match);
    assert!(!extra_run_report.passed);

    // Malformed mask geometry fails closed as incompatible frames.
    let mut short_mask = sim_artifact.clone();
    let _ = short_mask.image_mask.pop();
    let short_mask_report = compare_rendering(&cpu_artifact, &short_mask, &protected, policy);
    assert!(!short_mask_report.frames_compatible);
    assert!(!short_mask_report.semantic_exact);
    assert_eq!(short_mask_report.text_max_channel_delta, u8::MAX);
    assert!(!short_mask_report.passed);
}

fn node_index(nodes: &[SemanticNode], key: &str) -> usize {
    let mut index = 0usize;
    while index < nodes.len() {
        if nodes[index].key == key {
            return index;
        }
        index += 1;
    }
    unreachable!()
}

#[test]
fn protected_semantic_validation_rejects_malformed_geometry_and_tampering() {
    let protected = ProtectedSurface::system();
    let frame = sample_frame(3);
    let nodes = frame.semantics().nodes.clone();
    must_ok(protected.validate_semantics(&nodes));

    // Untrusted geometry that cannot be proven disjoint (NaN or non-positive size) fails closed.
    let mut bad_untrusted = nodes.clone();
    let title_index = node_index(&bad_untrusted, "inspector-title");
    bad_untrusted[title_index].rect = [f32::NAN, 10.0, 50.0, 10.0];
    assert_eq!(
        must_err(protected.validate_semantics(&bad_untrusted)),
        GraphicsError::ProtectedRegionOverlap
    );

    let mut negative_extent = nodes.clone();
    let title_index = node_index(&negative_extent, "inspector-title");
    negative_extent[title_index].rect = [10.0, 10.0, -5.0, 10.0];
    assert_eq!(
        must_err(protected.validate_semantics(&negative_extent)),
        GraphicsError::ProtectedRegionOverlap
    );

    let mut overlap = nodes.clone();
    let title_index = node_index(&overlap, "inspector-title");
    overlap[title_index].rect = [0.0, 320.0, 640.0, 80.0];
    assert_eq!(
        must_err(protected.validate_semantics(&overlap)),
        GraphicsError::ProtectedRegionOverlap
    );

    // Protected region geometry must be finite and canonical.
    let mut region_nan = nodes.clone();
    let region_index = node_index(&region_nan, "protected-approval-region");
    region_nan[region_index].rect = [f32::NAN, 320.0, 640.0, 80.0];
    assert_eq!(
        must_err(protected.validate_semantics(&region_nan)),
        GraphicsError::ProtectedSurfaceDamaged
    );

    // Protected title moved outside the protected band with intact text is still damage.
    let mut title_moved = nodes.clone();
    let title_index = node_index(&title_moved, "protected-approval-title");
    title_moved[title_index].rect = [500.0, 10.0, 100.0, 10.0];
    assert_eq!(
        must_err(protected.validate_semantics(&title_moved)),
        GraphicsError::ProtectedSurfaceDamaged
    );

    // Protected title accessible name tampering is rejected.
    let mut title_accessible = nodes.clone();
    let title_index = node_index(&title_accessible, "protected-approval-title");
    title_accessible[title_index].accessible_name = tiny("TAMPERED");
    assert_eq!(
        must_err(protected.validate_semantics(&title_accessible)),
        GraphicsError::ProtectedSurfaceDamaged
    );

    // Duplicate protected or root nodes cannot hide untrusted overlap.
    let mut duplicate_region = nodes.clone();
    let region_index = node_index(&duplicate_region, "protected-approval-region");
    let duplicate = duplicate_region[region_index];
    duplicate_region.push(duplicate);
    assert_eq!(
        must_err(protected.validate_semantics(&duplicate_region)),
        GraphicsError::ProtectedSurfaceDamaged
    );

    let mut duplicate_root = nodes.clone();
    let root_index = node_index(&duplicate_root, "grant-inspector-root");
    let duplicate = duplicate_root[root_index];
    duplicate_root.push(duplicate);
    assert_eq!(
        must_err(protected.validate_semantics(&duplicate_root)),
        GraphicsError::ProtectedSurfaceDamaged
    );

    // Root geometry is validated instead of being blindly skipped.
    let mut moved_root = nodes.clone();
    let root_index = node_index(&moved_root, "grant-inspector-root");
    moved_root[root_index].rect = [0.0, 0.0, 320.0, 400.0];
    assert_eq!(
        must_err(protected.validate_semantics(&moved_root)),
        GraphicsError::ProtectedSurfaceDamaged
    );
}

#[test]
fn fence_tokens_are_single_use_and_reset_recovers_after_device_loss() {
    let frame = sample_frame(4);
    let mut sim = SimulatedAcceleratedBackend::new();
    let mut front = FrameBuffer::new();
    assert_eq!(must_err(sim.begin_frame(0)), GraphicsError::InvalidFrameId);
    let target = must_ok(sim.begin_frame(4));
    assert_eq!(must_err(sim.begin_frame(4)), GraphicsError::FrameBusy);
    must_ok(sim.wait_fence(target.acquire_fence()));
    let submission = must_ok(sim.submit_render(target, &frame));
    assert_eq!(
        must_err(sim.submit_render(target, &frame)),
        GraphicsError::StaleFrameTarget
    );
    assert_eq!(
        must_err(sim.prepare_present(submission)),
        GraphicsError::FenceNotSignaled
    );
    must_ok(sim.wait_fence(submission.complete_fence()));
    let request = must_ok(sim.prepare_present(submission));
    assert_eq!(
        must_err(sim.prepare_present(submission)),
        GraphicsError::StaleFrameTarget
    );
    assert_eq!(
        must_err(sim.commit_present(request, &mut front)),
        GraphicsError::FenceNotSignaled
    );
    assert!(front.pixels().iter().all(|&byte| byte == 0));
    must_ok(sim.wait_fence(request.release_fence()));
    let _ = must_ok(sim.commit_present(request, &mut front));
    assert_eq!(
        must_err(sim.commit_present(request, &mut front)),
        GraphicsError::StaleFrameTarget
    );

    // A commit-point loss leaves the front buffer byte-for-byte untouched.
    let target_frame = sample_frame(5);
    let mut front_before = FrameBuffer::new();
    front_before.clear(Color::rgb(1, 2, 3));
    let expected_front = front_before.clone();
    let mut lost = SimulatedAcceleratedBackend::new();
    lost.arm_device_loss(DeviceLossPoint::Commit, DeviceLossReason::DeviceHang);
    assert_eq!(
        must_err(present_frame_with_backend(
            &mut lost,
            &target_frame,
            &mut front_before
        )),
        GraphicsError::DeviceLost(DeviceLossReason::DeviceHang)
    );
    assert_eq!(front_before, expected_front);
    assert_eq!(
        lost.status(),
        DeviceStatus::Lost(DeviceLossReason::DeviceHang)
    );
    assert_eq!(
        must_err(lost.begin_frame(6)),
        GraphicsError::DeviceLost(DeviceLossReason::DeviceHang)
    );
    must_ok(lost.reset());
    assert_eq!(lost.status(), DeviceStatus::Ready);
    assert_eq!(lost.epoch(), 2);
    assert_eq!(must_ok(lost.begin_frame(6)).acquire_fence().epoch(), 2);
}

#[test]
fn render_drill_status_reports_software_fallback_and_physical_blocker() {
    assert_eq!(auxos_graphics::PHYSICAL_ACCELERATION_STATUS, "blocked");
    assert!(!auxos_graphics::PHYSICAL_ACCELERATION_BLOCKER.is_empty());
    assert_eq!(BackendInfo::simulated().qualification_status(), "blocked");
    assert!(!BackendInfo::simulated().physical_acceleration());
    assert!(!BackendInfo::cpu().physical_acceleration());
    assert_eq!(
        BackendInfo::simulated().label(),
        "software_simulated_accelerated_fixture"
    );
    assert_eq!(BackendInfo::cpu().label(), "cpu_reference_renderer");
    println!(
        "RENDER_DRILL status=pass_software_fallback backend=software_simulated_accelerated_fixture fences=ordered/3 device_loss=fallback_ok loss_points=4 cpu_recovery=used renderer_restart=preserved protected_surface=canonical protected_checks=exact user_edits=preserved semantic_parity=1 text_tolerance=pass image_tolerance=pass physical_acceleration=blocked blocker=no_qualified_gpu_driver_or_hardware"
    );
}
