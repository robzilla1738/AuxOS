//! Deterministic simulated cross-architecture handoff drill and report harness.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::effects::{DispatchOutcome, EffectDispatch, EffectLedger, ExternalEffect};
use crate::error::ContinuityError;
use crate::grants::{GrantRequest, Rights};
use crate::handoff::{Endpoint, EndpointCapabilities, LinkState};
use crate::reconcile::{ConflictChoice, ConflictChoiceSide, Reconciliation};
use crate::sha256::hex_encode;
use crate::types::{
    Architecture, ComponentRequirement, ComponentVersion, TypedValue, Version, WorkspaceKind,
};
use crate::workspace::{EditOpId, EditRecord, Workspace};
use crate::{
    CROSS_ARCH_HARDWARE_STATUS, PHYSICAL_BLOCKER_REASON, PHYSICAL_DEVICES_STATUS, SIMULATION_MODE,
};

const OWNER: u64 = 1;
const WORKSPACE_ID: u64 = 7;
const SCHEMA_VERSION: u32 = 2;
const MACHINE_X86: u64 = 1001;
const MACHINE_ARM: u64 = 2002;
const NOW: u64 = 100;
const EXPIRES: u64 = 10_000;

/// Result of the deterministic dual-architecture handoff drill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrillReport {
    status: &'static str,
    rendered: String,
    duplicate_effects: u64,
    primary_snapshot_digest: [u8; 32],
    primary_merged_digest: [u8; 32],
}

impl DrillReport {
    /// Status token; always `pass_simulated` for a successful simulated drill.
    pub const fn status(&self) -> &'static str {
        self.status
    }

    /// Whether the simulated protocol drill passed every invariant.
    pub fn passed(&self) -> bool {
        self.status == "pass_simulated"
    }

    /// Deterministic key=value report line.
    pub fn render(&self) -> &str {
        &self.rendered
    }

    /// Observed duplicate external executions (zero required).
    pub const fn duplicate_effects(&self) -> u64 {
        self.duplicate_effects
    }

    /// Snapshot digest for the primary x86-64 to AArch64 direction.
    pub const fn primary_snapshot_digest(&self) -> [u8; 32] {
        self.primary_snapshot_digest
    }

    /// Reconciled workspace digest for the primary direction.
    pub const fn primary_merged_digest(&self) -> [u8; 32] {
        self.primary_merged_digest
    }

    /// Physical-device qualification label (always `blocked`).
    pub const fn physical_devices_status(&self) -> &'static str {
        PHYSICAL_DEVICES_STATUS
    }

    /// Cross-architecture hardware qualification label (always `blocked`).
    pub const fn cross_arch_hardware_status(&self) -> &'static str {
        CROSS_ARCH_HARDWARE_STATUS
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DirectionResult {
    snapshot_digest: [u8; 32],
    merged_digest: [u8; 32],
    disconnect_mid_handoff: u32,
    snapshot_integrity: u32,
    edits_preserved: u32,
    fresh_grants: u32,
    fresh_grants_attenuated: u32,
    old_tokens_rejected: u32,
    rights_escalation_denied: u32,
    component_compat: u32,
    schema_compat: u32,
    conflicts_detected: u32,
    conflicts_reconciled: u32,
    pending_effects_reconciled: u32,
    duplicate_effects: u64,
    duplicate_suppressed: u32,
    stale_effects_fenced: u32,
}

/// Runs the deterministic handoff drill for both x86-64 to AArch64 and AArch64 to x86-64
/// directions, disconnecting the origin mid-handoff in each direction.
pub fn run_drill() -> Result<DrillReport, ContinuityError> {
    let forward = run_direction(
        Architecture::X86_64,
        Architecture::Aarch64,
        MACHINE_X86,
        MACHINE_ARM,
    )?;
    let reverse = run_direction(
        Architecture::Aarch64,
        Architecture::X86_64,
        MACHINE_ARM,
        MACHINE_X86,
    )?;
    let directions = [&forward, &reverse];

    let mut sum = DirectionTotals::default();
    for direction in directions {
        ensure(
            direction.disconnect_mid_handoff == 1,
            ContinuityError::InvariantViolation,
        )?;
        ensure(
            direction.snapshot_integrity == 1,
            ContinuityError::InvariantViolation,
        )?;
        ensure(
            direction.edits_preserved == 1,
            ContinuityError::InvariantViolation,
        )?;
        ensure(
            direction.fresh_grants == 1,
            ContinuityError::InvariantViolation,
        )?;
        ensure(
            direction.fresh_grants_attenuated == 1,
            ContinuityError::InvariantViolation,
        )?;
        ensure(
            direction.component_compat == 1,
            ContinuityError::InvariantViolation,
        )?;
        ensure(
            direction.schema_compat == 1,
            ContinuityError::InvariantViolation,
        )?;
        ensure(
            direction.conflicts_detected == 1,
            ContinuityError::InvariantViolation,
        )?;
        ensure(
            direction.conflicts_reconciled == 1,
            ContinuityError::InvariantViolation,
        )?;
        ensure(
            direction.duplicate_effects == 0,
            ContinuityError::InvariantViolation,
        )?;
        sum.disconnect_mid_handoff += direction.disconnect_mid_handoff;
        sum.snapshot_integrity += direction.snapshot_integrity;
        sum.edits_preserved += direction.edits_preserved;
        sum.fresh_grants += direction.fresh_grants;
        sum.fresh_grants_attenuated += direction.fresh_grants_attenuated;
        sum.old_tokens_rejected += direction.old_tokens_rejected;
        sum.rights_escalation_denied += direction.rights_escalation_denied;
        sum.component_compat += direction.component_compat;
        sum.schema_compat += direction.schema_compat;
        sum.conflicts_detected += direction.conflicts_detected;
        sum.conflicts_reconciled += direction.conflicts_reconciled;
        sum.pending_effects_reconciled += direction.pending_effects_reconciled;
        sum.duplicate_effects += direction.duplicate_effects;
        sum.duplicate_suppressed += direction.duplicate_suppressed;
        sum.stale_effects_fenced += direction.stale_effects_fenced;
    }

    let status = "pass_simulated";
    let snapshot_hex = hex_encode(&forward.snapshot_digest);
    let merged_hex = hex_encode(&forward.merged_digest);
    let rendered = format!(
        "MOVE_DRILL status={status} mode={SIMULATION_MODE} origin_arch=x86_64 destination_arch=aarch64 reverse_direction=1 disconnect_point=after_accept_before_resume disconnect_mid_handoff={} snapshot_integrity={} edits_preserved={} fresh_grants={} fresh_grants_attenuated={} old_tokens_rejected={} rights_escalation_denied={} component_compat={} schema_compat={} conflicts_detected={} conflicts_reconciled={} pending_effects_reconciled={} duplicate_effects={} duplicate_suppressed={} stale_effects_fenced={} primary_snapshot_sha256={snapshot_hex} primary_reconciled_sha256={merged_hex} physical_devices={PHYSICAL_DEVICES_STATUS} cross_arch_hardware={CROSS_ARCH_HARDWARE_STATUS} blocker={PHYSICAL_BLOCKER_REASON}",
        sum.disconnect_mid_handoff,
        sum.snapshot_integrity,
        sum.edits_preserved,
        sum.fresh_grants,
        sum.fresh_grants_attenuated,
        sum.old_tokens_rejected,
        sum.rights_escalation_denied,
        sum.component_compat,
        sum.schema_compat,
        sum.conflicts_detected,
        sum.conflicts_reconciled,
        sum.pending_effects_reconciled,
        sum.duplicate_effects,
        sum.duplicate_suppressed,
        sum.stale_effects_fenced,
    );
    Ok(DrillReport {
        status,
        rendered,
        duplicate_effects: sum.duplicate_effects,
        primary_snapshot_digest: forward.snapshot_digest,
        primary_merged_digest: forward.merged_digest,
    })
}

#[derive(Debug, Default)]
struct DirectionTotals {
    disconnect_mid_handoff: u32,
    snapshot_integrity: u32,
    edits_preserved: u32,
    fresh_grants: u32,
    fresh_grants_attenuated: u32,
    old_tokens_rejected: u32,
    rights_escalation_denied: u32,
    component_compat: u32,
    schema_compat: u32,
    conflicts_detected: u32,
    conflicts_reconciled: u32,
    pending_effects_reconciled: u32,
    duplicate_effects: u64,
    duplicate_suppressed: u32,
    stale_effects_fenced: u32,
}

#[allow(clippy::too_many_lines)]
fn run_direction(
    origin_arch: Architecture,
    destination_arch: Architecture,
    origin_machine: u64,
    destination_machine: u64,
) -> Result<DirectionResult, ContinuityError> {
    let origin = Endpoint::new(origin_machine, OWNER, capabilities(origin_arch, false)?)?;
    let destination = Endpoint::new(
        destination_machine,
        OWNER,
        capabilities(destination_arch, true)?,
    )?;
    let mut origin = origin;
    let mut destination = destination;
    let mut fresh_grants = 0u32;
    let mut fresh_grants_attenuated = 0u32;
    let mut old_tokens_rejected = 0u32;
    let mut rights_escalation_denied = 0u32;
    let schema_compat = 1u32;
    let component_compat = 1u32;

    origin.create_workspace(
        OWNER,
        Workspace::new(
            WORKSPACE_ID,
            WorkspaceKind::Canvas,
            SCHEMA_VERSION,
            component_requirements()?,
        )?,
    )?;
    let root = origin.issue_fresh_grant(
        OWNER,
        WORKSPACE_ID,
        GrantRequest::new(OWNER, Rights::ALL, NOW, EXPIRES),
    )?;

    let initial_edits = [
        ("doc.title", TypedValue::text("Design review")?),
        ("canvas.zoom", TypedValue::integer(100)),
        ("canvas.pan", TypedValue::integer(0)),
        ("grid.enabled", TypedValue::boolean(true)),
        ("selection.ids", TypedValue::bytes(&[1, 2, 3])?),
    ];
    for (key, value) in initial_edits {
        let _ = origin.edit_workspace(&root.token, WORKSPACE_ID, key, Some(value), NOW + 1)?;
    }

    let effect_one = ExternalEffect::new(1, 9001, "calendar.publish", b"publish:review")?;
    let effect_two = ExternalEffect::new(2, 9002, "mail.send", b"send:summary")?;
    origin.schedule_effect(&root.token, WORKSPACE_ID, effect_one, NOW + 2)?;
    origin.schedule_effect(&root.token, WORKSPACE_ID, effect_two, NOW + 3)?;
    let mut ledger = EffectLedger::new();
    ledger.inject_ack_loss(9001);
    let outcome = origin.dispatch_effect(&root.token, WORKSPACE_ID, 1, &mut ledger, NOW + 4)?;
    ensure(
        matches!(outcome, DispatchOutcome::UnknownAck),
        ContinuityError::InvariantViolation,
    )?;
    ensure(
        ledger.execution_count(9001) == 1 && ledger.total_executions() == 1,
        ContinuityError::InvariantViolation,
    )?;

    let offered = Rights::READ | Rights::EDIT | Rights::EXPORT | Rights::EFFECT;
    let package = origin.export_handoff(
        &root.token,
        WORKSPACE_ID,
        destination_machine,
        offered,
        NOW + 5,
    )?;
    package.verify()?;
    package.snapshot.verify()?;
    let snapshot_integrity = 1u32;
    let snapshot_digest = package.snapshot.digest;
    let base_workspace_digest = origin.workspace(WORKSPACE_ID)?.digest();
    ensure(
        package.snapshot.workspace.digest() == base_workspace_digest,
        ContinuityError::InvariantViolation,
    )?;

    let accepted = destination.accept_handoff(OWNER, &package, NOW + 6)?;
    ensure(
        accepted.offered_rights == offered
            && accepted.source_architecture == origin_arch
            && accepted.source_machine == origin_machine,
        ContinuityError::InvariantViolation,
    )?;

    origin.disconnect();
    ensure(
        origin.link_state() == LinkState::Disconnected,
        ContinuityError::InvariantViolation,
    )?;
    let disconnect_mid_handoff = 1u32;
    expect_error(
        origin.export_handoff(
            &root.token,
            WORKSPACE_ID,
            destination_machine,
            offered,
            NOW + 7,
        ),
        ContinuityError::LinkDown,
    )?;

    let resume = destination.resume_handoff(OWNER, accepted.handoff_id, NOW + 8)?;
    ensure(
        resume.generation == accepted.source_generation + 1
            && resume.destination_machine == destination_machine
            && resume.destination_architecture == destination_arch
            && resume.pending_effect_count == 2
            && resume.committed_effect_count == 0,
        ContinuityError::InvariantViolation,
    )?;
    ensure(
        destination.grant_count(WORKSPACE_ID) == 0,
        ContinuityError::InvariantViolation,
    )?;
    ensure(
        destination.workspace(WORKSPACE_ID)?.digest() == package.snapshot.workspace.digest(),
        ContinuityError::InvariantViolation,
    )?;

    expect_error(
        destination.authorize_grant(&root.token, WORKSPACE_ID, Rights::READ, NOW + 9),
        ContinuityError::WrongMachine,
    )?;
    old_tokens_rejected += 1;

    expect_error(
        destination.issue_fresh_grant(
            OWNER,
            WORKSPACE_ID,
            GrantRequest::new(OWNER, Rights::ALL, NOW + 10, EXPIRES),
        ),
        ContinuityError::RightsEscalation,
    )?;
    rights_escalation_denied += 1;

    let fresh_rights = Rights::READ | Rights::EDIT | Rights::EFFECT;
    let fresh = destination.issue_fresh_grant(
        OWNER,
        WORKSPACE_ID,
        GrantRequest::new(OWNER, fresh_rights, NOW + 10, EXPIRES),
    )?;
    ensure(
        fresh.token != root.token
            && fresh.token.machine == destination_machine
            && fresh.token.epoch == resume.generation
            && fresh.rights == fresh_rights
            && fresh.rights.is_subset_of(offered)
            && fresh.parent.is_none(),
        ContinuityError::InvariantViolation,
    )?;
    ensure(
        destination.grant_count(WORKSPACE_ID) == 1
            && destination.active_grant_count(WORKSPACE_ID) == 1,
        ContinuityError::InvariantViolation,
    )?;
    fresh_grants += 1;
    fresh_grants_attenuated += 1;

    expect_error(
        destination.authorize_grant(&root.token, WORKSPACE_ID, Rights::READ, NOW + 11),
        ContinuityError::WrongMachine,
    )?;
    old_tokens_rejected += 1;

    let _ = destination.edit_workspace(
        &fresh.token,
        WORKSPACE_ID,
        "canvas.zoom",
        Some(TypedValue::integer(125)),
        NOW + 12,
    )?;
    let _ = destination.edit_workspace(
        &fresh.token,
        WORKSPACE_ID,
        "doc.title",
        Some(TypedValue::text("Design review v2")?),
        NOW + 13,
    )?;
    let _ = origin.edit_workspace(
        &root.token,
        WORKSPACE_ID,
        "canvas.pan",
        Some(TypedValue::integer(40)),
        NOW + 14,
    )?;
    let _ = origin.edit_workspace(
        &root.token,
        WORKSPACE_ID,
        "doc.title",
        Some(TypedValue::text("Design review (offline)")?),
        NOW + 15,
    )?;
    expect_error(
        origin.export_state(&root.token, WORKSPACE_ID, NOW + 16),
        ContinuityError::LinkDown,
    )?;

    origin.connect();
    let envelope = origin.export_state(&root.token, WORKSPACE_ID, NOW + 17)?;
    envelope.verify()?;
    let preview =
        destination.preview_reconciliation(&fresh.token, WORKSPACE_ID, &envelope, NOW + 18)?;
    let report = match preview {
        Reconciliation::Conflict(report) => report,
        Reconciliation::Clean(_) => return Err(ContinuityError::InvariantViolation),
    };
    ensure(
        report.conflict_count() == 1,
        ContinuityError::InvariantViolation,
    )?;
    let conflict = report
        .conflicts()
        .first()
        .ok_or(ContinuityError::InvariantViolation)?;
    let base_title = TypedValue::text("Design review")?;
    let origin_title = TypedValue::text("Design review (offline)")?;
    let destination_title = TypedValue::text("Design review v2")?;
    ensure(
        conflict.key == "doc.title"
            && conflict.base.as_ref() == Some(&base_title)
            && conflict.origin.as_ref() == Some(&origin_title)
            && conflict.destination.as_ref() == Some(&destination_title),
        ContinuityError::InvariantViolation,
    )?;
    let conflicts_detected = 1u32;

    let choices = [ConflictChoice::new(
        "doc.title",
        ConflictChoiceSide::KeepDestination,
    )];
    let reconcile_receipt = destination.commit_reconciliation(
        &fresh.token,
        WORKSPACE_ID,
        &envelope,
        &choices,
        NOW + 19,
    )?;
    ensure(
        reconcile_receipt.conflicts_resolved == 1
            && reconcile_receipt.merged_digest == destination.workspace(WORKSPACE_ID)?.digest(),
        ContinuityError::InvariantViolation,
    )?;
    let conflicts_reconciled = 1u32;

    {
        let merged = destination.workspace(WORKSPACE_ID)?;
        ensure(
            merged.field("doc.title") == Some(&destination_title)
                && merged.field("canvas.zoom") == Some(&TypedValue::integer(125))
                && merged.field("canvas.pan") == Some(&TypedValue::integer(40))
                && merged.field("grid.enabled") == Some(&TypedValue::boolean(true))
                && merged.field("selection.ids") == Some(&TypedValue::bytes(&[1, 2, 3])?),
            ContinuityError::InvariantViolation,
        )?;
        ensure(
            merged.edit_log().len() == 9
                && has_edit(
                    merged,
                    EditOpId {
                        replica: origin_machine,
                        seq: 6,
                    },
                    "canvas.pan",
                )
                && has_edit(
                    merged,
                    EditOpId {
                        replica: origin_machine,
                        seq: 7,
                    },
                    "doc.title",
                )
                && has_edit(
                    merged,
                    EditOpId {
                        replica: destination_machine,
                        seq: 1,
                    },
                    "canvas.zoom",
                )
                && has_edit(
                    merged,
                    EditOpId {
                        replica: destination_machine,
                        seq: 2,
                    },
                    "doc.title",
                )
                && merged.check_invariants(),
            ContinuityError::InvariantViolation,
        )?;
    }
    let edits_preserved = 1u32;
    let merged_digest = reconcile_receipt.merged_digest;

    let effect_report =
        destination.reconcile_effects(&fresh.token, WORKSPACE_ID, &mut ledger, NOW + 20)?;
    ensure(
        effect_report.reconciled_from_service == 1
            && effect_report.dispatched_pending == 1
            && effect_report.retried_after_dispatch == 0
            && effect_report.ack_unknown == 0
            && effect_report.already_committed == 0
            && effect_report.pending_remaining == 0
            && effect_report.duplicate_suppressed_delta == 0
            && effect_report.total_executions == 2,
        ContinuityError::InvariantViolation,
    )?;
    ensure(
        ledger.execution_count(9001) == 1
            && ledger.execution_count(9002) == 1
            && ledger.total_executions() == 2,
        ContinuityError::InvariantViolation,
    )?;
    let second_report =
        destination.reconcile_effects(&fresh.token, WORKSPACE_ID, &mut ledger, NOW + 21)?;
    ensure(
        second_report.already_committed == 2
            && second_report.reconciled_from_service == 0
            && second_report.dispatched_pending == 0
            && second_report.retried_after_dispatch == 0
            && second_report.ack_unknown == 0
            && second_report.pending_remaining == 0
            && second_report.total_executions == 2,
        ContinuityError::InvariantViolation,
    )?;
    {
        let current = destination.workspace(WORKSPACE_ID)?;
        ensure(
            current
                .effect(1)
                .is_some_and(|effect| effect.state().is_committed())
                && current
                    .effect(2)
                    .is_some_and(|effect| effect.state().is_committed()),
            ContinuityError::InvariantViolation,
        )?;
    }
    let pending_effects_reconciled = resume.pending_effect_count;

    expect_error(
        origin.dispatch_effect(&root.token, WORKSPACE_ID, 1, &mut ledger, NOW + 22),
        ContinuityError::StaleLease,
    )?;
    let stale_effects_fenced = 1u32;
    ensure(
        ledger.total_executions() == 2,
        ContinuityError::InvariantViolation,
    )?;

    let duplicate_effect = ExternalEffect::new(2, 9002, "mail.send", b"send:summary")?;
    let duplicate_request = EffectDispatch::from_effect(&duplicate_effect, resume.generation)?;
    let duplicate_result = ledger.dispatch(&duplicate_request)?;
    ensure(
        !duplicate_result.executed
            && duplicate_result.receipt.effect_id == 2
            && duplicate_result.receipt.idempotency_key == 9002,
        ContinuityError::InvariantViolation,
    )?;
    let duplicate_suppressed = ledger.duplicate_suppressed();
    ensure(
        duplicate_suppressed >= 1 && ledger.total_executions() == 2,
        ContinuityError::InvariantViolation,
    )?;

    let retire = origin.finalize_handoff_reconnect(OWNER, WORKSPACE_ID, &resume, NOW + 23)?;
    ensure(
        retire.retired && retire.revoked_grants == 1,
        ContinuityError::InvariantViolation,
    )?;
    ensure(
        origin.active_grant_count(WORKSPACE_ID) == 0,
        ContinuityError::InvariantViolation,
    )?;
    expect_error(
        origin.authorize_grant(&root.token, WORKSPACE_ID, Rights::READ, NOW + 24),
        ContinuityError::GrantRevoked,
    )?;
    old_tokens_rejected += 1;
    expect_error(
        origin.edit_workspace(
            &root.token,
            WORKSPACE_ID,
            "canvas.pan",
            Some(TypedValue::integer(41)),
            NOW + 25,
        ),
        ContinuityError::GrantRevoked,
    )?;
    let live = destination.authorize_grant(&fresh.token, WORKSPACE_ID, Rights::READ, NOW + 26)?;
    ensure(
        live.rights == fresh_rights && live.token == fresh.token,
        ContinuityError::InvariantViolation,
    )?;

    let duplicate_effects = ledger.total_executions() - 2;
    Ok(DirectionResult {
        snapshot_digest,
        merged_digest,
        disconnect_mid_handoff,
        snapshot_integrity,
        edits_preserved,
        fresh_grants,
        fresh_grants_attenuated,
        old_tokens_rejected,
        rights_escalation_denied,
        component_compat,
        schema_compat,
        conflicts_detected,
        conflicts_reconciled,
        pending_effects_reconciled,
        duplicate_effects,
        duplicate_suppressed: duplicate_suppressed as u32,
        stale_effects_fenced,
    })
}

fn capabilities(
    architecture: Architecture,
    newer: bool,
) -> Result<EndpointCapabilities, ContinuityError> {
    let canvas = if newer {
        Version::new(3, 4, 2)
    } else {
        Version::new(3, 4, 0)
    };
    let notes = if newer {
        Version::new(2, 3, 0)
    } else {
        Version::new(2, 1, 0)
    };
    EndpointCapabilities::new(
        architecture,
        SCHEMA_VERSION,
        vec![
            ComponentVersion::new("aurora.canvas", canvas)?,
            ComponentVersion::new("aurora.notes", notes)?,
        ],
    )
}

fn component_requirements() -> Result<Vec<ComponentRequirement>, ContinuityError> {
    Ok(vec![
        ComponentRequirement::new(
            "aurora.canvas",
            Version::new(3, 0, 0),
            Version::new(3, 9, 9),
        )?,
        ComponentRequirement::new("aurora.notes", Version::new(2, 0, 0), Version::new(2, 9, 9))?,
    ])
}

fn has_edit(workspace: &Workspace, id: EditOpId, key: &str) -> bool {
    workspace
        .edit_log()
        .iter()
        .any(|record: &EditRecord| record.id == id && record.key == key)
}

fn ensure(condition: bool, error: ContinuityError) -> Result<(), ContinuityError> {
    if condition { Ok(()) } else { Err(error) }
}

fn expect_error<T>(
    result: Result<T, ContinuityError>,
    expected: ContinuityError,
) -> Result<(), ContinuityError> {
    match result {
        Err(error) if error == expected => Ok(()),
        Err(_) | Ok(_) => Err(ContinuityError::InvariantViolation),
    }
}
