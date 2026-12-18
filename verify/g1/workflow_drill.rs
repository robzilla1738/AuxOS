//! Deterministic G1 clean/upgraded/recovered desktop workflow drill.
//!
//! Compiled on demand by ``verify/g1/drill.py`` in a temporary offline Cargo
//! package with path dependencies to the real workspace crates. It composes the
//! SHELL desktop model, encrypted STORE persistence, DIRECT notes-to-draft
//! actions, and the signed UPDATE service across:
//!
//! * ``clean`` — fresh v1 release plus first desktop edit, restart persistence,
//!   and equivalent structured/direct action branch diffs.
//! * ``upgraded`` — signed v2 stage/activate, verified boot, preservation of
//!   pre-upgrade edits, and a new post-upgrade edit persisted across restart.
//! * ``recovered`` — corrupt active payload found by verified boot, offline
//!   recovery falling back to the previous verified slot, preservation and
//!   continuation of desktop edits, clean-target export restore, a subsequent
//!   signed v3 update, and offline discard of an unactivated staged v4 update.
//!
//! All devices are deterministic host-side ``SimDisk`` fixtures. No physical
//! target, display, NIC, or firmware is exercised.

use core::fmt;
use std::process;

use auxos_actions_service::{
    ACTION_DOMAIN, Approval, DirectControl, NotesToDraftIntent, SOURCE_NAME, Template,
    execute_transaction, plan_direct_control, plan_structured_intent,
};
use auxos_block_service::{
    BlockDevice, BlockError, SCRATCH_SECTORS, SECTOR_SIZE, format_scratch,
};
use auxos_boot_handoff::sha256::Sha256;
use auxos_shell::{ShellEvent, ShellKey, ShellState, WindowKind, persist_shell, restore_shell};
use auxos_storage_service::{MAX_EXPORT_BYTES, StorageService};
use auxos_update_service::{
    BootDecision, ComponentDescriptor, KeyRecord, MAX_COMPONENTS, RecoveryOutcome,
    ReleaseMetadata, SUPPORTED_BOOT_ABI, SignedRelease, Slot, UpdateError, UpdateService,
    sign_release,
};

type DrillResult<T> = Result<T, String>;

const STORE_MASTER_KEY: [u8; 32] = [0x55; 32];
const ACTION_MASTER_KEY: [u8; 32] = [0x66; 32];
const UPDATE_KEY: [u8; 32] = [0x11; 32];

const V1A: &[u8] = b"AUX-G1-v1-component-a-clean-desktop";
const V1B: &[u8] = b"AUX-G1-v1-component-b-clean-desktop";
const V2A: &[u8] = b"AUX-G1-v2-component-a-upgraded-desktop";
const V2B: &[u8] = b"AUX-G1-v2-component-b-upgraded-desktop";
const V3A: &[u8] = b"AUX-G1-v3-component-a-recovered-desktop";
const V3B: &[u8] = b"AUX-G1-v3-component-b-recovered-desktop";
const V4A: &[u8] = b"AUX-G1-v4-component-a-rejected-desktop";
const V4B: &[u8] = b"AUX-G1-v4-component-b-rejected-desktop";

#[derive(Debug, Clone)]
struct SimDisk {
    sectors: Vec<[u8; SECTOR_SIZE]>,
}

impl SimDisk {
    fn new() -> Self {
        Self {
            sectors: vec![[0u8; SECTOR_SIZE]; SCRATCH_SECTORS as usize],
        }
    }

    fn formatted() -> DrillResult<Self> {
        let mut disk = Self::new();
        format_scratch(&mut disk)
            .map_err(|error| format!("format scratch disk failed: {error}"))?;
        Ok(disk)
    }

    fn corrupt_marker(&mut self, marker: &[u8]) -> usize {
        let mut hits = 0usize;
        for sector in &mut self.sectors {
            let mut offset = 0usize;
            while offset + marker.len() <= sector.len() {
                if &sector[offset..offset + marker.len()] == marker {
                    sector[offset] ^= 0x5a;
                    hits += 1;
                    offset += marker.len();
                } else {
                    offset += 1;
                }
            }
        }
        hits
    }
}

impl BlockDevice for SimDisk {
    fn sector_count(&self) -> u32 {
        self.sectors.len() as u32
    }

    fn read_sector(&self, sector: u32, out: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockError> {
        let Some(value) = self.sectors.get(sector as usize) else {
            return Err(BlockError::OutOfRange);
        };
        *out = *value;
        Ok(())
    }

    fn write_sector(&mut self, sector: u32, data: &[u8; SECTOR_SIZE]) -> Result<(), BlockError> {
        let Some(slot) = self.sectors.get_mut(sector as usize) else {
            return Err(BlockError::OutOfRange);
        };
        *slot = *data;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        Ok(())
    }
}

fn require(condition: bool, message: &str) -> DrillResult<()> {
    if condition {
        Ok(())
    } else {
        Err(message.to_string())
    }
}

fn ok<T, E: fmt::Debug>(result: Result<T, E>, what: &str) -> DrillResult<T> {
    result.map_err(|error| format!("{what}: {error:?}"))
}

fn open_store(
    disk: SimDisk,
    key: &[u8; 32],
) -> DrillResult<StorageService<SimDisk>> {
    ok(StorageService::open(disk, key), "open storage")
}

fn open_update(disk: SimDisk) -> DrillResult<UpdateService<SimDisk>> {
    ok(UpdateService::open(disk), "open update")
}

fn formatted_update() -> DrillResult<UpdateService<SimDisk>> {
    let disk = SimDisk::formatted()?;
    let keys = [KeyRecord::active(1, UPDATE_KEY, 0, u64::MAX)];
    ok(UpdateService::format(disk, &keys), "format update")
}

fn descriptor(id: u16, version: u64, payload: &[u8]) -> DrillResult<ComponentDescriptor> {
    let length = u32::try_from(payload.len())
        .map_err(|_| "component payload too large".to_string())?;
    Ok(ComponentDescriptor::new(
        id,
        version,
        length,
        Sha256::digest(payload),
    ))
}

fn signed_release(
    version: u64,
    serial: u64,
    issued_at: u64,
    expires_at: u64,
    payload_a: &[u8],
    payload_b: &[u8],
) -> DrillResult<SignedRelease> {
    let mut components = [ComponentDescriptor::empty(); MAX_COMPONENTS];
    components[0] = descriptor(1, version, payload_a)?;
    components[1] = descriptor(2, version, payload_b)?;
    let metadata = ReleaseMetadata {
        version,
        metadata_serial: serial,
        issued_at,
        expires_at,
        key_id: 1,
        boot_abi: SUPPORTED_BOOT_ABI,
        schema_version: 1,
        min_schema: 1,
        max_schema: 1,
        component_count: 2,
        components,
    };
    ok(sign_release(&UPDATE_KEY, metadata), "sign release")
}

fn fresh_v1_update() -> DrillResult<UpdateService<SimDisk>> {
    let mut update = formatted_update()?;
    let v1 = signed_release(1, 1, 100, 1000, V1A, V1B)?;
    let stage = ok(update.stage_release(&v1, &[V1A, V1B], 100), "stage v1")?;
    require(stage.slot == Slot::A, "v1 must stage into slot A")?;
    let activation = ok(update.activate_staged(110), "activate v1")?;
    require(
        activation.slot == Slot::A && activation.version == 1,
        "v1 activation mismatch",
    )?;
    Ok(update)
}

fn assert_boot_active(
    update: &UpdateService<SimDisk>,
    slot: Slot,
    version: u64,
) -> DrillResult<()> {
    match ok(update.verified_boot(), "verified boot")? {
        BootDecision::BootActive {
            slot: actual_slot,
            version: actual_version,
            components,
        } => require(
            actual_slot == slot && actual_version == version && components == 2,
            "active boot decision mismatch",
        ),
        other => Err(format!("unexpected boot decision: {other:?}")),
    }
}

fn read_shell_notes(store: &StorageService<SimDisk>, branch: u16) -> DrillResult<String> {
    let restored = ok(restore_shell(store, 1, branch), "restore shell")?;
    Ok(restored.current_workspace().files[0].content.clone())
}

fn open_editor(shell: &mut ShellState) -> DrillResult<()> {
    let launcher = shell.handle_key(ShellKey::Launcher);
    require(
        launcher == ShellEvent::LauncherToggled(true),
        "launcher did not open",
    )?;
    let opened = shell.handle_key(ShellKey::Enter);
    require(
        opened == ShellEvent::WindowOpened(WindowKind::Editor),
        "launcher did not open editor",
    )?;
    Ok(())
}

fn type_text(shell: &mut ShellState, text: &str) -> DrillResult<()> {
    for character in text.chars() {
        let event = shell.handle_key(ShellKey::Char(character));
        require(event == ShellEvent::EditorEdited, "editor did not accept text")?;
    }
    Ok(())
}

fn save_notes(shell: &mut ShellState) -> DrillResult<()> {
    let event = shell.handle_key(ShellKey::Save);
    require(
        event == ShellEvent::Saved("notes.md".to_string()),
        "notes.md did not save",
    )?;
    Ok(())
}

fn read_branch_object(
    store: &StorageService<SimDisk>,
    domain: u16,
    branch: u16,
    name: &[u8],
    max_len: usize,
) -> DrillResult<Vec<u8>> {
    let object_id = ok(
        store.object_id_by_name(domain, branch, name),
        "find object",
    )?;
    let mut buffer = vec![0u8; max_len];
    let length = ok(
        store.read_object(domain, branch, object_id, &mut buffer),
        "read object",
    )?;
    buffer.truncate(length);
    Ok(buffer)
}

fn run_direct_action(notes: &[u8]) -> DrillResult<()> {
    let disk = SimDisk::formatted()?;
    let mut store = open_store(disk, &ACTION_MASTER_KEY)?;
    ok(store.create_domain(ACTION_DOMAIN), "create action domain")?;
    ok(store.create_branch(ACTION_DOMAIN, 10), "create action base")?;
    ok(
        store.put_object(ACTION_DOMAIN, 10, SOURCE_NAME, notes),
        "put action source",
    )?;
    let base_disk = store.into_device();

    let mut structured_store = open_store(base_disk.clone(), &ACTION_MASTER_KEY)?;
    let mut direct_store = open_store(base_disk, &ACTION_MASTER_KEY)?;
    let intent = ok(
        NotesToDraftIntent::new(10, 20, Template::Standard),
        "build intent",
    )?;
    let structured_plan = ok(
        plan_structured_intent(&structured_store, intent),
        "plan structured intent",
    )?;
    let direct_plan = ok(
        plan_direct_control(
            &direct_store,
            DirectControl::new(b"notes_to_draft base=10 target=20 template=standard"),
        ),
        "plan direct control",
    )?;
    require(structured_plan == direct_plan, "action plans diverged")?;
    require(!structured_plan.model_required, "action unexpectedly needs model")?;

    let structured_approval = ok(
        Approval::for_plan(&structured_plan, 1, 20),
        "structured approval",
    )?;
    let direct_approval = ok(Approval::for_plan(&direct_plan, 1, 20), "direct approval")?;
    let structured_diff = ok(
        execute_transaction(&mut structured_store, &structured_plan, &structured_approval),
        "structured execute",
    )?;
    let direct_diff = ok(
        execute_transaction(&mut direct_store, &direct_plan, &direct_approval),
        "direct execute",
    )?;
    require(
        structured_diff.added_digest == direct_diff.added_digest
            && structured_diff.plan_digest == direct_diff.plan_digest
            && structured_diff.diff_digest == direct_diff.diff_digest
            && structured_diff.added_len == direct_diff.added_len
            && structured_diff.base_branch == direct_diff.base_branch
            && structured_diff.target_branch == direct_diff.target_branch
            && structured_diff.target_object_count == direct_diff.target_object_count,
        "action branch diffs diverged",
    )?;
    let structured_draft = read_branch_object(
        &structured_store,
        ACTION_DOMAIN,
        20,
        b"draft",
        512,
    )?;
    let direct_draft = read_branch_object(&direct_store, ACTION_DOMAIN, 20, b"draft", 512)?;
    require(
        structured_draft == direct_draft && structured_draft == structured_plan.draft(),
        "action draft bytes diverged",
    )?;
    Ok(())
}

struct CleanState {
    storage_disk: SimDisk,
    update: UpdateService<SimDisk>,
}

struct UpgradedState {
    storage_disk: SimDisk,
    update: UpdateService<SimDisk>,
}

fn run_clean() -> DrillResult<(Vec<&'static str>, CleanState)> {
    let update = fresh_v1_update()?;
    require(
        update.active_slot() == Some(Slot::A) && update.active_version() == Some(1),
        "fresh v1 active slot mismatch",
    )?;
    assert_boot_active(&update, Slot::A, 1)?;

    let disk = SimDisk::formatted()?;
    let mut store = open_store(disk, &STORE_MASTER_KEY)?;
    ok(store.create_domain(1), "create store domain")?;
    ok(store.create_branch(1, 1), "create store branch 1")?;
    let mut shell = ShellState::new(100);
    open_editor(&mut shell)?;
    type_text(&mut shell, " Clean desktop note")?;
    require(
        shell.handle_key(ShellKey::ImePreedit('你')) == ShellEvent::ImePreedit,
        "IME preedit failed",
    )?;
    require(
        shell.handle_key(ShellKey::ImeCommit) == ShellEvent::ImeCommitted,
        "IME commit failed",
    )?;
    save_notes(&mut shell)?;
    require(
        shell.handle_key(ShellKey::ScaleCycle) == ShellEvent::ScaleChanged(125),
        "scale cycle failed",
    )?;
    require(
        shell.handle_key(ShellKey::ToggleReducedMotion) == ShellEvent::ReducedMotionChanged(true),
        "reduced motion toggle failed",
    )?;
    let _ = ok(persist_shell(&shell, &mut store, 1, 1), "persist clean shell")?;
    let storage_disk = store.into_device();

    let reopened = open_store(storage_disk.clone(), &STORE_MASTER_KEY)?;
    let restored = ok(restore_shell(&reopened, 1, 1), "restore clean shell")?;
    require(
        restored.current_workspace().files[0].content
            == shell.current_workspace().files[0].content
            && restored.current_workspace().editor.content
                == shell.current_workspace().editor.content
            && restored.scale_percent == 125
            && restored.reduced_motion
            && restored.focused_window == Some(WindowKind::Editor),
        "clean restart did not preserve desktop state",
    )?;
    run_direct_action(b"Clean desktop note: ship release 1")?;

    let checks = vec![
        "fresh_v1_boot",
        "desktop_edit_saved",
        "restart_preserved",
        "direct_routes_equal",
        "offline_no_model",
    ];
    Ok((
        checks,
        CleanState {
            storage_disk,
            update,
        },
    ))
}

fn run_upgraded(clean: CleanState) -> DrillResult<(Vec<&'static str>, UpgradedState)> {
    let mut update = clean.update;
    let v2 = signed_release(2, 2, 140, 2000, V2A, V2B)?;
    let stage = ok(update.stage_release(&v2, &[V2A, V2B], 150), "stage v2")?;
    require(stage.slot == Slot::B, "v2 must stage into slot B")?;
    let activation = ok(update.activate_staged(160), "activate v2")?;
    require(
        activation.slot == Slot::B
            && activation.version == 2
            && activation.previous_slot == Some(Slot::A)
            && activation.previous_version == Some(1),
        "v2 activation mismatch",
    )?;
    assert_boot_active(&update, Slot::B, 2)?;
    let mut component = [0u8; 128];
    let length = ok(
        update.read_verified_component(Slot::B, 0, &mut component),
        "read verified v2 component",
    )?;
    require(&component[..length] == V2A, "v2 component payload mismatch")?;

    let mut store = open_store(clean.storage_disk, &STORE_MASTER_KEY)?;
    let pre_upgrade = read_shell_notes(&store, 1)?;
    require(
        pre_upgrade.contains("Clean desktop note"),
        "pre-upgrade desktop note missing",
    )?;
    let mut restored = ok(restore_shell(&store, 1, 1), "restore pre-upgrade shell")?;
    open_editor(&mut restored)?;
    type_text(&mut restored, " Upgraded")?;
    save_notes(&mut restored)?;
    ok(store.create_branch(1, 2), "create store branch 2")?;
    let _ = ok(
        persist_shell(&restored, &mut store, 1, 2),
        "persist upgraded shell",
    )?;
    let storage_disk = store.into_device();
    let reopened = open_store(storage_disk.clone(), &STORE_MASTER_KEY)?;
    let post_upgrade = read_shell_notes(&reopened, 2)?;
    require(
        post_upgrade.contains("Clean desktop note") && post_upgrade.contains("Upgraded"),
        "upgraded restart did not preserve old and new edits",
    )?;

    let checks = vec![
        "v2_staged_activated",
        "verified_boot_v2",
        "pre_upgrade_edits_preserved",
        "post_upgrade_edits_persisted",
        "restart_preserved",
    ];
    Ok((
        checks,
        UpgradedState {
            storage_disk,
            update,
        },
    ))
}

fn run_recovered(upgraded: UpgradedState) -> DrillResult<(Vec<&'static str>, ())> {
    let mut update = upgraded.update;
    require(
        update.active_slot() == Some(Slot::B) && update.active_version() == Some(2),
        "recovery baseline must be v2 active",
    )?;
    let hits = update.device_mut().corrupt_marker(V2A);
    require(hits > 0, "failed to corrupt active v2 payload marker")?;
    match ok(update.verified_boot(), "verified boot after active corruption")? {
        BootDecision::BootFallback {
            slot,
            version,
            components,
            failed_slot,
            failure,
        } => require(
            slot == Slot::A
                && version == 1
                && components == 2
                && failed_slot == Slot::B
                && failure == UpdateError::CorruptPayload,
            "active corruption fallback decision mismatch",
        )?,
        other => return Err(format!("unexpected fallback decision: {other:?}")),
    }
    let receipt = ok(update.offline_recover(), "offline recover active corruption")?;
    require(
        receipt.outcome
            == RecoveryOutcome::FellBack {
                slot: Slot::A,
                version: 1,
                from_slot: Slot::B,
                failed_version: 2,
                reason: UpdateError::CorruptPayload,
            }
            && receipt.cleared_invalid_slot
            && !receipt.discarded_staged,
        "offline recovery receipt mismatch",
    )?;
    require(
        update.active_slot() == Some(Slot::A) && update.active_version() == Some(1),
        "offline recovery did not persist fallback slot",
    )?;
    let mut update = open_update(update.into_device())?;
    assert_boot_active(&update, Slot::A, 1)?;

    let mut store = open_store(upgraded.storage_disk, &STORE_MASTER_KEY)?;
    let recovered_notes = read_shell_notes(&store, 2)?;
    require(
        recovered_notes.contains("Clean desktop note") && recovered_notes.contains("Upgraded"),
        "desktop edits were not preserved across update recovery",
    )?;
    let mut restored = ok(restore_shell(&store, 1, 2), "restore recovered shell")?;
    open_editor(&mut restored)?;
    type_text(&mut restored, " Recovered")?;
    save_notes(&mut restored)?;
    ok(store.create_branch(1, 3), "create store branch 3")?;
    let _ = ok(
        persist_shell(&restored, &mut store, 1, 3),
        "persist recovered shell",
    )?;

    let mut export_buffer = vec![0u8; MAX_EXPORT_BYTES];
    let export_length = ok(
        store.export_branch(1, 3, &mut export_buffer),
        "export recovered branch",
    )?;
    let export = &export_buffer[..export_length];
    let clean_target_disk = SimDisk::formatted()?;
    let restored_target = ok(
        StorageService::restore_into_clean(clean_target_disk, &STORE_MASTER_KEY, export, 40),
        "restore recovered branch into clean target",
    )?;
    let restored_target_notes = read_shell_notes(&restored_target, 40)?;
    require(
        restored_target_notes.contains("Clean desktop note")
            && restored_target_notes.contains("Upgraded")
            && restored_target_notes.contains("Recovered"),
        "clean-target restore lost desktop edits",
    )?;

    let reopened = open_store(store.into_device(), &STORE_MASTER_KEY)?;
    let final_notes = read_shell_notes(&reopened, 3)?;
    require(
        final_notes.contains("Clean desktop note")
            && final_notes.contains("Upgraded")
            && final_notes.contains("Recovered"),
        "recovered desktop edits did not survive restart",
    )?;

    let v3 = signed_release(3, 3, 200, 3000, V3A, V3B)?;
    let stage3 = ok(update.stage_release(&v3, &[V3A, V3B], 210), "stage v3")?;
    require(stage3.slot == Slot::B, "v3 must stage into slot B")?;
    let activation3 = ok(update.activate_staged(220), "activate v3")?;
    require(
        activation3.slot == Slot::B
            && activation3.version == 3
            && activation3.previous_slot == Some(Slot::A),
        "v3 activation mismatch",
    )?;
    assert_boot_active(&update, Slot::B, 3)?;

    let v4 = signed_release(4, 4, 250, 4000, V4A, V4B)?;
    let stage4 = ok(update.stage_release(&v4, &[V4A, V4B], 260), "stage v4")?;
    require(
        update.active_slot() == Some(Slot::B)
            && update.active_version() == Some(3)
            && update.staged_slot() == Some(stage4.slot),
        "staged v4 did not remain unactivated",
    )?;
    let recover4 = ok(update.offline_recover(), "offline recover staged v4")?;
    require(
        recover4.outcome
            == RecoveryOutcome::ActiveVerified {
                slot: Slot::B,
                version: 3,
            }
            && recover4.discarded_staged
            && !recover4.cleared_invalid_slot,
        "staged v4 discard receipt mismatch",
    )?;
    let update = open_update(update.into_device())?;
    require(
        update.staged_slot().is_none() && update.active_version() == Some(3),
        "discarded staged update reappeared after restart",
    )?;
    assert_boot_active(&update, Slot::B, 3)?;

    let checks = vec![
        "active_corrupt_fallback",
        "offline_recover_fell_back",
        "pre_recovery_edits_preserved",
        "follow_up_edit_persisted",
        "restore_clean_target",
        "subsequent_update_v3",
        "offline_recover_discarded_staged",
    ];
    Ok((checks, ()))
}

fn sanitize_error(message: &str) -> String {
    message
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '_' || character == '-' {
                character
            } else {
                '_'
            }
        })
        .take(180)
        .collect()
}

fn report_workflow(name: &str, checks: Option<&Vec<&'static str>>, error: Option<&str>) {
    match (checks, error) {
        (Some(checks), _) => {
            let mut line = format!("G1_WORKFLOW {name} status=pass");
            for check in checks {
                line.push_str(&format!(" {check}=1"));
            }
            println!("{line}");
        }
        (None, Some(message)) => {
            println!(
                "G1_WORKFLOW {name} status=fail error={}",
                sanitize_error(message)
            );
        }
        (None, None) => {
            println!("G1_WORKFLOW {name} status=fail error=unknown");
        }
    }
}

fn main() {
    let clean = run_clean();
    let clean_checks = clean.as_ref().ok().map(|(checks, _)| checks.clone());
    let clean_error = clean.as_ref().err().cloned();
    report_workflow("clean", clean_checks.as_ref(), clean_error.as_deref());

    let upgraded = match clean {
        Ok((_, state)) => run_upgraded(state),
        Err(error) => Err(format!("skipped: clean failed: {error}")),
    };
    let upgraded_checks = upgraded.as_ref().ok().map(|(checks, _)| checks.clone());
    let upgraded_error = upgraded.as_ref().err().cloned();
    report_workflow(
        "upgraded",
        upgraded_checks.as_ref(),
        upgraded_error.as_deref(),
    );

    let recovered = match upgraded {
        Ok((_, state)) => run_recovered(state).map(|(checks, _)| checks),
        Err(error) => Err(format!("skipped: upgraded failed: {error}")),
    };
    let recovered_checks = recovered.as_ref().ok().cloned();
    let recovered_error = recovered.as_ref().err().cloned();
    report_workflow(
        "recovered",
        recovered_checks.as_ref(),
        recovered_error.as_deref(),
    );

    let errors: Vec<String> = [clean_error, upgraded_error, recovered_error]
        .into_iter()
        .flatten()
        .collect();
    if errors.is_empty() {
        println!("G1_WORKFLOW_DRILL status=pass workflows=3 failures=0");
    } else {
        for error in &errors {
            eprintln!("G1 workflow failure: {error}");
        }
        println!(
            "G1_WORKFLOW_DRILL status=fail workflows=3 failures={}",
            errors.len()
        );
        process::exit(1);
    }
}
