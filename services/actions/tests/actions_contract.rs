//! Structured notes-to-draft intent, restricted direct-control adapter, approval binding,
//! stale-source invalidation, and local branch transaction tests.

use auxos_actions_service::{
    ACTION_DOMAIN, ActionError, ActionPlan, Approval, BranchDiff, DirectControl, MAX_DRAFT_BYTES,
    MAX_SCRIPT_BYTES, MAX_SOURCE_BYTES, NotesToDraftIntent, SOURCE_NAME, Template,
    execute_transaction, parse_restricted_script, plan_direct_control, plan_structured_intent,
};
use auxos_block_service::{BlockDevice, BlockError, SCRATCH_SECTORS, SECTOR_SIZE, format_scratch};
use auxos_boot_handoff::sha256::Sha256;
use auxos_storage_service::{StorageError, StorageService};

const MASTER_KEY: [u8; 32] = [0x66; 32];
type SectorBuf = [u8; SECTOR_SIZE];

#[derive(Debug, Clone)]
struct SimDisk {
    sectors: Vec<SectorBuf>,
}

impl SimDisk {
    fn new(sectors: usize) -> Self {
        Self {
            sectors: vec![[0u8; SECTOR_SIZE]; sectors],
        }
    }
}

impl BlockDevice for SimDisk {
    fn sector_count(&self) -> u32 {
        self.sectors.len() as u32
    }

    fn read_sector(&self, sector: u32, out: &mut SectorBuf) -> Result<(), BlockError> {
        let Some(value) = self.sectors.get(sector as usize) else {
            return Err(BlockError::OutOfRange);
        };
        *out = *value;
        Ok(())
    }

    fn write_sector(&mut self, sector: u32, data: &SectorBuf) -> Result<(), BlockError> {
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

fn formatted_disk() -> SimDisk {
    let mut disk = SimDisk::new(SCRATCH_SECTORS as usize);
    if format_scratch(&mut disk).is_err() {
        unreachable!()
    }
    disk
}

fn open_store(disk: SimDisk) -> StorageService<SimDisk> {
    match StorageService::open(disk, &MASTER_KEY) {
        Ok(store) => store,
        Err(_) => unreachable!(),
    }
}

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

fn base_disk_with_source(notes: &[u8]) -> SimDisk {
    let mut store = open_store(formatted_disk());
    must_ok(store.create_domain(ACTION_DOMAIN));
    must_ok(store.create_branch(ACTION_DOMAIN, 10));
    let _object_id = must_ok(store.put_object(ACTION_DOMAIN, 10, SOURCE_NAME, notes));
    store.into_device()
}

fn read_branch_object(
    store: &StorageService<SimDisk>,
    branch: u16,
    name: &[u8],
    max_len: usize,
) -> Vec<u8> {
    let id = match store.object_id_by_name(ACTION_DOMAIN, branch, name) {
        Ok(id) => id,
        Err(_) => unreachable!(),
    };
    let mut buffer = vec![0u8; max_len];
    let length = match store.read_object(ACTION_DOMAIN, branch, id, &mut buffer) {
        Ok(length) => length,
        Err(_) => unreachable!(),
    };
    buffer.truncate(length);
    buffer
}

#[test]
fn structured_and_direct_routes_produce_identical_approved_branch_diff() {
    let notes = b"Project notes: ship release 1\n- verify storage\n- test recovery";
    let base_disk = base_disk_with_source(notes);
    let mut structured_store = open_store(base_disk.clone());
    let mut direct_store = open_store(base_disk);

    let intent = must_ok(NotesToDraftIntent::new(10, 20, Template::Standard));
    let structured_plan = must_ok(plan_structured_intent(&structured_store, intent));
    let direct_plan = must_ok(plan_direct_control(
        &direct_store,
        DirectControl::new(b"notes_to_draft base=10 target=20 template=standard"),
    ));
    assert_eq!(structured_plan, direct_plan);
    assert!(!structured_plan.model_required);
    assert_eq!(structured_plan.source_digest, Sha256::digest(notes));
    assert_eq!(
        structured_plan.draft_digest,
        Sha256::digest(structured_plan.draft())
    );
    assert!(structured_plan.draft().starts_with(b"# Draft\n\n"));
    assert!(
        structured_plan
            .draft()
            .ends_with(b"Generated offline by auxos.actions.v1\n")
    );
    assert_eq!(&structured_plan.draft()[9..9 + notes.len()], notes);
    assert_ne!(structured_plan.plan_digest, [0u8; 32]);
    assert!(usize::from(structured_plan.draft_len) <= MAX_DRAFT_BYTES);

    let approval_a = must_ok(Approval::for_plan(&structured_plan, 7, 100));
    let approval_b = must_ok(Approval::for_plan(&direct_plan, 7, 100));
    assert_eq!(approval_a, approval_b);
    let diff_a: BranchDiff = must_ok(execute_transaction(
        &mut structured_store,
        &structured_plan,
        &approval_a,
    ));
    let diff_b: BranchDiff = must_ok(execute_transaction(
        &mut direct_store,
        &direct_plan,
        &approval_b,
    ));
    assert_eq!(diff_a, diff_b);
    assert_eq!(diff_a.base_branch, 10);
    assert_eq!(diff_a.target_branch, 20);
    assert_eq!(diff_a.base_object_count, 1);
    assert_eq!(diff_a.target_object_count, 2);
    assert_eq!(diff_a.added_name(), b"draft");
    assert_eq!(diff_a.added_digest, structured_plan.draft_digest);
    assert_eq!(diff_a.added_len, u32::from(structured_plan.draft_len));
    assert_eq!(diff_a.plan_digest, structured_plan.plan_digest);
    assert_ne!(diff_a.diff_digest, [0u8; 32]);

    for store in [&structured_store, &direct_store] {
        assert_eq!(must_ok(store.branch_object_count(ACTION_DOMAIN, 10)), 1);
        assert_eq!(must_ok(store.branch_object_count(ACTION_DOMAIN, 20)), 2);
        assert_eq!(
            read_branch_object(store, 10, SOURCE_NAME, MAX_SOURCE_BYTES),
            notes
        );
        let draft = read_branch_object(store, 20, b"draft", MAX_DRAFT_BYTES);
        assert_eq!(draft, structured_plan.draft());
        let copied_source = read_branch_object(store, 20, SOURCE_NAME, MAX_SOURCE_BYTES);
        assert_eq!(copied_source, notes);
    }
}

#[test]
fn stale_source_invalidates_plan_and_restricted_adapter_rejects_undeclared_controls() {
    let notes_v1 = b"Initial release notes";
    let notes_v2 = b"Changed release notes after approval";
    let mut store = open_store(base_disk_with_source(notes_v1));
    let intent = must_ok(NotesToDraftIntent::new(10, 20, Template::Standard));
    let old_plan: ActionPlan = must_ok(plan_structured_intent(&store, intent));
    let old_approval = must_ok(Approval::for_plan(&old_plan, 5, 50));

    // Change the source object in the base branch after the plan/approval was created.
    let source_id = must_ok(store.object_id_by_name(ACTION_DOMAIN, 10, SOURCE_NAME));
    must_ok(store.rename_object(ACTION_DOMAIN, 10, source_id, b"source-old"));
    let new_source_id = must_ok(store.put_object(ACTION_DOMAIN, 10, SOURCE_NAME, notes_v2));
    assert_eq!(new_source_id, 2);
    assert_eq!(must_ok(store.branch_object_count(ACTION_DOMAIN, 10)), 2);

    // Executing the stale plan fails closed before cloning/creating the target branch.
    assert_eq!(
        must_err(execute_transaction(&mut store, &old_plan, &old_approval)),
        ActionError::StaleSource
    );
    assert_eq!(
        must_err(store.branch_object_count(ACTION_DOMAIN, 20)),
        StorageError::BranchNotFound
    );
    assert_eq!(
        read_branch_object(&store, 10, SOURCE_NAME, MAX_SOURCE_BYTES),
        notes_v2
    );
    assert!(
        store
            .object_id_by_name(ACTION_DOMAIN, 10, b"draft")
            .is_err()
    );

    // Re-planning binds the changed source digest and produces a different draft/diff.
    let new_plan = must_ok(plan_structured_intent(&store, intent));
    assert_ne!(new_plan.plan_digest, old_plan.plan_digest);
    assert_ne!(new_plan.source_digest, old_plan.source_digest);
    assert_eq!(new_plan.source_digest, Sha256::digest(notes_v2));
    assert!(
        new_plan
            .draft()
            .windows(notes_v2.len())
            .any(|w| w == notes_v2)
    );
    assert_eq!(
        must_err(execute_transaction(&mut store, &new_plan, &old_approval)),
        ActionError::ApprovalMismatch
    );
    assert_eq!(
        must_err(Approval::for_plan(&new_plan, 0, 60)),
        ActionError::ApprovalMismatch
    );
    let new_approval = must_ok(Approval::for_plan(&new_plan, 8, 60));
    let diff = must_ok(execute_transaction(&mut store, &new_plan, &new_approval));
    assert_eq!(diff.added_digest, new_plan.draft_digest);
    assert_eq!(diff.base_object_count, 2);
    assert_eq!(diff.target_object_count, 3);
    assert_eq!(
        must_err(execute_transaction(&mut store, &new_plan, &new_approval)),
        ActionError::TargetExists
    );

    // Restricted host-language adapter: only exact notes_to_draft declarations are accepted.
    let parsed = must_ok(parse_restricted_script(
        b"notes_to_draft base=10 target=20 template=standard",
    ));
    assert_eq!(parsed, intent);
    assert_eq!(
        must_err(parse_restricted_script(
            b"exec notes_to_draft base=10 target=20 template=standard"
        )),
        ActionError::UndeclaredOperation
    );
    assert_eq!(
        must_err(parse_restricted_script(
            b"notes_to_draft base=10 target=20 template=standard extra=1"
        )),
        ActionError::InvalidArguments
    );
    assert_eq!(
        must_err(parse_restricted_script(
            b"notes_to_draft base=10 target=10 template=standard"
        )),
        ActionError::InvalidBranches
    );
    assert_eq!(
        must_err(parse_restricted_script(
            b"notes_to_draft base=0 target=20 template=standard"
        )),
        ActionError::InvalidBranches
    );
    assert_eq!(
        must_err(parse_restricted_script(
            b"notes_to_draft base=10 target=20 template=fancy"
        )),
        ActionError::UnsupportedTemplate
    );
    assert_eq!(
        must_err(parse_restricted_script(b"notes_to_draft base=10 target=20")),
        ActionError::InvalidArguments
    );
    assert_eq!(
        must_err(parse_restricted_script(
            b"notes_to_draft base=10 target=20 template=standard;net=1"
        )),
        ActionError::InvalidScript
    );
    assert_eq!(
        must_err(parse_restricted_script(
            b" notes_to_draft base=10 target=20 template=standard"
        )),
        ActionError::InvalidScript
    );
    assert_eq!(
        must_err(parse_restricted_script(
            b"notes_to_draft  base=10 target=20 template=standard"
        )),
        ActionError::InvalidScript
    );
    let long_script = vec![b'a'; MAX_SCRIPT_BYTES + 1];
    assert_eq!(
        must_err(parse_restricted_script(&long_script)),
        ActionError::InvalidScript
    );
    assert_eq!(
        must_err(parse_restricted_script(&[0xFF, 0xFE])),
        ActionError::InvalidScript
    );

    // Source edge cases: empty source, oversized source, missing source.
    let empty_store = open_store(base_disk_with_source(b""));
    assert_eq!(
        must_err(plan_structured_intent(&empty_store, intent)),
        ActionError::InvalidSource
    );
    let oversized = vec![b'x'; MAX_SOURCE_BYTES + 1];
    let oversized_store = open_store(base_disk_with_source(&oversized));
    assert_eq!(
        must_err(plan_structured_intent(&oversized_store, intent)),
        ActionError::SourceTooLarge
    );
    let mut no_source = open_store(formatted_disk());
    must_ok(no_source.create_domain(ACTION_DOMAIN));
    must_ok(no_source.create_branch(ACTION_DOMAIN, 10));
    assert_eq!(
        must_err(plan_structured_intent(&no_source, intent)),
        ActionError::SourceMissing
    );

    println!(
        "DIRECT_DRILL status=pass structured_route=1 direct_control=1 restricted_adapter=1 approved_branch_diff_equal=1 stale_source_invalidated=1 approval_binding=1 local_transaction=1 offline_no_model=1"
    );
}
