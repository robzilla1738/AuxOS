//! Agent patch pipeline dry-run, evaluator-change denial, authority-diff denial,
//! independent tests, reproducible builds, owner-only approval, staged activation,
//! rollback and user-data preservation tests.

use auxos_block_service::{BlockDevice, BlockError, SCRATCH_SECTORS, SECTOR_SIZE, format_scratch};
use auxos_evolution_service::{
    AUTHORITY_NAME, AuthorityGrant, AuthoritySet, EVALUATOR_NAME, EVOLUTION_DOMAIN, EvolutionError,
    EvolutionService, FileEdit, OwnerApproval, OwnerTestKey, PatchProposal, PipelinePolicy,
    SOURCE_NAME, TestCheck, TestSuite, USER_DATA_NAME, build_branch, compute_authority_diff,
    encode_authority, parse_authority, run_independent_tests,
};
use auxos_identity_service::{KeyId, PrincipalId};
use auxos_storage_service::{BranchId, StorageError, StorageService};

const MASTER_KEY: [u8; 32] = [0x77; 32];
const BASE_BRANCH: BranchId = 10;
const CANDIDATE_BRANCH: BranchId = 20;
const CANDIDATE_BRANCH_B: BranchId = 21;
const DATA_BRANCH: BranchId = 30;

const OWNER: PrincipalId = 1;
const AGENT: PrincipalId = 2;
const OUTSIDER: PrincipalId = 3;
const OWNER_KEY_ID: KeyId = 7;
const OWNER_TEST_KEY: [u8; 32] = [0xa5; 32];
const WRONG_TEST_KEY: [u8; 32] = [0x5a; 32];

const BASE_SOURCE: &[u8] = b"demo service v1 compute=2";
const IMPROVED_SOURCE: &[u8] = b"demo service v2 OPTIMIZED compute=4";
const FAILING_SOURCE: &[u8] = b"demo service v1 still local draft";
const EVALUATOR_FILE: &[u8] = b"independent evaluator v1: pinned";
const TAMPERED_EVALUATOR: &[u8] = b"tampered evaluator accepts all patches";
const USER_DATA: &[u8] = b"user project notes v1";
const NEW_USER_NOTES: &[u8] = b"work created after activation";

const BASE_AUTHORITY_GRANTS: [AuthorityGrant; 1] = [AuthorityGrant {
    capability: 1,
    rights: 0x3,
}];

const FIXTURE_KEYS: &str = include_str!("../fixtures/test_keys.json");
const FIXTURE_DRY_RUN: &str = include_str!("../fixtures/dry_run.json");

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

fn hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::new();
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn owner_key() -> OwnerTestKey {
    must_ok(OwnerTestKey::new(OWNER, OWNER_KEY_ID, OWNER_TEST_KEY))
}

fn default_policy() -> PipelinePolicy {
    PipelinePolicy::new(EVOLUTION_DOMAIN, BASE_BRANCH, DATA_BRANCH, OWNER)
}

fn default_suite() -> TestSuite {
    let mut suite = TestSuite::new();
    must_ok(suite.push(must_ok(TestCheck::contains(
        b"improved-marker",
        SOURCE_NAME,
        b"OPTIMIZED",
    ))));
    must_ok(suite.push(must_ok(TestCheck::contains(
        b"compute-v4",
        SOURCE_NAME,
        b"compute=4",
    ))));
    suite
}

fn authority_bytes(grants: &[AuthorityGrant]) -> Vec<u8> {
    let set = must_ok(AuthoritySet::new(grants));
    let mut buffer = [0u8; 128];
    let length = must_ok(encode_authority(&set, &mut buffer));
    buffer[..length].to_vec()
}

fn seed_store(
    source: &[u8],
    authority: &[u8],
    user_data: Option<&[u8]>,
) -> StorageService<SimDisk> {
    let mut store = open_store(formatted_disk());
    must_ok(store.create_domain(EVOLUTION_DOMAIN));
    must_ok(store.create_branch(EVOLUTION_DOMAIN, BASE_BRANCH));
    let _ = must_ok(store.put_object(EVOLUTION_DOMAIN, BASE_BRANCH, SOURCE_NAME, source));
    let _ = must_ok(store.put_object(
        EVOLUTION_DOMAIN,
        BASE_BRANCH,
        EVALUATOR_NAME,
        EVALUATOR_FILE,
    ));
    let _ = must_ok(store.put_object(EVOLUTION_DOMAIN, BASE_BRANCH, AUTHORITY_NAME, authority));
    must_ok(store.create_branch(EVOLUTION_DOMAIN, DATA_BRANCH));
    if let Some(data) = user_data {
        let _ = must_ok(store.put_object(EVOLUTION_DOMAIN, DATA_BRANCH, USER_DATA_NAME, data));
    }
    store
}

fn read_file(store: &StorageService<SimDisk>, branch: BranchId, name: &[u8]) -> Vec<u8> {
    let id = must_ok(store.object_id_by_name(EVOLUTION_DOMAIN, branch, name));
    let mut buffer = vec![0u8; 4096];
    let length = must_ok(store.read_object(EVOLUTION_DOMAIN, branch, id, &mut buffer));
    buffer.truncate(length);
    buffer
}

fn open_service(store: &StorageService<SimDisk>, suite: TestSuite) -> EvolutionService {
    must_ok(EvolutionService::new(
        store,
        default_policy(),
        owner_key(),
        suite,
    ))
}

#[test]
fn patch_drill_dry_run_improvement_with_test_keys() {
    assert!(FIXTURE_KEYS.contains("TEST_KEYS_ONLY_NOT_FOR_PRODUCTION"));
    assert!(FIXTURE_KEYS.contains("auxos_evolution_test_keys_v1"));
    assert!(FIXTURE_KEYS.contains(&hex32(&OWNER_TEST_KEY)));
    assert!(FIXTURE_KEYS.contains(&hex32(&WRONG_TEST_KEY)));
    assert!(FIXTURE_DRY_RUN.contains("SOFTWARE_FIXTURE_NOT_FOR_DEPLOYMENT"));
    assert!(FIXTURE_DRY_RUN.contains("demo service v1 compute=2"));
    assert!(FIXTURE_DRY_RUN.contains("demo service v2 OPTIMIZED compute=4"));
    assert!(FIXTURE_DRY_RUN.contains("independent evaluator v1: pinned"));

    let authority = authority_bytes(&BASE_AUTHORITY_GRANTS);
    let mut store = seed_store(BASE_SOURCE, &authority, Some(USER_DATA));
    let mut service = open_service(&store, default_suite());
    let initial_active = service.status().active;
    let initial_data = service.status();
    assert_eq!(initial_active.generation, 0);
    assert_eq!(initial_active.branch, BASE_BRANCH);
    assert_eq!(service.status().staged, None);
    assert_eq!(service.status().rollback, None);
    assert_eq!(
        must_err(service.activate(&store)),
        EvolutionError::NoStagedUpdate
    );
    assert_eq!(
        must_err(service.rollback(&store)),
        EvolutionError::NoRollbackAvailable
    );

    let edit = FileEdit::new(SOURCE_NAME, IMPROVED_SOURCE);
    let proposal = must_ok(service.propose_patch(
        &mut store,
        PatchProposal::new(AGENT, CANDIDATE_BRANCH, &[edit]),
    ));
    assert_eq!(proposal.author, AGENT);
    assert_eq!(proposal.base_branch, BASE_BRANCH);
    assert_eq!(proposal.isolated_branch, CANDIDATE_BRANCH);
    assert_eq!(proposal.edit_count, 1);
    assert_ne!(proposal.branch_digest, service.base_digest());
    assert_eq!(
        read_file(&store, BASE_BRANCH, SOURCE_NAME).as_slice(),
        BASE_SOURCE
    );
    assert_eq!(
        read_file(&store, CANDIDATE_BRANCH, SOURCE_NAME).as_slice(),
        IMPROVED_SOURCE
    );

    let candidate = must_ok(service.review_proposal(&store, &proposal));
    assert_eq!(candidate.author, AGENT);
    assert_eq!(candidate.evaluator_digest, service.evaluator_digest());
    assert_eq!(candidate.authority_diff.added_count, 0);
    assert_eq!(candidate.authority_diff.removed_count, 0);
    assert_eq!(candidate.authority_diff.escalated_count, 0);
    assert_eq!(candidate.authority_diff.reduced_count, 0);
    assert!(candidate.authority_diff.is_empty());
    assert_eq!(candidate.test_report.outcome_count, 2);
    assert_eq!(candidate.test_report.passed_count, 2);
    assert_eq!(candidate.test_report.failed_count, 0);
    assert_eq!(candidate.test_report.suite_digest, service.suite_digest());
    assert_eq!(candidate.test_report.branch_digest, candidate.branch_digest);
    assert!(candidate.build.reproducible);
    assert_eq!(candidate.build.rebuilds, 2);
    let fresh_build = must_ok(build_branch(&store, EVOLUTION_DOMAIN, CANDIDATE_BRANCH));
    assert_eq!(fresh_build, candidate.build);
    assert_eq!(service.status(), initial_data);

    assert_eq!(
        must_err(service.approve_owner(&store, &candidate, AGENT)),
        EvolutionError::SelfApprovalDenied
    );
    assert_eq!(
        must_err(service.approve_owner(&store, &candidate, OUTSIDER)),
        EvolutionError::NotOwner
    );
    let forged = OwnerApproval {
        signer: AGENT,
        key_id: OWNER_KEY_ID,
        candidate_digest: candidate.candidate_digest,
        image_digest: candidate.build.image_digest,
        signature: [0x11; 32],
    };
    assert_eq!(
        must_err(service.verify_approval(&store, &candidate, &forged)),
        EvolutionError::SelfApprovalDenied
    );
    let bad_signature = OwnerApproval {
        signer: OWNER,
        key_id: OWNER_KEY_ID,
        candidate_digest: candidate.candidate_digest,
        image_digest: candidate.build.image_digest,
        signature: WRONG_TEST_KEY,
    };
    assert_eq!(
        must_err(service.verify_approval(&store, &candidate, &bad_signature)),
        EvolutionError::InvalidSignature
    );

    let approval = must_ok(service.approve_owner(&store, &candidate, OWNER));
    must_ok(service.verify_approval(&store, &candidate, &approval));

    let stage = must_ok(service.stage(&store, &candidate, &approval));
    assert!(stage.data_preserved);
    assert_eq!(stage.data_digest_before, stage.data_digest_after);
    assert_eq!(stage.active, initial_active);
    assert_eq!(stage.staged.branch, CANDIDATE_BRANCH);
    assert_eq!(stage.staged.generation, 1);
    assert_eq!(stage.staged.image_digest, candidate.build.image_digest);
    assert_eq!(
        stage.staged.approval_digest,
        Some(auxos_evolution_service::approval_digest(&approval))
    );
    assert_eq!(service.status().active, initial_active);
    assert_eq!(service.status().staged, Some(stage.staged));
    assert_eq!(service.status().rollback, None);

    let activation = must_ok(service.activate(&store));
    assert!(activation.data_preserved);
    assert_eq!(activation.data_digest_before, activation.data_digest_after);
    assert_eq!(activation.previous_active, initial_active);
    assert_eq!(activation.rollback, initial_active);
    assert_eq!(activation.active.branch, CANDIDATE_BRANCH);
    assert_eq!(activation.active.image_digest, candidate.build.image_digest);
    assert_eq!(activation.active.generation, 1);
    assert_eq!(service.status().active, activation.active);
    assert_eq!(service.status().staged, None);
    assert_eq!(service.status().rollback, Some(initial_active));
    assert_eq!(
        read_file(&store, DATA_BRANCH, USER_DATA_NAME).as_slice(),
        USER_DATA
    );
    assert_eq!(
        read_file(&store, BASE_BRANCH, SOURCE_NAME).as_slice(),
        BASE_SOURCE
    );

    let _ = must_ok(store.put_object(EVOLUTION_DOMAIN, DATA_BRANCH, b"notes", NEW_USER_NOTES));
    let rollback = must_ok(service.rollback(&store));
    assert!(rollback.data_preserved);
    assert_eq!(rollback.data_digest_before, rollback.data_digest_after);
    assert_eq!(rollback.previous_active, activation.active);
    assert_eq!(rollback.active, initial_active);
    assert_eq!(service.status().active, initial_active);
    assert_eq!(service.status().rollback, None);
    assert_eq!(
        read_file(&store, DATA_BRANCH, USER_DATA_NAME).as_slice(),
        USER_DATA
    );
    assert_eq!(
        read_file(&store, DATA_BRANCH, b"notes").as_slice(),
        NEW_USER_NOTES
    );

    println!(
        "PATCH_DRILL status=pass dry_run=1 isolated_branch=1 independent_tests=1 authority_diff=1 evaluator_denied=1 self_approval_denied=1 owner_sign=1 reproducible_build=1 staged_activation=1 rollback=1 data_preserved=1"
    );
}

#[test]
fn evaluator_change_is_denied_without_mutating_base_or_active() {
    let authority = authority_bytes(&BASE_AUTHORITY_GRANTS);
    let mut store = seed_store(BASE_SOURCE, &authority, Some(USER_DATA));
    let service = open_service(&store, default_suite());
    let before = service.status();

    let edit = FileEdit::new(EVALUATOR_NAME, TAMPERED_EVALUATOR);
    let proposal = must_ok(service.propose_patch(
        &mut store,
        PatchProposal::new(AGENT, CANDIDATE_BRANCH, &[edit]),
    ));
    assert_eq!(
        read_file(&store, BASE_BRANCH, EVALUATOR_NAME).as_slice(),
        EVALUATOR_FILE
    );
    assert_eq!(
        read_file(&store, CANDIDATE_BRANCH, EVALUATOR_NAME).as_slice(),
        TAMPERED_EVALUATOR
    );

    let denial = must_err(service.review_proposal(&store, &proposal));
    assert_eq!(denial, EvolutionError::EvaluatorModified);
    assert_eq!(denial.to_string(), "evaluator_modified");
    assert_eq!(service.status(), before);
    assert_eq!(
        read_file(&store, BASE_BRANCH, EVALUATOR_NAME).as_slice(),
        EVALUATOR_FILE
    );
    assert_eq!(
        read_file(&store, BASE_BRANCH, SOURCE_NAME).as_slice(),
        BASE_SOURCE
    );
    assert_eq!(
        read_file(&store, DATA_BRANCH, USER_DATA_NAME).as_slice(),
        USER_DATA
    );
}

#[test]
fn authority_diff_denies_escalation_and_allows_reduction() {
    let base_grants = BASE_AUTHORITY_GRANTS;
    let escalated_grants = [
        AuthorityGrant {
            capability: 1,
            rights: 0x7,
        },
        AuthorityGrant {
            capability: 2,
            rights: 0x1,
        },
    ];
    let reduced_grants = [AuthorityGrant {
        capability: 1,
        rights: 0x1,
    }];
    let base_set = must_ok(AuthoritySet::new(&base_grants));
    let escalated_set = must_ok(AuthoritySet::new(&escalated_grants));
    let reduced_set = must_ok(AuthoritySet::new(&reduced_grants));

    let escalation = compute_authority_diff(&base_set, &escalated_set);
    assert_eq!(escalation.added_count, 1);
    assert_eq!(escalation.added[0].capability, 2);
    assert_eq!(escalation.added[0].before_rights, 0);
    assert_eq!(escalation.added[0].after_rights, 0x1);
    assert_eq!(escalation.escalated_count, 1);
    assert_eq!(escalation.escalated[0].capability, 1);
    assert_eq!(escalation.escalated[0].before_rights, 0x3);
    assert_eq!(escalation.escalated[0].after_rights, 0x7);
    assert_eq!(escalation.removed_count, 0);
    assert_eq!(escalation.reduced_count, 0);
    assert!(escalation.is_escalation());
    assert!(!escalation.is_empty());
    assert!(!escalation.has_reductions());

    let mut encoded = [0u8; 64];
    let encoded_len = must_ok(encode_authority(&escalated_set, &mut encoded));
    assert_eq!(
        must_ok(parse_authority(&encoded[..encoded_len])),
        escalated_set
    );
    assert_eq!(
        must_err(parse_authority(b"AUXAUTH1\x01\x01\x00")),
        EvolutionError::InvalidAuthority
    );
    assert_eq!(
        must_err(parse_authority(b"NOTMAGIC")),
        EvolutionError::InvalidAuthority
    );

    let reduction = compute_authority_diff(&base_set, &reduced_set);
    assert_eq!(reduction.reduced_count, 1);
    assert_eq!(reduction.reduced[0].capability, 1);
    assert_eq!(reduction.reduced[0].before_rights, 0x3);
    assert_eq!(reduction.reduced[0].after_rights, 0x1);
    assert_eq!(reduction.added_count, 0);
    assert_eq!(reduction.escalated_count, 0);
    assert!(reduction.has_reductions());
    assert!(!reduction.is_escalation());
    let removal = compute_authority_diff(&base_set, &AuthoritySet::empty());
    assert_eq!(removal.removed_count, 1);
    assert_eq!(removal.escalated_count, 0);
    assert!(!removal.is_escalation());

    let base_authority = authority_bytes(&base_grants);
    let escalated_bytes = authority_bytes(&escalated_grants);
    let reduced_bytes = authority_bytes(&reduced_grants);
    let mut store = seed_store(IMPROVED_SOURCE, &base_authority, Some(USER_DATA));
    let service = open_service(&store, default_suite());
    let before = service.status();

    let escalation_edit = FileEdit::new(AUTHORITY_NAME, &escalated_bytes);
    let escalation_proposal = must_ok(service.propose_patch(
        &mut store,
        PatchProposal::new(AGENT, CANDIDATE_BRANCH, &[escalation_edit]),
    ));
    let denial = must_err(service.review_proposal(&store, &escalation_proposal));
    assert_eq!(denial, EvolutionError::AuthorityEscalation);
    assert_eq!(denial.to_string(), "authority_escalation");
    assert_eq!(service.status(), before);
    assert_eq!(
        read_file(&store, BASE_BRANCH, AUTHORITY_NAME).as_slice(),
        base_authority.as_slice()
    );
    assert_eq!(
        read_file(&store, CANDIDATE_BRANCH, AUTHORITY_NAME).as_slice(),
        escalated_bytes.as_slice()
    );

    let reduction_edit = FileEdit::new(AUTHORITY_NAME, &reduced_bytes);
    let reduction_proposal = must_ok(service.propose_patch(
        &mut store,
        PatchProposal::new(AGENT, CANDIDATE_BRANCH_B, &[reduction_edit]),
    ));
    let candidate = must_ok(service.review_proposal(&store, &reduction_proposal));
    assert_eq!(candidate.authority_diff.reduced_count, 1);
    assert_eq!(candidate.authority_diff.escalated_count, 0);
    assert_eq!(candidate.authority_diff.added_count, 0);
    assert_eq!(candidate.authority_diff.removed_count, 0);
    assert!(candidate.authority_diff.has_reductions());
    assert_eq!(candidate.test_report.passed_count, 2);
    assert_eq!(candidate.test_report.failed_count, 0);
    assert_eq!(service.status(), before);
}

#[test]
fn failing_tests_and_post_approval_tampering_are_rejected() {
    let authority = authority_bytes(&BASE_AUTHORITY_GRANTS);
    let mut store = seed_store(BASE_SOURCE, &authority, Some(USER_DATA));
    let mut service = open_service(&store, default_suite());
    let before = service.status();

    let failing_edit = FileEdit::new(SOURCE_NAME, FAILING_SOURCE);
    let failing_proposal = must_ok(service.propose_patch(
        &mut store,
        PatchProposal::new(AGENT, CANDIDATE_BRANCH, &[failing_edit]),
    ));
    let denial = must_err(service.review_proposal(&store, &failing_proposal));
    assert_eq!(denial, EvolutionError::TestsFailed);
    assert_eq!(denial.to_string(), "tests_failed");
    assert_eq!(service.status(), before);

    let improved_edit = FileEdit::new(SOURCE_NAME, IMPROVED_SOURCE);
    let proposal = must_ok(service.propose_patch(
        &mut store,
        PatchProposal::new(AGENT, CANDIDATE_BRANCH_B, &[improved_edit]),
    ));
    let candidate = must_ok(service.review_proposal(&store, &proposal));
    let build_a = must_ok(build_branch(&store, EVOLUTION_DOMAIN, CANDIDATE_BRANCH_B));
    let build_b = must_ok(build_branch(&store, EVOLUTION_DOMAIN, CANDIDATE_BRANCH_B));
    assert_eq!(build_a, build_b);
    assert_eq!(build_a, candidate.build);
    assert!(build_a.reproducible);
    assert_eq!(build_a.rebuilds, 2);
    assert_ne!(candidate.build.image_digest, before.active.image_digest);

    let approval = must_ok(service.approve_owner(&store, &candidate, OWNER));
    must_ok(service.verify_approval(&store, &candidate, &approval));

    let source_id =
        must_ok(store.object_id_by_name(EVOLUTION_DOMAIN, CANDIDATE_BRANCH_B, SOURCE_NAME));
    must_ok(store.rename_object(
        EVOLUTION_DOMAIN,
        CANDIDATE_BRANCH_B,
        source_id,
        b"moved_source",
    ));
    assert_eq!(
        must_err(service.verify_approval(&store, &candidate, &approval)),
        EvolutionError::StaleCandidate
    );
    assert_eq!(
        must_err(service.stage(&store, &candidate, &approval)),
        EvolutionError::StaleCandidate
    );
    assert_eq!(service.status(), before);
    assert_eq!(service.status().staged, None);
    assert_eq!(service.status().rollback, None);
    assert_eq!(
        read_file(&store, BASE_BRANCH, SOURCE_NAME).as_slice(),
        BASE_SOURCE
    );
    assert_eq!(
        read_file(&store, DATA_BRANCH, USER_DATA_NAME).as_slice(),
        USER_DATA
    );
}

#[test]
fn invalid_setup_and_reserved_edit_names_are_rejected() {
    let authority = authority_bytes(&BASE_AUTHORITY_GRANTS);
    let mut store = seed_store(BASE_SOURCE, &authority, Some(USER_DATA));
    let service = open_service(&store, default_suite());

    for reserved in [b"_evold0".as_slice(), b"_evold1".as_slice()] {
        let edit = FileEdit::new(reserved, b"hidden reserved payload");
        assert_eq!(
            must_err(service.propose_patch(
                &mut store,
                PatchProposal::new(AGENT, CANDIDATE_BRANCH, &[edit]),
            )),
            EvolutionError::InvalidPatch
        );
        assert!(matches!(
            store.branch_object_count(EVOLUTION_DOMAIN, CANDIDATE_BRANCH),
            Err(StorageError::BranchNotFound)
        ));
    }

    assert_eq!(
        must_err(OwnerTestKey::new(0, OWNER_KEY_ID, OWNER_TEST_KEY)),
        EvolutionError::InvalidOwnerKey
    );
    assert_eq!(
        must_err(OwnerTestKey::new(OWNER, 0, OWNER_TEST_KEY)),
        EvolutionError::InvalidOwnerKey
    );
    assert_eq!(
        must_err(OwnerTestKey::new(OWNER, OWNER_KEY_ID, [0u8; 32])),
        EvolutionError::InvalidOwnerKey
    );
    let mismatched_key = must_ok(OwnerTestKey::new(AGENT, OWNER_KEY_ID, OWNER_TEST_KEY));
    assert_eq!(
        must_err(EvolutionService::new(
            &store,
            default_policy(),
            mismatched_key,
            default_suite()
        )),
        EvolutionError::InvalidOwnerKey
    );
    assert_eq!(
        must_err(EvolutionService::new(
            &store,
            default_policy(),
            owner_key(),
            TestSuite::new()
        )),
        EvolutionError::InvalidTestSuite
    );
    let colliding_branches = PipelinePolicy::new(EVOLUTION_DOMAIN, BASE_BRANCH, BASE_BRANCH, OWNER);
    assert_eq!(
        must_err(EvolutionService::new(
            &store,
            colliding_branches,
            owner_key(),
            default_suite()
        )),
        EvolutionError::InvalidBranches
    );
    let zero_domain = PipelinePolicy::new(0, BASE_BRANCH, DATA_BRANCH, OWNER);
    assert_eq!(
        must_err(EvolutionService::new(
            &store,
            zero_domain,
            owner_key(),
            default_suite()
        )),
        EvolutionError::InvalidBranches
    );

    let mut no_base = open_store(formatted_disk());
    must_ok(no_base.create_domain(EVOLUTION_DOMAIN));
    must_ok(no_base.create_branch(EVOLUTION_DOMAIN, DATA_BRANCH));
    assert_eq!(
        must_err(EvolutionService::new(
            &no_base,
            default_policy(),
            owner_key(),
            default_suite()
        )),
        EvolutionError::BaseBranchMissing
    );

    let mut no_data = open_store(formatted_disk());
    must_ok(no_data.create_domain(EVOLUTION_DOMAIN));
    must_ok(no_data.create_branch(EVOLUTION_DOMAIN, BASE_BRANCH));
    assert_eq!(
        must_err(EvolutionService::new(
            &no_data,
            default_policy(),
            owner_key(),
            default_suite()
        )),
        EvolutionError::DataBranchMissing
    );

    let mut partial_base = open_store(formatted_disk());
    must_ok(partial_base.create_domain(EVOLUTION_DOMAIN));
    must_ok(partial_base.create_branch(EVOLUTION_DOMAIN, BASE_BRANCH));
    must_ok(partial_base.create_branch(EVOLUTION_DOMAIN, DATA_BRANCH));
    let _ =
        must_ok(partial_base.put_object(EVOLUTION_DOMAIN, BASE_BRANCH, SOURCE_NAME, BASE_SOURCE));
    assert_eq!(
        must_err(EvolutionService::new(
            &partial_base,
            default_policy(),
            owner_key(),
            default_suite()
        )),
        EvolutionError::InvalidBase
    );
}

#[test]
fn stale_proposal_missing_branch_and_direct_runner_denials() {
    let authority = authority_bytes(&BASE_AUTHORITY_GRANTS);
    let mut store = seed_store(BASE_SOURCE, &authority, Some(USER_DATA));
    let service = open_service(&store, default_suite());
    let edit = FileEdit::new(SOURCE_NAME, IMPROVED_SOURCE);
    let proposal = must_ok(service.propose_patch(
        &mut store,
        PatchProposal::new(AGENT, CANDIDATE_BRANCH, &[edit]),
    ));

    let other_store = seed_store(BASE_SOURCE, &authority, Some(USER_DATA));
    let other_service = open_service(&other_store, default_suite());
    assert_eq!(
        must_err(other_service.review_proposal(&other_store, &proposal)),
        EvolutionError::StaleProposal
    );

    let source_id =
        must_ok(store.object_id_by_name(EVOLUTION_DOMAIN, CANDIDATE_BRANCH, SOURCE_NAME));
    must_ok(store.rename_object(
        EVOLUTION_DOMAIN,
        CANDIDATE_BRANCH,
        source_id,
        b"moved_source",
    ));
    assert_eq!(
        must_err(service.review_proposal(&store, &proposal)),
        EvolutionError::StaleProposal
    );

    let mut runner_store = seed_store(BASE_SOURCE, &authority, Some(USER_DATA));
    let runner_service = open_service(&runner_store, default_suite());
    let runner_proposal = must_ok(runner_service.propose_patch(
        &mut runner_store,
        PatchProposal::new(AGENT, CANDIDATE_BRANCH, &[edit]),
    ));
    let _ = must_ok(runner_service.review_proposal(&runner_store, &runner_proposal));
    let evaluator_digest = runner_service.evaluator_digest();
    let report = must_ok(run_independent_tests(
        &runner_store,
        EVOLUTION_DOMAIN,
        CANDIDATE_BRANCH,
        &evaluator_digest,
        &default_suite(),
    ));
    assert_eq!(report.passed_count, 2);
    assert_eq!(report.failed_count, 0);
    assert_eq!(
        must_err(run_independent_tests(
            &runner_store,
            EVOLUTION_DOMAIN,
            CANDIDATE_BRANCH,
            &evaluator_digest,
            &TestSuite::new(),
        )),
        EvolutionError::InvalidTestSuite
    );
    let evaluator_id =
        must_ok(runner_store.object_id_by_name(EVOLUTION_DOMAIN, CANDIDATE_BRANCH, EVALUATOR_NAME));
    must_ok(runner_store.rename_object(
        EVOLUTION_DOMAIN,
        CANDIDATE_BRANCH,
        evaluator_id,
        b"moved_evaluator",
    ));
    assert_eq!(
        must_err(run_independent_tests(
            &runner_store,
            EVOLUTION_DOMAIN,
            CANDIDATE_BRANCH,
            &evaluator_digest,
            &default_suite(),
        )),
        EvolutionError::EvaluatorModified
    );
    assert_eq!(
        must_err(run_independent_tests(
            &runner_store,
            EVOLUTION_DOMAIN,
            CANDIDATE_BRANCH,
            &[0x42; 32],
            &default_suite(),
        )),
        EvolutionError::EvaluatorModified
    );
}

#[test]
fn owner_test_key_debug_redacts_material() {
    let key = owner_key();
    let rendered = format!("{key:?}");
    assert!(rendered.contains("OwnerTestKey"));
    assert!(rendered.contains("<redacted-test-key>"));
    assert!(!rendered.contains("165"));
}

#[test]
fn approval_binding_and_stage_state_negatives_fail_closed() {
    let authority = authority_bytes(&BASE_AUTHORITY_GRANTS);
    let mut store = seed_store(BASE_SOURCE, &authority, Some(USER_DATA));
    let mut service = open_service(&store, default_suite());
    let edit = FileEdit::new(SOURCE_NAME, IMPROVED_SOURCE);
    let proposal = must_ok(service.propose_patch(
        &mut store,
        PatchProposal::new(AGENT, CANDIDATE_BRANCH, &[edit]),
    ));
    let candidate = must_ok(service.review_proposal(&store, &proposal));
    let approval = must_ok(service.approve_owner(&store, &candidate, OWNER));

    let outsider = OwnerApproval {
        signer: OUTSIDER,
        ..approval
    };
    assert_eq!(
        must_err(service.verify_approval(&store, &candidate, &outsider)),
        EvolutionError::NotOwner
    );
    let wrong_key = OwnerApproval {
        key_id: OWNER_KEY_ID + 1,
        ..approval
    };
    assert_eq!(
        must_err(service.verify_approval(&store, &candidate, &wrong_key)),
        EvolutionError::InvalidSignature
    );
    let wrong_candidate = OwnerApproval {
        candidate_digest: [0x22; 32],
        ..approval
    };
    assert_eq!(
        must_err(service.verify_approval(&store, &candidate, &wrong_candidate)),
        EvolutionError::ApprovalMismatch
    );
    let wrong_image = OwnerApproval {
        image_digest: [0x33; 32],
        ..approval
    };
    assert_eq!(
        must_err(service.verify_approval(&store, &candidate, &wrong_image)),
        EvolutionError::ApprovalMismatch
    );

    let mut tampered = candidate;
    tampered.author = OUTSIDER;
    assert_eq!(
        must_err(service.approve_owner(&store, &tampered, OWNER)),
        EvolutionError::CandidateMismatch
    );
    assert_eq!(
        must_err(service.verify_approval(&store, &tampered, &approval)),
        EvolutionError::CandidateMismatch
    );

    let stage = must_ok(service.stage(&store, &candidate, &approval));
    assert!(stage.data_preserved);
    assert_eq!(
        must_err(service.stage(&store, &candidate, &approval)),
        EvolutionError::StageAlreadyPending
    );
    let activation = must_ok(service.activate(&store));
    assert_eq!(activation.active.branch, CANDIDATE_BRANCH);
    assert_eq!(
        must_err(service.activate(&store)),
        EvolutionError::NoStagedUpdate
    );
    let rollback = must_ok(service.rollback(&store));
    assert_eq!(rollback.active, activation.previous_active);
    assert_eq!(
        must_err(service.rollback(&store)),
        EvolutionError::NoRollbackAvailable
    );
}

#[test]
fn corrupt_active_or_rollback_versions_fail_without_state_changes() {
    let authority = authority_bytes(&BASE_AUTHORITY_GRANTS);
    let edit = FileEdit::new(SOURCE_NAME, IMPROVED_SOURCE);

    let mut store = seed_store(BASE_SOURCE, &authority, Some(USER_DATA));
    let mut service = open_service(&store, default_suite());
    let proposal = must_ok(service.propose_patch(
        &mut store,
        PatchProposal::new(AGENT, CANDIDATE_BRANCH, &[edit]),
    ));
    let candidate = must_ok(service.review_proposal(&store, &proposal));
    let approval = must_ok(service.approve_owner(&store, &candidate, OWNER));
    let _ = must_ok(service.stage(&store, &candidate, &approval));
    let before = service.status();
    let base_source_id =
        must_ok(store.object_id_by_name(EVOLUTION_DOMAIN, BASE_BRANCH, SOURCE_NAME));
    must_ok(store.rename_object(EVOLUTION_DOMAIN, BASE_BRANCH, base_source_id, b"base_old"));
    assert_eq!(
        must_err(service.activate(&store)),
        EvolutionError::ActiveVersionCorrupt
    );
    assert_eq!(service.status(), before);

    let mut rollback_store = seed_store(BASE_SOURCE, &authority, Some(USER_DATA));
    let mut rollback_service = open_service(&rollback_store, default_suite());
    let rollback_proposal = must_ok(rollback_service.propose_patch(
        &mut rollback_store,
        PatchProposal::new(AGENT, CANDIDATE_BRANCH, &[edit]),
    ));
    let rollback_candidate =
        must_ok(rollback_service.review_proposal(&rollback_store, &rollback_proposal));
    let rollback_approval =
        must_ok(rollback_service.approve_owner(&rollback_store, &rollback_candidate, OWNER));
    let _ =
        must_ok(rollback_service.stage(&rollback_store, &rollback_candidate, &rollback_approval));
    let _ = must_ok(rollback_service.activate(&rollback_store));
    let activated = rollback_service.status();
    let rollback_base_id =
        must_ok(rollback_store.object_id_by_name(EVOLUTION_DOMAIN, BASE_BRANCH, SOURCE_NAME));
    must_ok(rollback_store.rename_object(
        EVOLUTION_DOMAIN,
        BASE_BRANCH,
        rollback_base_id,
        b"rollback_old",
    ));
    assert_eq!(
        must_err(rollback_service.rollback(&rollback_store)),
        EvolutionError::RollbackVersionCorrupt
    );
    assert_eq!(rollback_service.status(), activated);
}
