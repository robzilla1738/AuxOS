//! Deterministic software fixtures and acceptance drill for EFFECT.
//!
//! The provider fixture and simulated block device are test-only harnesses.
//! Production code exposes only the `Provider` trait and encrypted STORE,
//! identity, and block primitives.

use auxos_block_service::{BlockDevice, BlockError, SCRATCH_SECTORS, SECTOR_SIZE, format_scratch};
use auxos_boot_handoff::sha256::Sha256;
use auxos_effects_service::{
    AUTH_COMPENSATE, AUTH_EXECUTE, AUTH_NETWORK, AUTH_RELEASE, Approval, AuthOperation, AuthProof,
    Authority, Compensation, CompensationOutcome, CredentialBinding, DerivedArtifact, Destination,
    DestinationClass, DispatchContext, DispatchOutcome, DurableJournal, EFFECT_CREDENTIAL_RIGHTS,
    EffectError, EffectProposal, Executor, FlowPolicy, JournalState, Label, ProposalTerms,
    Provider, ProviderDescriptor, ProviderQuery, ProviderReply, ProviderRequest, ProviderStatus,
    ReconcileOutcome, SourceRef, auth_mac, compensate, dispatch, evaluate_policy, reconcile,
    reconcile_compensation,
};
use auxos_identity_service::{CRED_SIGN, CRED_WRITE, EntropyError, EntropySource, IdentityService};

const MASTER_KEY: [u8; 32] = [0x5a; 32];
const PRINCIPAL: u32 = 1;
const APPROVER: u32 = 2;
const PASSWORD: &[u8] = b"effects-fixture-password";
const RECOVERY: [u8; 32] = [0x44; 32];
const TEST_SECRET: &[u8] = b"effects-fixture-secret-token-v1";
const DEST_ID: u32 = 41;
const PROVIDER_ID: u32 = 7;
const KEY_ID: u32 = 1;
const EFFECT_EXPIRES: u64 = 100;
const EFFECT_SPEND: u32 = 50;
const ALL_DESTINATIONS: u8 = 0b111;
const MAX_PROVIDER_RECORDS: usize = 4;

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

struct FixtureEntropy {
    seed: [u8; 48],
}

impl EntropySource for FixtureEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        if out.len() > self.seed.len() {
            return Err(EntropyError::Unavailable);
        }
        out.copy_from_slice(&self.seed[..out.len()]);
        Ok(())
    }
}

fn fixture_entropy() -> FixtureEntropy {
    let mut seed = [0u8; 48];
    let mut index = 0usize;
    while index < 48 {
        seed[index] = index as u8;
        index += 1;
    }
    FixtureEntropy { seed }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProviderRecord {
    effect_id: u64,
    key: [u8; 32],
    receipt: u64,
    compensated: bool,
    compensation_receipt: u64,
}

const EMPTY_PROVIDER_RECORD: ProviderRecord = ProviderRecord {
    effect_id: 0,
    key: [0u8; 32],
    receipt: 0,
    compensated: false,
    compensation_receipt: 0,
};

fn deterministic_receipt(domain: &[u8], effect_id: u64, key: &[u8; 32]) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(&[0]);
    hasher.update(&effect_id.to_le_bytes());
    hasher.update(key);
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    let value = u64::from_le_bytes(bytes);
    if value == 0 { 1 } else { value }
}

struct FixtureProvider {
    descriptor: ProviderDescriptor,
    expected_delivery_mac: Option<[u8; 32]>,
    expected_compensation_mac: Option<[u8; 32]>,
    fail_next_delivery_reply: bool,
    fail_next_compensation_reply: bool,
    reject_next_delivery: bool,
    delivery_lookup_unknown: bool,
    compensation_lookup_unknown: bool,
    delivery_calls: u32,
    delivery_applies: u32,
    duplicate_deliveries: u32,
    authenticated_deliveries: u32,
    compensation_calls: u32,
    compensation_applies: u32,
    duplicate_compensations: u32,
    authenticated_compensations: u32,
    last_auth_mac: Option<[u8; 32]>,
    last_auth_credential: u32,
    records: [ProviderRecord; MAX_PROVIDER_RECORDS],
    record_count: usize,
}

impl FixtureProvider {
    fn new(descriptor: ProviderDescriptor) -> Self {
        Self {
            descriptor,
            expected_delivery_mac: None,
            expected_compensation_mac: None,
            fail_next_delivery_reply: false,
            fail_next_compensation_reply: false,
            reject_next_delivery: false,
            delivery_lookup_unknown: false,
            compensation_lookup_unknown: false,
            delivery_calls: 0,
            delivery_applies: 0,
            duplicate_deliveries: 0,
            authenticated_deliveries: 0,
            compensation_calls: 0,
            compensation_applies: 0,
            duplicate_compensations: 0,
            authenticated_compensations: 0,
            last_auth_mac: None,
            last_auth_credential: 0,
            records: [EMPTY_PROVIDER_RECORD; MAX_PROVIDER_RECORDS],
            record_count: 0,
        }
    }

    fn expect_proofs(&mut self, request: &ProviderRequest, secret: &[u8]) {
        self.expected_delivery_mac = Some(auth_mac(secret, request, AuthOperation::Deliver));
        self.expected_compensation_mac = Some(auth_mac(secret, request, AuthOperation::Compensate));
    }

    fn find_record(&self, effect_id: u64, key: &[u8; 32]) -> Option<usize> {
        let mut index = 0usize;
        while index < self.record_count {
            let record = self.records[index];
            if record.effect_id == effect_id && record.key == *key {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn auth_valid(expected: Option<[u8; 32]>, auth: &AuthProof) -> bool {
        if auth.credential_id == 0 {
            return false;
        }
        match expected {
            Some(mac) => mac == auth.mac,
            None => true,
        }
    }
}

impl Provider for FixtureProvider {
    fn descriptor(&self) -> ProviderDescriptor {
        self.descriptor
    }

    fn deliver(&mut self, request: &ProviderRequest, auth: &AuthProof) -> ProviderReply {
        self.delivery_calls += 1;
        self.last_auth_mac = Some(auth.mac);
        self.last_auth_credential = auth.credential_id;
        if !Self::auth_valid(self.expected_delivery_mac, auth) {
            return ProviderReply::AuthRejected;
        }
        self.authenticated_deliveries += 1;
        if self.reject_next_delivery {
            self.reject_next_delivery = false;
            return ProviderReply::Rejected;
        }
        if self.descriptor.dedup
            && let Some(index) = self.find_record(request.effect_id, &request.idempotency_key)
        {
            self.duplicate_deliveries += 1;
            return ProviderReply::Applied {
                receipt: self.records[index].receipt,
            };
        }
        let receipt = deterministic_receipt(
            b"auxos.effect.fixture.receipt.v1",
            request.effect_id,
            &request.idempotency_key,
        );
        let index = match self.find_record(request.effect_id, &request.idempotency_key) {
            Some(index) => index,
            None => {
                if self.record_count >= MAX_PROVIDER_RECORDS {
                    return ProviderReply::Rejected;
                }
                let slot = self.record_count;
                self.record_count += 1;
                slot
            }
        };
        self.records[index] = ProviderRecord {
            effect_id: request.effect_id,
            key: request.idempotency_key,
            receipt,
            compensated: false,
            compensation_receipt: 0,
        };
        self.delivery_applies += 1;
        if self.fail_next_delivery_reply {
            self.fail_next_delivery_reply = false;
            return ProviderReply::ReplyLost;
        }
        ProviderReply::Applied { receipt }
    }

    fn reconcile(&mut self, query: &ProviderQuery) -> ProviderStatus {
        if self.delivery_lookup_unknown {
            return ProviderStatus::Unknown;
        }
        match self.find_record(query.effect_id, &query.idempotency_key) {
            Some(index) => ProviderStatus::Applied {
                receipt: self.records[index].receipt,
            },
            None => ProviderStatus::NotApplied,
        }
    }

    fn compensate(&mut self, request: &ProviderRequest, auth: &AuthProof) -> ProviderReply {
        self.compensation_calls += 1;
        self.last_auth_mac = Some(auth.mac);
        self.last_auth_credential = auth.credential_id;
        if !Self::auth_valid(self.expected_compensation_mac, auth) {
            return ProviderReply::AuthRejected;
        }
        self.authenticated_compensations += 1;
        let Some(index) = self.find_record(request.effect_id, &request.idempotency_key) else {
            return ProviderReply::Rejected;
        };
        if self.descriptor.dedup && self.records[index].compensated {
            self.duplicate_compensations += 1;
            return ProviderReply::Applied {
                receipt: self.records[index].compensation_receipt,
            };
        }
        let receipt = deterministic_receipt(
            b"auxos.effect.fixture.compensation.v1",
            request.effect_id,
            &request.idempotency_key,
        );
        self.records[index].compensated = true;
        self.records[index].compensation_receipt = receipt;
        self.compensation_applies += 1;
        if self.fail_next_compensation_reply {
            self.fail_next_compensation_reply = false;
            return ProviderReply::ReplyLost;
        }
        ProviderReply::Applied { receipt }
    }

    fn reconcile_compensation(&mut self, query: &ProviderQuery) -> ProviderStatus {
        if self.compensation_lookup_unknown {
            return ProviderStatus::Unknown;
        }
        match self.find_record(query.effect_id, &query.idempotency_key) {
            Some(index) if self.records[index].compensated => ProviderStatus::Applied {
                receipt: self.records[index].compensation_receipt,
            },
            _ => ProviderStatus::NotApplied,
        }
    }
}

fn fixture_identity(secret: &[u8]) -> (IdentityService, u32) {
    let mut identity = must_ok(IdentityService::new(fixture_entropy(), 1_000));
    must_ok(identity.enroll_user(PRINCIPAL, PASSWORD, &RECOVERY));
    let session = must_ok(identity.login(PRINCIPAL, PASSWORD));
    must_ok(identity.store_key(session, KEY_ID, secret));
    (identity, session)
}

fn setup_executor(secret: &[u8]) -> Executor {
    let (mut identity, session) = fixture_identity(secret);
    let credential =
        must_ok(identity.issue_credential(session, DEST_ID, EFFECT_CREDENTIAL_RIGHTS, 10_000));
    let binding = must_ok(CredentialBinding::new(
        session,
        PRINCIPAL,
        KEY_ID,
        credential,
        DEST_ID,
        EFFECT_CREDENTIAL_RIGHTS,
    ));
    must_ok(Executor::new(identity, binding))
}

fn fresh_journal() -> DurableJournal<SimDisk> {
    let mut disk = SimDisk::new(SCRATCH_SECTORS as usize);
    let _mount = must_ok(format_scratch(&mut disk));
    must_ok(DurableJournal::open(disk, &MASTER_KEY))
}

fn reopen_journal(journal: DurableJournal<SimDisk>) -> DurableJournal<SimDisk> {
    let device = journal.into_device();
    must_ok(DurableJournal::open(device, &MASTER_KEY))
}

fn make_authority(rights: u16, destinations: u8) -> Authority {
    must_ok(Authority::new(
        PRINCIPAL,
        rights,
        destinations,
        EFFECT_SPEND,
    ))
}

fn fixture_source(label: Label) -> SourceRef {
    must_ok(SourceRef::new(
        11,
        3,
        Sha256::digest(b"fixture source v3"),
        label,
    ))
}

fn fixture_artifact(label: Label) -> DerivedArtifact {
    must_ok(DerivedArtifact::derive(
        b"derived fixture payload",
        &[fixture_source(label)],
    ))
}

fn make_descriptor(
    class: DestinationClass,
    dedup: bool,
    supports_compensation: bool,
) -> ProviderDescriptor {
    ProviderDescriptor {
        id: PROVIDER_ID,
        destination: must_ok(Destination::new(DEST_ID, class)),
        dedup,
        supports_compensation,
    }
}

fn make_proposal(
    effect_id: u64,
    label: Label,
    class: DestinationClass,
    credential_id: u32,
    compensation: Compensation,
) -> EffectProposal {
    let destination = must_ok(Destination::new(DEST_ID, class));
    let terms = must_ok(ProposalTerms::new(
        credential_id,
        compensation,
        EFFECT_EXPIRES,
        EFFECT_SPEND,
    ));
    must_ok(EffectProposal::new(
        effect_id,
        PRINCIPAL,
        PROVIDER_ID,
        destination,
        fixture_artifact(label),
        terms,
    ))
}

fn trust_flow(version: u32) -> FlowPolicy {
    must_ok(FlowPolicy::new(version)).with_flow(Label::Internal, DestinationClass::TrustedService)
}

fn effect_context<'a>(
    policy: &'a FlowPolicy,
    authority: &'a Authority,
    source: &'a [SourceRef],
    now_tick: u64,
) -> DispatchContext<'a> {
    DispatchContext {
        policy,
        authority,
        current_sources: source,
        now_tick,
    }
}

fn disk_contains(disk: &SimDisk, needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    let mut flat = Vec::with_capacity(disk.sectors.len() * SECTOR_SIZE);
    for sector in &disk.sectors {
        flat.extend_from_slice(sector);
    }
    flat.windows(needle.len()).any(|window| window == needle)
}

fn run_lost_reply_dedup() -> bool {
    let mut journal = fresh_journal();
    let mut executor = setup_executor(TEST_SECRET);
    let credential = executor.credential_id();
    let source = fixture_source(Label::Internal);
    let current_sources = [source];
    let authority = make_authority(
        AUTH_EXECUTE | AUTH_RELEASE,
        DestinationClass::TrustedService.bit(),
    );
    let policy = trust_flow(1);
    let plan = must_ok(evaluate_policy(
        &make_proposal(
            1001,
            Label::Internal,
            DestinationClass::TrustedService,
            credential,
            Compensation::None,
        ),
        &authority,
        &policy,
        20,
    ));
    let approval = must_ok(Approval::for_plan(&plan, APPROVER, 15));
    let request = plan.request();
    let mut provider = FixtureProvider::new(make_descriptor(
        DestinationClass::TrustedService,
        true,
        false,
    ));
    provider.expect_proofs(&request, TEST_SECRET);
    provider.fail_next_delivery_reply = true;
    provider.delivery_lookup_unknown = true;
    let context = effect_context(&policy, &authority, &current_sources, 20);

    let outcome = must_ok(dispatch(
        &mut journal,
        &mut provider,
        &mut executor,
        &plan,
        &approval,
        &context,
    ));
    assert_eq!(
        outcome,
        DispatchOutcome::Unknown {
            effect_id: 1001,
            attempts: 1
        }
    );
    assert_eq!(provider.delivery_calls, 1);
    assert_eq!(provider.delivery_applies, 1);
    assert_eq!(provider.duplicate_deliveries, 0);
    assert_eq!(provider.authenticated_deliveries, 1);
    assert_eq!(
        provider.last_auth_mac,
        Some(auth_mac(TEST_SECRET, &request, AuthOperation::Deliver))
    );
    assert_eq!(provider.last_auth_credential, credential);
    assert_eq!(journal.record_count(), 2);
    assert_eq!(journal.records()[0].state, JournalState::Dispatching);
    assert_eq!(journal.records()[1].state, JournalState::Unknown);
    let unknown = journal.latest(1001);
    assert_eq!(
        unknown.map(|record| record.state),
        Some(JournalState::Unknown)
    );
    assert_eq!(
        unknown.map(|record| record.plan_digest),
        Some(plan.plan_digest())
    );
    assert_eq!(
        unknown.map(|record| record.approval_digest),
        Some(approval.digest())
    );

    // Simulated process restart replays the durable write-ahead journal.
    let mut journal = reopen_journal(journal);
    assert_eq!(journal.record_count(), 2);
    assert_eq!(
        journal.latest(1001).map(|record| record.state),
        Some(JournalState::Unknown)
    );
    let repeated = must_ok(dispatch(
        &mut journal,
        &mut provider,
        &mut executor,
        &plan,
        &approval,
        &context,
    ));
    assert_eq!(
        repeated,
        DispatchOutcome::Unknown {
            effect_id: 1001,
            attempts: 1
        }
    );
    assert_eq!(provider.delivery_calls, 1);

    // Dedup provider lookup is conditionally unknown, so reconciliation may
    // safely retry with the same idempotency key without a second side effect.
    let reconciled = must_ok(reconcile(&mut journal, &mut provider, &mut executor, 1001));
    let receipt = match reconciled {
        ReconcileOutcome::Applied { receipt } => receipt,
        _ => unreachable!(),
    };
    assert_ne!(receipt, 0);
    assert_eq!(provider.delivery_calls, 2);
    assert_eq!(provider.delivery_applies, 1);
    assert_eq!(provider.duplicate_deliveries, 1);
    assert_eq!(provider.authenticated_deliveries, 2);
    assert_eq!(
        journal.latest(1001).map(|record| record.state),
        Some(JournalState::Succeeded)
    );
    assert_eq!(journal.latest(1001).map(|record| record.attempt), Some(2));
    let repeated = must_ok(dispatch(
        &mut journal,
        &mut provider,
        &mut executor,
        &plan,
        &approval,
        &context,
    ));
    assert_eq!(repeated, DispatchOutcome::Applied { receipt });
    assert_eq!(provider.delivery_calls, 2);
    assert_eq!(provider.delivery_applies, 1);
    true
}

fn run_lost_reply_no_dedup() -> bool {
    let mut journal = fresh_journal();
    let mut executor = setup_executor(TEST_SECRET);
    let credential = executor.credential_id();
    let source = fixture_source(Label::Internal);
    let current_sources = [source];
    let authority = make_authority(
        AUTH_EXECUTE | AUTH_RELEASE,
        DestinationClass::TrustedService.bit(),
    );
    let policy = trust_flow(1);
    let plan = must_ok(evaluate_policy(
        &make_proposal(
            1002,
            Label::Internal,
            DestinationClass::TrustedService,
            credential,
            Compensation::None,
        ),
        &authority,
        &policy,
        20,
    ));
    let approval = must_ok(Approval::for_plan(&plan, APPROVER, 15));
    let request = plan.request();
    let mut provider = FixtureProvider::new(make_descriptor(
        DestinationClass::TrustedService,
        false,
        false,
    ));
    provider.expect_proofs(&request, TEST_SECRET);
    provider.fail_next_delivery_reply = true;
    provider.delivery_lookup_unknown = true;
    let context = effect_context(&policy, &authority, &current_sources, 20);

    let first = must_ok(dispatch(
        &mut journal,
        &mut provider,
        &mut executor,
        &plan,
        &approval,
        &context,
    ));
    assert_eq!(
        first,
        DispatchOutcome::Unknown {
            effect_id: 1002,
            attempts: 1
        }
    );
    assert_eq!(provider.delivery_calls, 1);
    assert_eq!(provider.delivery_applies, 1);

    let repeated = must_ok(dispatch(
        &mut journal,
        &mut provider,
        &mut executor,
        &plan,
        &approval,
        &context,
    ));
    assert_eq!(
        repeated,
        DispatchOutcome::Unknown {
            effect_id: 1002,
            attempts: 1
        }
    );
    assert_eq!(provider.delivery_calls, 1);
    assert_eq!(provider.delivery_applies, 1);

    let unknown = must_ok(reconcile(&mut journal, &mut provider, &mut executor, 1002));
    assert_eq!(unknown, ReconcileOutcome::Unknown);
    assert_eq!(provider.delivery_calls, 1);
    assert_eq!(provider.delivery_applies, 1);
    assert_eq!(journal.record_count(), 2);
    assert_eq!(
        journal.latest(1002).map(|record| record.state),
        Some(JournalState::Unknown)
    );

    provider.delivery_lookup_unknown = false;
    let resolved = must_ok(reconcile(&mut journal, &mut provider, &mut executor, 1002));
    let receipt = match resolved {
        ReconcileOutcome::Applied { receipt } => receipt,
        _ => unreachable!(),
    };
    assert_ne!(receipt, 0);
    assert_eq!(provider.delivery_calls, 1);
    assert_eq!(provider.delivery_applies, 1);
    assert_eq!(journal.record_count(), 3);
    assert_eq!(
        journal.latest(1002).map(|record| record.state),
        Some(JournalState::Succeeded)
    );
    assert_eq!(
        journal.latest(1002).map(|record| record.receipt_id),
        Some(receipt)
    );
    true
}

fn run_stale_approval_checks() -> bool {
    let mut journal = fresh_journal();
    let mut executor = setup_executor(TEST_SECRET);
    let credential = executor.credential_id();
    let source = fixture_source(Label::Internal);
    let current_sources = [source];
    let authority = make_authority(
        AUTH_EXECUTE | AUTH_RELEASE,
        DestinationClass::TrustedService.bit(),
    );
    let policy = trust_flow(1);
    let plan = must_ok(evaluate_policy(
        &make_proposal(
            1003,
            Label::Internal,
            DestinationClass::TrustedService,
            credential,
            Compensation::None,
        ),
        &authority,
        &policy,
        20,
    ));
    let approval = must_ok(Approval::for_plan(&plan, APPROVER, 15));
    let request = plan.request();
    let mut provider = FixtureProvider::new(make_descriptor(
        DestinationClass::TrustedService,
        false,
        false,
    ));
    provider.expect_proofs(&request, TEST_SECRET);

    let changed_source = must_ok(SourceRef::new(
        11,
        4,
        Sha256::digest(b"fixture source v4"),
        Label::Internal,
    ));
    let changed_sources = [changed_source];
    let changed_context = effect_context(&policy, &authority, &changed_sources, 20);
    assert_eq!(
        must_err(dispatch(
            &mut journal,
            &mut provider,
            &mut executor,
            &plan,
            &approval,
            &changed_context,
        )),
        EffectError::StaleApproval
    );

    let new_policy = trust_flow(2);
    let version_context = effect_context(&new_policy, &authority, &current_sources, 20);
    assert_eq!(
        must_err(dispatch(
            &mut journal,
            &mut provider,
            &mut executor,
            &plan,
            &approval,
            &version_context,
        )),
        EffectError::StaleApproval
    );

    let expired_context = effect_context(&policy, &authority, &current_sources, 100);
    assert_eq!(
        must_err(dispatch(
            &mut journal,
            &mut provider,
            &mut executor,
            &plan,
            &approval,
            &expired_context,
        )),
        EffectError::StaleApproval
    );

    let mut tampered = approval;
    tampered.plan_digest[0] ^= 1;
    let context = effect_context(&policy, &authority, &current_sources, 20);
    assert_eq!(
        must_err(dispatch(
            &mut journal,
            &mut provider,
            &mut executor,
            &plan,
            &tampered,
            &context,
        )),
        EffectError::StaleApproval
    );

    let mut changed_destination = approval;
    changed_destination.destination_id ^= 1;
    assert_eq!(
        must_err(dispatch(
            &mut journal,
            &mut provider,
            &mut executor,
            &plan,
            &changed_destination,
            &context,
        )),
        EffectError::StaleApproval
    );

    assert_eq!(journal.record_count(), 0);
    assert_eq!(provider.delivery_calls, 0);

    let applied = must_ok(dispatch(
        &mut journal,
        &mut provider,
        &mut executor,
        &plan,
        &approval,
        &context,
    ));
    match applied {
        DispatchOutcome::Applied { receipt } => assert_ne!(receipt, 0),
        _ => unreachable!(),
    }
    assert_eq!(journal.record_count(), 2);
    assert_eq!(provider.delivery_calls, 1);
    assert_eq!(provider.authenticated_deliveries, 1);
    true
}

fn run_flow_and_labels() -> bool {
    let executor = setup_executor(TEST_SECRET);
    let credential = executor.credential_id();
    let restricted = must_ok(SourceRef::new(
        1,
        5,
        Sha256::digest(b"restricted source"),
        Label::Restricted,
    ));
    let internal = must_ok(SourceRef::new(
        2,
        2,
        Sha256::digest(b"internal source"),
        Label::Internal,
    ));
    let content = b"derived restricted summary";
    let artifact = must_ok(DerivedArtifact::derive(content, &[restricted, internal]));
    assert_eq!(artifact.classification(), Label::Restricted);
    assert!(artifact.labels().contains(Label::Restricted));
    assert!(artifact.labels().contains(Label::Internal));
    assert!(!artifact.labels().contains(Label::Confidential));
    assert_eq!(artifact.digest(), Sha256::digest(content));
    assert_eq!(artifact.content_len(), content.len() as u16);
    assert_eq!(artifact.sources(), &[restricted, internal]);

    let permissive = must_ok(FlowPolicy::new(4))
        .with_flow(Label::Internal, DestinationClass::TrustedService)
        .with_flow(Label::Internal, DestinationClass::ExternalNetwork)
        .with_flow(Label::Restricted, DestinationClass::TrustedService)
        .with_flow(Label::Restricted, DestinationClass::ExternalNetwork);
    let all_rights = make_authority(AUTH_EXECUTE | AUTH_RELEASE | AUTH_NETWORK, ALL_DESTINATIONS);

    let external = must_ok(Destination::new(DEST_ID, DestinationClass::ExternalNetwork));
    let terms = must_ok(ProposalTerms::new(
        credential,
        Compensation::None,
        EFFECT_EXPIRES,
        EFFECT_SPEND,
    ));
    let restricted_external = must_ok(EffectProposal::new(
        2001,
        PRINCIPAL,
        PROVIDER_ID,
        external,
        artifact,
        terms,
    ));
    assert_eq!(
        must_err(evaluate_policy(
            &restricted_external,
            &all_rights,
            &permissive,
            20
        )),
        EffectError::RestrictedReleaseBlocked
    );

    let trusted = must_ok(Destination::new(DEST_ID, DestinationClass::TrustedService));
    let restricted_trusted = must_ok(EffectProposal::new(
        2002,
        PRINCIPAL,
        PROVIDER_ID,
        trusted,
        artifact,
        terms,
    ));
    assert!(evaluate_policy(&restricted_trusted, &all_rights, &permissive, 20).is_ok());

    let internal_artifact = fixture_artifact(Label::Internal);
    let internal_external = must_ok(EffectProposal::new(
        2003,
        PRINCIPAL,
        PROVIDER_ID,
        external,
        internal_artifact,
        terms,
    ));
    let restrictive =
        must_ok(FlowPolicy::new(5)).with_flow(Label::Internal, DestinationClass::TrustedService);
    assert_eq!(
        must_err(evaluate_policy(
            &internal_external,
            &all_rights,
            &restrictive,
            20
        )),
        EffectError::FlowDenied
    );
    let explicit_network_flow =
        restrictive.with_flow(Label::Internal, DestinationClass::ExternalNetwork);
    assert!(evaluate_policy(&internal_external, &all_rights, &explicit_network_flow, 20).is_ok());
    let no_network_right = make_authority(AUTH_EXECUTE | AUTH_RELEASE, ALL_DESTINATIONS);
    assert_eq!(
        must_err(evaluate_policy(
            &internal_external,
            &no_network_right,
            &explicit_network_flow,
            20
        )),
        EffectError::NetworkRequired
    );
    assert_ne!(credential, 0);
    true
}

fn run_credential_confinement() -> bool {
    let mut journal = fresh_journal();
    let mut executor = setup_executor(TEST_SECRET);
    let credential = executor.credential_id();
    let source = fixture_source(Label::Internal);
    let current_sources = [source];
    let authority = make_authority(
        AUTH_EXECUTE | AUTH_RELEASE,
        DestinationClass::TrustedService.bit(),
    );
    let policy = trust_flow(1);
    let plan = must_ok(evaluate_policy(
        &make_proposal(
            3001,
            Label::Internal,
            DestinationClass::TrustedService,
            credential,
            Compensation::None,
        ),
        &authority,
        &policy,
        20,
    ));
    let approval = must_ok(Approval::for_plan(&plan, APPROVER, 15));
    let request = plan.request();
    let expected = auth_mac(TEST_SECRET, &request, AuthOperation::Deliver);
    let mut provider = FixtureProvider::new(make_descriptor(
        DestinationClass::TrustedService,
        false,
        false,
    ));
    provider.expect_proofs(&request, TEST_SECRET);
    let context = effect_context(&policy, &authority, &current_sources, 20);
    let applied = must_ok(dispatch(
        &mut journal,
        &mut provider,
        &mut executor,
        &plan,
        &approval,
        &context,
    ));
    match applied {
        DispatchOutcome::Applied { receipt } => assert_ne!(receipt, 0),
        _ => unreachable!(),
    }
    assert_eq!(provider.delivery_calls, 1);
    assert_eq!(provider.authenticated_deliveries, 1);
    assert_eq!(provider.last_auth_mac, Some(expected));
    assert_eq!(provider.last_auth_credential, credential);

    let secret_text = match core::str::from_utf8(TEST_SECRET) {
        Ok(text) => text,
        Err(_) => unreachable!(),
    };
    assert!(!format!("{plan:?}").contains(secret_text));
    assert!(!format!("{:?}", plan.request()).contains(secret_text));
    assert!(!format!("{approval:?}").contains(secret_text));
    assert!(!format!("{:?}", journal.records()).contains(secret_text));
    assert!(!format!("{executor:?}").contains(secret_text));

    let records_before = journal.record_count();
    let calls_before = provider.delivery_calls;
    let wrong_credential = must_ok(evaluate_policy(
        &make_proposal(
            3002,
            Label::Internal,
            DestinationClass::TrustedService,
            credential + 1,
            Compensation::None,
        ),
        &authority,
        &policy,
        20,
    ));
    let wrong_approval = must_ok(Approval::for_plan(&wrong_credential, APPROVER, 15));
    assert_eq!(
        must_err(dispatch(
            &mut journal,
            &mut provider,
            &mut executor,
            &wrong_credential,
            &wrong_approval,
            &context,
        )),
        EffectError::CredentialDenied
    );
    assert_eq!(journal.record_count(), records_before);
    assert_eq!(provider.delivery_calls, calls_before);

    must_ok(executor.revoke_credential());
    let revoked_plan = must_ok(evaluate_policy(
        &make_proposal(
            3003,
            Label::Internal,
            DestinationClass::TrustedService,
            credential,
            Compensation::None,
        ),
        &authority,
        &policy,
        20,
    ));
    let revoked_approval = must_ok(Approval::for_plan(&revoked_plan, APPROVER, 15));
    assert_eq!(
        must_err(dispatch(
            &mut journal,
            &mut provider,
            &mut executor,
            &revoked_plan,
            &revoked_approval,
            &context,
        )),
        EffectError::CredentialDenied
    );
    assert_eq!(journal.record_count(), records_before);
    assert_eq!(provider.delivery_calls, calls_before);

    let disk = journal.into_device();
    assert!(!disk_contains(&disk, TEST_SECRET));
    true
}

fn run_compensation_unknown() -> bool {
    let mut journal = fresh_journal();
    let mut executor = setup_executor(TEST_SECRET);
    let credential = executor.credential_id();
    let source = fixture_source(Label::Internal);
    let current_sources = [source];
    let authority = make_authority(
        AUTH_EXECUTE | AUTH_RELEASE | AUTH_COMPENSATE,
        DestinationClass::TrustedService.bit(),
    );
    let policy = trust_flow(1);
    let plan = must_ok(evaluate_policy(
        &make_proposal(
            4001,
            Label::Internal,
            DestinationClass::TrustedService,
            credential,
            Compensation::RetractDelivered,
        ),
        &authority,
        &policy,
        20,
    ));
    let approval = must_ok(Approval::for_plan(&plan, APPROVER, 15));
    let request = plan.request();
    let mut provider = FixtureProvider::new(make_descriptor(
        DestinationClass::TrustedService,
        true,
        true,
    ));
    provider.expect_proofs(&request, TEST_SECRET);
    let context = effect_context(&policy, &authority, &current_sources, 20);
    let applied = must_ok(dispatch(
        &mut journal,
        &mut provider,
        &mut executor,
        &plan,
        &approval,
        &context,
    ));
    match applied {
        DispatchOutcome::Applied { receipt } => assert_ne!(receipt, 0),
        _ => unreachable!(),
    }
    assert_eq!(
        journal.latest(4001).map(|record| record.state),
        Some(JournalState::Succeeded)
    );
    provider.fail_next_compensation_reply = true;
    provider.compensation_lookup_unknown = true;

    let outcome = must_ok(compensate(
        &mut journal,
        &mut provider,
        &mut executor,
        &plan,
        &approval,
        &context,
    ));
    assert_eq!(outcome, CompensationOutcome::Unknown { effect_id: 4001 });
    assert_eq!(provider.compensation_calls, 1);
    assert_eq!(provider.compensation_applies, 1);
    assert_eq!(provider.duplicate_compensations, 0);
    assert_eq!(provider.authenticated_compensations, 1);
    assert_eq!(
        provider.last_auth_mac,
        Some(auth_mac(TEST_SECRET, &request, AuthOperation::Compensate))
    );
    assert_eq!(journal.record_count(), 4);
    assert_eq!(
        journal.latest(4001).map(|record| record.state),
        Some(JournalState::CompensationUnknown)
    );

    let repeated = must_ok(compensate(
        &mut journal,
        &mut provider,
        &mut executor,
        &plan,
        &approval,
        &context,
    ));
    assert_eq!(repeated, CompensationOutcome::Unknown { effect_id: 4001 });
    assert_eq!(provider.compensation_calls, 1);
    assert_eq!(journal.record_count(), 4);

    let conditional = must_ok(reconcile_compensation(&mut journal, &mut provider, 4001));
    assert_eq!(conditional, ReconcileOutcome::Unknown);
    assert_eq!(provider.compensation_calls, 1);
    assert_eq!(journal.record_count(), 4);

    provider.compensation_lookup_unknown = false;
    let resolved = must_ok(reconcile_compensation(&mut journal, &mut provider, 4001));
    let receipt = match resolved {
        ReconcileOutcome::Applied { receipt } => receipt,
        _ => unreachable!(),
    };
    assert_ne!(receipt, 0);
    assert_eq!(provider.compensation_calls, 1);
    assert_eq!(provider.compensation_applies, 1);
    assert_eq!(journal.record_count(), 5);
    assert_eq!(
        journal.latest(4001).map(|record| record.state),
        Some(JournalState::Compensated)
    );
    assert_eq!(
        journal.latest(4001).map(|record| record.receipt_id),
        Some(receipt)
    );

    let already = must_ok(compensate(
        &mut journal,
        &mut provider,
        &mut executor,
        &plan,
        &approval,
        &context,
    ));
    assert_eq!(already, CompensationOutcome::Compensated { receipt });
    assert_eq!(provider.compensation_calls, 1);

    let reopened = reopen_journal(journal);
    assert_eq!(reopened.record_count(), 5);
    assert_eq!(
        reopened.latest(4001).map(|record| record.state),
        Some(JournalState::Compensated)
    );
    assert_eq!(
        reopened.latest(4001).map(|record| record.receipt_id),
        Some(receipt)
    );
    true
}

#[test]
fn policy_negative_cases_fail_closed() {
    let executor = setup_executor(TEST_SECRET);
    let credential = executor.credential_id();
    let proposal = make_proposal(
        5001,
        Label::Internal,
        DestinationClass::TrustedService,
        credential,
        Compensation::RetractDelivered,
    );
    let policy = trust_flow(1);
    let full = make_authority(
        AUTH_EXECUTE | AUTH_RELEASE | AUTH_COMPENSATE,
        DestinationClass::TrustedService.bit(),
    );

    assert_eq!(
        must_err(Approval::for_plan(
            &must_ok(evaluate_policy(&proposal, &full, &policy, 20)),
            0,
            15
        )),
        EffectError::InvalidApproval
    );

    let expired_proposal = make_proposal(
        5002,
        Label::Internal,
        DestinationClass::TrustedService,
        credential,
        Compensation::None,
    );
    assert_eq!(
        must_err(evaluate_policy(&expired_proposal, &full, &policy, 100)),
        EffectError::ProposalExpired
    );

    let wrong_principal = must_ok(Authority::new(99, AUTH_EXECUTE, ALL_DESTINATIONS, 100));
    assert_eq!(
        must_err(evaluate_policy(
            &expired_proposal,
            &wrong_principal,
            &policy,
            20
        )),
        EffectError::UnauthorizedPrincipal
    );

    let no_execute = make_authority(AUTH_RELEASE, DestinationClass::TrustedService.bit());
    assert_eq!(
        must_err(evaluate_policy(&expired_proposal, &no_execute, &policy, 20)),
        EffectError::MissingAuthority
    );

    let no_release = make_authority(AUTH_EXECUTE, DestinationClass::TrustedService.bit());
    assert_eq!(
        must_err(evaluate_policy(&expired_proposal, &no_release, &policy, 20)),
        EffectError::ReleaseNotAuthorized
    );

    let no_destination = make_authority(
        AUTH_EXECUTE | AUTH_RELEASE | AUTH_COMPENSATE,
        DestinationClass::LocalVault.bit(),
    );
    assert_eq!(
        must_err(evaluate_policy(
            &expired_proposal,
            &no_destination,
            &policy,
            20
        )),
        EffectError::DestinationNotAuthorized
    );

    let no_compensation = make_authority(
        AUTH_EXECUTE | AUTH_RELEASE,
        DestinationClass::TrustedService.bit(),
    );
    assert_eq!(
        must_err(evaluate_policy(&proposal, &no_compensation, &policy, 20)),
        EffectError::CompensationNotAuthorized
    );

    let low_spend = must_ok(Authority::new(
        PRINCIPAL,
        AUTH_EXECUTE | AUTH_RELEASE | AUTH_COMPENSATE,
        DestinationClass::TrustedService.bit(),
        EFFECT_SPEND - 1,
    ));
    assert_eq!(
        must_err(evaluate_policy(&proposal, &low_spend, &policy, 20)),
        EffectError::SpendLimitExceeded
    );

    let empty_flow = must_ok(FlowPolicy::new(1));
    assert_eq!(
        must_err(evaluate_policy(&proposal, &full, &empty_flow, 20)),
        EffectError::FlowDenied
    );
    let no_comp_proposal = make_proposal(
        5003,
        Label::Internal,
        DestinationClass::TrustedService,
        credential,
        Compensation::None,
    );
    assert_eq!(
        must_err(evaluate_policy(&no_comp_proposal, &full, &empty_flow, 20)),
        EffectError::FlowDenied
    );
}

#[test]
fn compensation_requires_declaration_and_provider_support() {
    let mut journal = fresh_journal();
    let mut executor = setup_executor(TEST_SECRET);
    let credential = executor.credential_id();
    let source = fixture_source(Label::Internal);
    let current_sources = [source];
    let authority = make_authority(
        AUTH_EXECUTE | AUTH_RELEASE | AUTH_COMPENSATE,
        DestinationClass::TrustedService.bit(),
    );
    let policy = trust_flow(1);

    let undeclared = must_ok(evaluate_policy(
        &make_proposal(
            5101,
            Label::Internal,
            DestinationClass::TrustedService,
            credential,
            Compensation::None,
        ),
        &authority,
        &policy,
        20,
    ));
    let undeclared_approval = must_ok(Approval::for_plan(&undeclared, APPROVER, 15));
    let mut provider = FixtureProvider::new(make_descriptor(
        DestinationClass::TrustedService,
        false,
        true,
    ));
    provider.expect_proofs(&undeclared.request(), TEST_SECRET);
    let context = effect_context(&policy, &authority, &current_sources, 20);
    match must_ok(dispatch(
        &mut journal,
        &mut provider,
        &mut executor,
        &undeclared,
        &undeclared_approval,
        &context,
    )) {
        DispatchOutcome::Applied { receipt } => assert_ne!(receipt, 0),
        _ => unreachable!(),
    }
    assert_eq!(
        must_err(compensate(
            &mut journal,
            &mut provider,
            &mut executor,
            &undeclared,
            &undeclared_approval,
            &context,
        )),
        EffectError::NoCompensationDeclared
    );
    assert_eq!(provider.compensation_calls, 0);

    let declared = must_ok(evaluate_policy(
        &make_proposal(
            5102,
            Label::Internal,
            DestinationClass::TrustedService,
            credential,
            Compensation::RetractDelivered,
        ),
        &authority,
        &policy,
        20,
    ));
    let declared_approval = must_ok(Approval::for_plan(&declared, APPROVER, 15));
    let mut no_compensation_provider = FixtureProvider::new(make_descriptor(
        DestinationClass::TrustedService,
        false,
        false,
    ));
    assert_eq!(
        must_err(compensate(
            &mut journal,
            &mut no_compensation_provider,
            &mut executor,
            &declared,
            &declared_approval,
            &context,
        )),
        EffectError::CompensationUnsupported
    );

    let mut mismatched_provider = FixtureProvider::new(ProviderDescriptor {
        id: PROVIDER_ID + 1,
        destination: must_ok(Destination::new(DEST_ID, DestinationClass::TrustedService)),
        dedup: false,
        supports_compensation: true,
    });
    assert_eq!(
        must_err(dispatch(
            &mut journal,
            &mut mismatched_provider,
            &mut executor,
            &declared,
            &declared_approval,
            &context,
        )),
        EffectError::ProviderMismatch
    );
}

#[test]
fn executor_requires_full_rights_and_valid_binding() {
    let (mut identity, session) = fixture_identity(TEST_SECRET);
    let sign_only = must_ok(identity.issue_credential(session, DEST_ID, CRED_SIGN, 10_000));
    let binding = must_ok(CredentialBinding::new(
        session, PRINCIPAL, KEY_ID, sign_only, DEST_ID, CRED_SIGN,
    ));
    assert_eq!(
        must_err(Executor::new(identity, binding)),
        EffectError::CredentialDenied
    );

    let (mut identity, session) = fixture_identity(TEST_SECRET);
    let sign_only = must_ok(identity.issue_credential(session, DEST_ID, CRED_SIGN, 10_000));
    let binding = must_ok(CredentialBinding::new(
        session,
        PRINCIPAL,
        KEY_ID,
        sign_only,
        DEST_ID,
        EFFECT_CREDENTIAL_RIGHTS,
    ));
    assert_eq!(
        must_err(Executor::new(identity, binding)),
        EffectError::CredentialDenied
    );

    let (mut identity, session) = fixture_identity(TEST_SECRET);
    let credential =
        must_ok(identity.issue_credential(session, DEST_ID, EFFECT_CREDENTIAL_RIGHTS, 10_000));
    let binding = CredentialBinding {
        session_id: session,
        principal: PRINCIPAL,
        key_id: 0,
        credential_id: credential,
        scope: DEST_ID,
        rights: EFFECT_CREDENTIAL_RIGHTS,
    };
    assert_eq!(
        must_err(Executor::new(identity, binding)),
        EffectError::CredentialDenied
    );

    let (mut identity, session) = fixture_identity(TEST_SECRET);
    let credential =
        must_ok(identity.issue_credential(session, DEST_ID, CRED_WRITE | CRED_SIGN, 10_000));
    let binding = must_ok(CredentialBinding::new(
        session,
        PRINCIPAL,
        KEY_ID,
        credential,
        DEST_ID,
        EFFECT_CREDENTIAL_RIGHTS,
    ));
    assert!(Executor::new(identity, binding).is_ok());
}

#[test]
fn journal_rejects_effect_id_reuse_for_different_plan() {
    let mut journal = fresh_journal();
    let mut executor = setup_executor(TEST_SECRET);
    let credential = executor.credential_id();
    let source = fixture_source(Label::Internal);
    let current_sources = [source];
    let authority = make_authority(
        AUTH_EXECUTE | AUTH_RELEASE | AUTH_COMPENSATE,
        DestinationClass::TrustedService.bit(),
    );
    let policy = trust_flow(1);
    let context = effect_context(&policy, &authority, &current_sources, 20);
    let destination = must_ok(Destination::new(DEST_ID, DestinationClass::TrustedService));
    let artifact = fixture_artifact(Label::Internal);

    let plan_a = must_ok(evaluate_policy(
        &make_proposal(
            6001,
            Label::Internal,
            DestinationClass::TrustedService,
            credential,
            Compensation::RetractDelivered,
        ),
        &authority,
        &policy,
        20,
    ));
    let approval_a = must_ok(Approval::for_plan(&plan_a, APPROVER, 15));
    let mut provider = FixtureProvider::new(make_descriptor(
        DestinationClass::TrustedService,
        false,
        true,
    ));
    provider.expect_proofs(&plan_a.request(), TEST_SECRET);
    assert!(matches!(
        must_ok(dispatch(
            &mut journal,
            &mut provider,
            &mut executor,
            &plan_a,
            &approval_a,
            &context,
        )),
        DispatchOutcome::Applied { .. }
    ));
    let records_before = journal.record_count();
    let calls_before = provider.delivery_calls;

    let terms_b = must_ok(ProposalTerms::new(
        credential,
        Compensation::RetractDelivered,
        EFFECT_EXPIRES,
        EFFECT_SPEND - 1,
    ));
    let proposal_b = must_ok(EffectProposal::new(
        6001,
        PRINCIPAL,
        PROVIDER_ID,
        destination,
        artifact,
        terms_b,
    ));
    let plan_b = must_ok(evaluate_policy(&proposal_b, &authority, &policy, 20));
    let approval_b = must_ok(Approval::for_plan(&plan_b, APPROVER, 15));
    assert_ne!(plan_a.plan_digest(), plan_b.plan_digest());
    assert_eq!(
        must_err(dispatch(
            &mut journal,
            &mut provider,
            &mut executor,
            &plan_b,
            &approval_b,
            &context,
        )),
        EffectError::EffectStateConflict
    );
    assert_eq!(journal.record_count(), records_before);
    assert_eq!(provider.delivery_calls, calls_before);

    let plan_c = must_ok(evaluate_policy(
        &make_proposal(
            6002,
            Label::Internal,
            DestinationClass::TrustedService,
            credential,
            Compensation::RetractDelivered,
        ),
        &authority,
        &policy,
        20,
    ));
    let approval_c = must_ok(Approval::for_plan(&plan_c, APPROVER, 15));
    let request_c = plan_c.request();
    provider.expect_proofs(&request_c, TEST_SECRET);
    assert!(matches!(
        must_ok(dispatch(
            &mut journal,
            &mut provider,
            &mut executor,
            &plan_c,
            &approval_c,
            &context,
        )),
        DispatchOutcome::Applied { .. }
    ));
    let records_before_compensation = journal.record_count();
    let compensation_calls_before = provider.compensation_calls;

    let terms_d = must_ok(ProposalTerms::new(
        credential,
        Compensation::RetractDelivered,
        EFFECT_EXPIRES,
        EFFECT_SPEND - 1,
    ));
    let proposal_d = must_ok(EffectProposal::new(
        6002,
        PRINCIPAL,
        PROVIDER_ID,
        destination,
        artifact,
        terms_d,
    ));
    let plan_d = must_ok(evaluate_policy(&proposal_d, &authority, &policy, 20));
    let approval_d = must_ok(Approval::for_plan(&plan_d, APPROVER, 15));
    assert_eq!(
        must_err(compensate(
            &mut journal,
            &mut provider,
            &mut executor,
            &plan_d,
            &approval_d,
            &context,
        )),
        EffectError::EffectStateConflict
    );
    assert_eq!(journal.record_count(), records_before_compensation);
    assert_eq!(provider.compensation_calls, compensation_calls_before);
    assert_eq!(
        journal.latest(6002).map(|record| record.state),
        Some(JournalState::Succeeded)
    );
}

#[test]
fn reconcile_retry_rejection_is_recorded_durably() {
    let mut journal = fresh_journal();
    let mut executor = setup_executor(TEST_SECRET);
    let credential = executor.credential_id();
    let source = fixture_source(Label::Internal);
    let current_sources = [source];
    let authority = make_authority(
        AUTH_EXECUTE | AUTH_RELEASE,
        DestinationClass::TrustedService.bit(),
    );
    let policy = trust_flow(1);
    let plan = must_ok(evaluate_policy(
        &make_proposal(
            6101,
            Label::Internal,
            DestinationClass::TrustedService,
            credential,
            Compensation::None,
        ),
        &authority,
        &policy,
        20,
    ));
    let approval = must_ok(Approval::for_plan(&plan, APPROVER, 15));
    let request = plan.request();
    let mut provider = FixtureProvider::new(make_descriptor(
        DestinationClass::TrustedService,
        true,
        false,
    ));
    provider.expect_proofs(&request, TEST_SECRET);
    provider.fail_next_delivery_reply = true;
    provider.delivery_lookup_unknown = true;
    let context = effect_context(&policy, &authority, &current_sources, 20);
    assert_eq!(
        must_ok(dispatch(
            &mut journal,
            &mut provider,
            &mut executor,
            &plan,
            &approval,
            &context,
        )),
        DispatchOutcome::Unknown {
            effect_id: 6101,
            attempts: 1
        }
    );
    assert_eq!(journal.record_count(), 2);
    provider.reject_next_delivery = true;
    assert_eq!(
        must_err(reconcile(&mut journal, &mut provider, &mut executor, 6101)),
        EffectError::ProviderRejected
    );
    assert_eq!(provider.delivery_calls, 2);
    assert_eq!(journal.record_count(), 3);
    assert_eq!(
        journal.latest(6101).map(|record| record.state),
        Some(JournalState::Failed)
    );
    assert_eq!(journal.latest(6101).map(|record| record.attempt), Some(2));
}

#[test]
fn effect_drill_lost_reply_flows_credentials_and_compensation() {
    let dedup_ok = run_lost_reply_dedup();
    let no_dedup_ok = run_lost_reply_no_dedup();
    let stale_ok = run_stale_approval_checks();
    let flow_ok = run_flow_and_labels();
    let credential_ok = run_credential_confinement();
    let compensation_ok = run_compensation_unknown();
    assert!(dedup_ok && no_dedup_ok && stale_ok && flow_ok && credential_ok && compensation_ok);
    println!(
        "EFFECT_DRILL status=pass lost_reply_dedup_applied=1 dedup_duplicate_suppressed=1 \
         no_dedup_no_resend=1 no_dedup_explicit_unknown=1 no_dedup_reconciled=1 \
         durable_restart_replayed=1 stale_source=1 stale_policy=1 stale_expiry=1 \
         stale_tampered_approval=1 labels_propagated=1 restricted_release_blocked=1 \
         flow_enforced=1 credential_proof_verified=1 credential_confined=1 \
         credential_wrong_denied=1 credential_revoked_denied=1 \
         compensation_unknown=1 compensation_conditional_unknown=1 compensation_reconciled=1"
    );
}
