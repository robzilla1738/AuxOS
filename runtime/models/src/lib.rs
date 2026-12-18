//! AuxOS Release 2 signed local CPU model service (`LOCAL`).
//!
//! Loads a signed manifest over quantized CPU model weights, tokenizer, runtime, license, fixed
//! evaluation set, and fixed evaluation results; verifies identities/hashes/signature and
//! evaluation results; streams deterministic tokens with cooperative cancellation; scopes
//! rebuildable caches by privacy domain; charges pinned/cache/CPU resources through the
//! `services/accounting` ledger with protected recovery reserve; builds offline reports from
//! explicitly granted `services/memory` sources only; and keeps manual tools operational after
//! failed loads or cancellations.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

use auxos_accounting_service::{Amounts, BudgetError, Ledger, Reconciliation, Resource};
use auxos_boot_handoff::sha256::Sha256;
use auxos_identity_service::crypto::hmac_sha256;
use auxos_memory_service::{FactId, MemoryService, WorkspaceId};

pub const MAX_VOCAB: usize = 16;
pub const MAX_TOKEN_BYTES: usize = 16;
pub const MAX_EVAL_CASES: usize = 8;
pub const MAX_EVAL_PROMPT_BYTES: usize = 64;
pub const MAX_OUTPUT_TOKENS: usize = 16;
pub const MAX_SOURCES: usize = 8;
pub const MAX_CACHE_ENTRIES: usize = 8;
pub const MAX_REPORT_BYTES: usize = 512;
pub const MAX_ID_BYTES: usize = 64;
pub const CACHE_ENTRY_BYTES: u64 = 32;
pub const GENERATION_CPU_RESERVATION: u64 = MAX_OUTPUT_TOKENS as u64;
pub const RUNTIME_ID: &str = "auxos-local-cpu-runtime-v1";
const RUNTIME_IDENTITY: &[u8] = b"auxos-local-cpu-runtime-v1\0";

const BOS_TOKEN: usize = 0;
const SOURCES_TOKEN: usize = 6;
const FEATURE_START: usize = 7;
const FEATURE_END: usize = 10;
const NONE_TOKEN: usize = 14;
const EOS_TOKEN: usize = 15;

const TOKENIZER_MAGIC: &[u8; 8] = b"AUXTOK01";
const WEIGHTS_MAGIC: &[u8; 8] = b"AUXMOD01";
const EVAL_SET_MAGIC: &[u8; 8] = b"AUXEVAL1";
const EVAL_RESULTS_MAGIC: &[u8; 8] = b"AUXRES01";

/// Structured local-model failures; failed operations leave service/budget state consistent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalModelError {
    InvalidManifest,
    SignatureInvalid,
    RuntimeIdentityMismatch,
    ArtifactHashMismatch(&'static str),
    InvalidWeights,
    InvalidTokenizer,
    InvalidEvaluationSet,
    EvaluationMismatch,
    EvaluationResultsMismatch,
    ModelNotLoaded,
    ModelAlreadyLoaded,
    SourceUnavailable,
    InvalidSourceGrant,
    BudgetExceeded,
    Cancelled,
    BufferTooSmall,
    LedgerInconsistent,
}

impl fmt::Display for LocalModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ArtifactHashMismatch(name) => write!(f, "artifact_hash_mismatch:{name}"),
            other => f.write_str(match other {
                Self::InvalidManifest => "invalid_manifest",
                Self::SignatureInvalid => "signature_invalid",
                Self::RuntimeIdentityMismatch => "runtime_identity_mismatch",
                Self::InvalidWeights => "invalid_weights",
                Self::InvalidTokenizer => "invalid_tokenizer",
                Self::InvalidEvaluationSet => "invalid_evaluation_set",
                Self::EvaluationMismatch => "evaluation_mismatch",
                Self::EvaluationResultsMismatch => "evaluation_results_mismatch",
                Self::ModelNotLoaded => "model_not_loaded",
                Self::ModelAlreadyLoaded => "model_already_loaded",
                Self::SourceUnavailable => "source_unavailable",
                Self::InvalidSourceGrant => "invalid_source_grant",
                Self::BudgetExceeded => "budget_exceeded",
                Self::Cancelled => "cancelled",
                Self::BufferTooSmall => "buffer_too_small",
                Self::LedgerInconsistent => "ledger_inconsistent",
                Self::ArtifactHashMismatch(_) => "artifact_hash_mismatch",
            }),
        }
    }
}

impl From<BudgetError> for LocalModelError {
    fn from(_: BudgetError) -> Self {
        Self::BudgetExceeded
    }
}

/// Bounded UTF-8 identity string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityText {
    bytes: [u8; MAX_ID_BYTES],
    len: u8,
}

impl IdentityText {
    fn from_bytes(bytes: &[u8]) -> Result<Self, LocalModelError> {
        if bytes.is_empty() || bytes.len() > MAX_ID_BYTES {
            return Err(LocalModelError::InvalidManifest);
        }
        for byte in bytes {
            if !(0x21..=0x7e).contains(byte) {
                return Err(LocalModelError::InvalidManifest);
            }
        }
        let mut out = [0u8; MAX_ID_BYTES];
        out[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            bytes: out,
            len: bytes.len() as u8,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedManifest {
    model_id: IdentityText,
    tokenizer_id: IdentityText,
    runtime_id: IdentityText,
    license_id: IdentityText,
    evaluation_set_id: IdentityText,
    weights_sha256: [u8; 32],
    tokenizer_sha256: [u8; 32],
    runtime_sha256: [u8; 32],
    license_sha256: [u8; 32],
    evaluation_set_sha256: [u8; 32],
    evaluation_results_sha256: [u8; 32],
}

/// Public model/tokenizer/runtime/license/evaluation identity view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelIdentity {
    pub model_id: IdentityText,
    pub tokenizer_id: IdentityText,
    pub runtime_id: IdentityText,
    pub license_id: IdentityText,
    pub evaluation_set_id: IdentityText,
    pub weights_sha256: [u8; 32],
    pub tokenizer_sha256: [u8; 32],
    pub runtime_sha256: [u8; 32],
    pub license_sha256: [u8; 32],
    pub evaluation_set_sha256: [u8; 32],
    pub evaluation_results_sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Weights {
    vocab_count: usize,
    matrix: [[i16; MAX_VOCAB]; MAX_VOCAB],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Tokenizer {
    count: usize,
    lengths: [u8; MAX_VOCAB],
    tokens: [[u8; MAX_TOKEN_BYTES]; MAX_VOCAB],
}

impl Tokenizer {
    fn token(&self, index: usize) -> &[u8] {
        if index >= self.count {
            return b"";
        }
        &self.tokens[index][..usize::from(self.lengths[index])]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EvalCase {
    prompt_len: u8,
    prompt: [u8; MAX_EVAL_PROMPT_BYTES],
    expected_len: u8,
    expected: [u8; MAX_OUTPUT_TOKENS],
}

impl EvalCase {
    const fn empty() -> Self {
        Self {
            prompt_len: 0,
            prompt: [0u8; MAX_EVAL_PROMPT_BYTES],
            expected_len: 0,
            expected: [0u8; MAX_OUTPUT_TOKENS],
        }
    }

    fn prompt(&self) -> &[u8] {
        &self.prompt[..usize::from(self.prompt_len)]
    }

    fn expected(&self) -> &[u8] {
        &self.expected[..usize::from(self.expected_len)]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EvalSet {
    count: usize,
    cases: [EvalCase; MAX_EVAL_CASES],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LoadedModel {
    manifest: ParsedManifest,
    weights: Weights,
    tokenizer: Tokenizer,
    eval_set: EvalSet,
    pinned_bytes: u64,
}

impl LoadedModel {
    fn identity(&self) -> ModelIdentity {
        let manifest = self.manifest;
        ModelIdentity {
            model_id: manifest.model_id,
            tokenizer_id: manifest.tokenizer_id,
            runtime_id: manifest.runtime_id,
            license_id: manifest.license_id,
            evaluation_set_id: manifest.evaluation_set_id,
            weights_sha256: manifest.weights_sha256,
            tokenizer_sha256: manifest.tokenizer_sha256,
            runtime_sha256: manifest.runtime_sha256,
            license_sha256: manifest.license_sha256,
            evaluation_set_sha256: manifest.evaluation_set_sha256,
            evaluation_results_sha256: manifest.evaluation_results_sha256,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DomainCacheEntry {
    used: bool,
    domain: u16,
    input_digest: [u8; 32],
    token_len: u8,
    tokens: [u8; MAX_OUTPUT_TOKENS],
    ledger_cache_id: u64,
}

impl DomainCacheEntry {
    const fn empty() -> Self {
        Self {
            used: false,
            domain: 0,
            input_digest: [0u8; 32],
            token_len: 0,
            tokens: [0u8; MAX_OUTPUT_TOKENS],
            ledger_cache_id: 0,
        }
    }
}

/// Explicit grant over memory fact IDs within one workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceGrant {
    workspace: WorkspaceId,
    fact_ids: [FactId; MAX_SOURCES],
    count: u8,
}

impl SourceGrant {
    pub fn new(workspace: WorkspaceId) -> Result<Self, LocalModelError> {
        if workspace == 0 {
            return Err(LocalModelError::InvalidSourceGrant);
        }
        Ok(Self {
            workspace,
            fact_ids: [0; MAX_SOURCES],
            count: 0,
        })
    }

    pub fn allow(&mut self, fact_id: FactId) -> Result<(), LocalModelError> {
        if fact_id == 0 {
            return Err(LocalModelError::InvalidSourceGrant);
        }
        let count = usize::from(self.count);
        let mut index = 0usize;
        while index < count {
            if self.fact_ids[index] == fact_id {
                return Ok(());
            }
            index += 1;
        }
        if count >= MAX_SOURCES {
            return Err(LocalModelError::InvalidSourceGrant);
        }
        self.fact_ids[count] = fact_id;
        self.count += 1;
        Ok(())
    }

    pub const fn workspace(&self) -> WorkspaceId {
        self.workspace
    }

    pub fn fact_ids(&self) -> &[FactId] {
        &self.fact_ids[..usize::from(self.count)]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CollectedSources {
    count: usize,
    ids: [FactId; MAX_SOURCES],
    value_digests: [[u8; 32]; MAX_SOURCES],
    input_digest: [u8; 32],
    feature_counts: [u16; MAX_VOCAB],
}

/// One streamed model token event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenEvent<'a> {
    pub index: u32,
    pub token_id: u8,
    pub text: &'a [u8],
}

/// Sink control returned after each streamed token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamControl {
    Continue,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamStatus {
    Completed,
    Cancelled,
}

/// Outcome of one streaming request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamOutcome {
    pub status: StreamStatus,
    pub tokens_emitted: u32,
    pub model_steps: u32,
    pub cpu_charged: u64,
    pub cached: bool,
    pub cache_stored: bool,
    pub output_sha256: [u8; 32],
}

/// Outcome of the fixed evaluation set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvaluationReport {
    pub cases: u8,
    pub passed: u8,
    pub all_passed: bool,
    pub results_sha256: [u8; 32],
    pub manifest_matched: bool,
}

/// Offline report from explicitly granted memory sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineReport {
    pub identity: ModelIdentity,
    pub domain: u16,
    pub source_count: u8,
    pub source_ids: [FactId; MAX_SOURCES],
    pub source_value_digests: [[u8; 32]; MAX_SOURCES],
    pub sources_digest: [u8; 32],
    pub tokens_emitted: u32,
    pub output_sha256: [u8; 32],
    pub output_len: usize,
    pub output: [u8; MAX_REPORT_BYTES],
    pub cached: bool,
    pub evaluation: EvaluationReport,
}

impl OfflineReport {
    pub fn output_bytes(&self) -> &[u8] {
        &self.output[..self.output_len]
    }

    pub fn output_str(&self) -> &str {
        core::str::from_utf8(self.output_bytes()).unwrap_or("")
    }

    /// Render a deterministic offline report into `out`.
    pub fn render(&self, out: &mut [u8]) -> Result<usize, LocalModelError> {
        let mut writer = BufferWriter::new(out);
        writer.push(b"schema=1\n")?;
        writer.push(b"model_id=")?;
        writer.push(self.identity.model_id.as_bytes())?;
        writer.push(b"\n")?;
        writer.push(b"tokenizer_id=")?;
        writer.push(self.identity.tokenizer_id.as_bytes())?;
        writer.push(b"\n")?;
        writer.push(b"runtime_id=")?;
        writer.push(self.identity.runtime_id.as_bytes())?;
        writer.push(b"\n")?;
        writer.push(b"license_id=")?;
        writer.push(self.identity.license_id.as_bytes())?;
        writer.push(b"\n")?;
        writer.push(b"evaluation_set_id=")?;
        writer.push(self.identity.evaluation_set_id.as_bytes())?;
        writer.push(b"\n")?;
        writer.push(b"domain=")?;
        writer.push_u64(u64::from(self.domain))?;
        writer.push(b"\nsources=")?;
        writer.push_u64(u64::from(self.source_count))?;
        writer.push(b"\n")?;
        for index in 0..usize::from(self.source_count) {
            writer.push(b"source=")?;
            writer.push_u64(u64::from(self.source_ids[index]))?;
            writer.push(b":")?;
            writer.push_hex(&self.source_value_digests[index])?;
            writer.push(b"\n")?;
        }
        writer.push(b"output=")?;
        writer.push(self.output_bytes())?;
        writer.push(b"\noutput_sha256=")?;
        writer.push_hex(&self.output_sha256)?;
        writer.push(b"\ntokens=")?;
        writer.push_u64(u64::from(self.tokens_emitted))?;
        writer.push(b"\ncached=")?;
        writer.push_u64(u64::from(self.cached))?;
        writer.push(b"\neval_cases=")?;
        writer.push_u64(u64::from(self.evaluation.cases))?;
        writer.push(b"\neval_passed=")?;
        writer.push_u64(u64::from(self.evaluation.passed))?;
        writer.push(b"\neval_results_sha256=")?;
        writer.push_hex(&self.evaluation.results_sha256)?;
        writer.push(b"\neval_manifest_matched=")?;
        writer.push_u64(u64::from(self.evaluation.manifest_matched))?;
        writer.push(b"\n")?;
        Ok(writer.len())
    }
}

/// Manual-tool summary that remains available regardless of model load state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManualReport {
    pub source_count: u8,
    pub digest: [u8; 32],
}

struct BufferWriter<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl<'a> BufferWriter<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        Self { out, pos: 0 }
    }

    fn len(&self) -> usize {
        self.pos
    }

    fn push(&mut self, bytes: &[u8]) -> Result<(), LocalModelError> {
        let end = self
            .pos
            .checked_add(bytes.len())
            .ok_or(LocalModelError::BufferTooSmall)?;
        if end > self.out.len() {
            return Err(LocalModelError::BufferTooSmall);
        }
        self.out[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    fn push_u64(&mut self, value: u64) -> Result<(), LocalModelError> {
        let mut digits = [0u8; 20];
        let mut index = digits.len();
        let mut remaining = value;
        loop {
            index -= 1;
            digits[index] = b'0' + (remaining % 10) as u8;
            remaining /= 10;
            if remaining == 0 {
                break;
            }
        }
        self.push(&digits[index..])
    }

    fn push_hex(&mut self, bytes: &[u8]) -> Result<(), LocalModelError> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for &byte in bytes {
            self.push(&[HEX[usize::from(byte >> 4)]])?;
            self.push(&[HEX[usize::from(byte & 0x0f)]])?;
        }
        Ok(())
    }
}

/// Signed local CPU model service backed by the accounting ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalModelService {
    ledger: Ledger,
    model: Option<LoadedModel>,
    caches: [DomainCacheEntry; MAX_CACHE_ENTRIES],
    cache_clock: u64,
}

impl LocalModelService {
    /// Create a service with explicit total limits and protected recovery reserve.
    pub fn new(total_limits: Amounts, recovery: Amounts) -> Result<Self, LocalModelError> {
        let ledger =
            Ledger::new(total_limits, recovery).map_err(|_| LocalModelError::BudgetExceeded)?;
        Ok(Self {
            ledger,
            model: None,
            caches: [DomainCacheEntry::empty(); MAX_CACHE_ENTRIES],
            cache_clock: 1,
        })
    }

    pub fn model_loaded(&self) -> bool {
        self.model.is_some()
    }

    pub fn identity(&self) -> Option<ModelIdentity> {
        self.model.map(|model| model.identity())
    }

    pub fn ledger_reconcile(&self) -> Result<Reconciliation, LocalModelError> {
        self.ledger
            .reconcile()
            .map_err(|_| LocalModelError::LedgerInconsistent)
    }

    pub fn cache_entries_used(&self) -> usize {
        self.caches.iter().filter(|entry| entry.used).count()
    }

    /// Load and verify a signed model manifest and artifacts, reserving pinned capacity first.
    #[allow(clippy::too_many_arguments)]
    pub fn load_signed_model(
        &mut self,
        manifest_bytes: &[u8],
        weights_bytes: &[u8],
        tokenizer_bytes: &[u8],
        license_bytes: &[u8],
        evaluation_set_bytes: &[u8],
        signing_key: &[u8],
        cancel: &mut dyn FnMut() -> bool,
    ) -> Result<ModelIdentity, LocalModelError> {
        if self.model.is_some() {
            return Err(LocalModelError::ModelAlreadyLoaded);
        }
        let manifest = parse_manifest(manifest_bytes, signing_key)?;
        let runtime_hash = Sha256::digest(RUNTIME_IDENTITY);
        if manifest.runtime_id.as_str() != RUNTIME_ID || manifest.runtime_sha256 != runtime_hash {
            return Err(LocalModelError::RuntimeIdentityMismatch);
        }
        let needed = (weights_bytes.len() as u64)
            .checked_add(tokenizer_bytes.len() as u64)
            .ok_or(LocalModelError::BudgetExceeded)?;
        let root = self.ledger.root();
        self.ledger
            .reserve(root, Resource::Pinned, needed)
            .map_err(LocalModelError::from)?;
        let parsed = parse_loaded_model(
            manifest,
            weights_bytes,
            tokenizer_bytes,
            license_bytes,
            evaluation_set_bytes,
            needed,
            cancel,
        );
        let model = match parsed {
            Ok(model) => model,
            Err(error) => {
                let _ = self
                    .ledger
                    .release_reservation(root, Resource::Pinned, needed);
                return Err(error);
            }
        };
        if let Err(error) = self
            .ledger
            .consume_reservation(root, Resource::Pinned, needed)
        {
            let _ = self
                .ledger
                .release_reservation(root, Resource::Pinned, needed);
            return Err(error.into());
        }
        let identity = model.identity();
        self.model = Some(model);
        Ok(identity)
    }

    /// Unload the model, releasing pinned capacity and all domain cache entries.
    pub fn unload_model(&mut self) -> Result<(), LocalModelError> {
        if let Some(model) = self.model.take() {
            let root = self.ledger.root();
            let mut index = 0usize;
            while index < MAX_CACHE_ENTRIES {
                let entry = self.caches[index];
                if entry.used {
                    let _ = self.ledger.free_cache(root, entry.ledger_cache_id);
                    self.caches[index] = DomainCacheEntry::empty();
                }
                index += 1;
            }
            self.ledger
                .free_pinned(root, model.pinned_bytes)
                .map_err(LocalModelError::from)?;
        }
        Ok(())
    }

    /// Evaluate the fixed evaluation set and compare its canonical results digest to manifest.
    pub fn evaluate_fixed_set(
        &self,
        cancel: &mut dyn FnMut() -> bool,
    ) -> Result<EvaluationReport, LocalModelError> {
        let model = self.model.ok_or(LocalModelError::ModelNotLoaded)?;
        evaluate_model(&model, cancel)
    }

    fn collect_sources(
        &self,
        model: &LoadedModel,
        memory: &MemoryService,
        grant: &SourceGrant,
    ) -> Result<CollectedSources, LocalModelError> {
        let mut source = CollectedSources {
            count: 0,
            ids: [0; MAX_SOURCES],
            value_digests: [[0u8; 32]; MAX_SOURCES],
            input_digest: [0u8; 32],
            feature_counts: [0u16; MAX_VOCAB],
        };
        let fact_ids = grant.fact_ids();
        let mut hasher = Sha256::new();
        hasher.update(b"AUXOS-LOCAL-SOURCES-V1\0");
        hasher.update(&grant.workspace.to_le_bytes());
        hasher.update(&(fact_ids.len() as u32).to_le_bytes());
        let mut index = 0usize;
        while index < fact_ids.len() {
            let fact_id = fact_ids[index];
            let fact = memory
                .get_fact(grant.workspace, fact_id)
                .map_err(|_| LocalModelError::SourceUnavailable)?;
            if fact.workspace != grant.workspace {
                return Err(LocalModelError::SourceUnavailable);
            }
            add_feature_counts(
                &model.tokenizer,
                fact.key_bytes(),
                &mut source.feature_counts,
            );
            add_feature_counts(
                &model.tokenizer,
                fact.value_bytes(),
                &mut source.feature_counts,
            );
            source.ids[index] = fact.id;
            source.value_digests[index] = fact.value_digest;
            hasher.update(&fact.id.to_le_bytes());
            hasher.update(&fact.value_digest);
            source.count += 1;
            index += 1;
        }
        source.input_digest = hasher.finalize();
        Ok(source)
    }

    /// Stream generated tokens for a granted source set in a privacy domain.
    pub fn generate_stream(
        &mut self,
        memory: &MemoryService,
        grant: &SourceGrant,
        domain: u16,
        cancel: &mut dyn FnMut() -> bool,
        sink: &mut dyn FnMut(TokenEvent<'_>) -> StreamControl,
    ) -> Result<StreamOutcome, LocalModelError> {
        let model = self.model.ok_or(LocalModelError::ModelNotLoaded)?;
        let source = self.collect_sources(&model, memory, grant)?;
        self.generate_from_source(model, &source, domain, cancel, sink)
    }

    fn generate_from_source(
        &mut self,
        model: LoadedModel,
        source: &CollectedSources,
        domain: u16,
        cancel: &mut dyn FnMut() -> bool,
        sink: &mut dyn FnMut(TokenEvent<'_>) -> StreamControl,
    ) -> Result<StreamOutcome, LocalModelError> {
        if let Some(entry) = self.find_cache(domain, &source.input_digest) {
            return replay_cached(&model.tokenizer, &entry, cancel, sink);
        }
        let root = self.ledger.root();
        self.ledger
            .reserve(root, Resource::Cpu, GENERATION_CPU_RESERVATION)
            .map_err(LocalModelError::from)?;
        if cancel() {
            let _ =
                self.ledger
                    .release_reservation(root, Resource::Cpu, GENERATION_CPU_RESERVATION);
            return Ok(StreamOutcome {
                status: StreamStatus::Cancelled,
                tokens_emitted: 0,
                model_steps: 0,
                cpu_charged: 0,
                cached: false,
                cache_stored: false,
                output_sha256: [0u8; 32],
            });
        }
        let mut tokens = [0u8; MAX_OUTPUT_TOKENS];
        let mut token_len = 0usize;
        let mut last = BOS_TOKEN;
        let mut steps = 0u64;
        let mut emitted = 0u32;
        let mut status = StreamStatus::Completed;
        while steps < GENERATION_CPU_RESERVATION {
            if cancel() {
                status = StreamStatus::Cancelled;
                break;
            }
            let token = next_token(&model.weights, last, &source.feature_counts);
            self.ledger
                .consume_reservation(root, Resource::Cpu, 1)
                .map_err(LocalModelError::from)?;
            steps += 1;
            if token == EOS_TOKEN {
                break;
            }
            if token_len < MAX_OUTPUT_TOKENS {
                tokens[token_len] = token as u8;
                token_len += 1;
            }
            let event = TokenEvent {
                index: emitted,
                token_id: token as u8,
                text: model.tokenizer.token(token),
            };
            emitted += 1;
            let control = sink(event);
            last = token;
            if control == StreamControl::Cancel || cancel() {
                status = StreamStatus::Cancelled;
                break;
            }
        }
        let remaining = GENERATION_CPU_RESERVATION.saturating_sub(steps);
        if remaining > 0 {
            let _ = self
                .ledger
                .release_reservation(root, Resource::Cpu, remaining);
        }
        let output_sha256 = tokens_digest(&tokens[..token_len]);
        let mut cache_stored = false;
        if status == StreamStatus::Completed {
            self.cache_clock = self.cache_clock.saturating_add(1);
            let Some(slot) = self.caches.iter().position(|entry| !entry.used) else {
                return Ok(StreamOutcome {
                    status,
                    tokens_emitted: emitted,
                    model_steps: steps as u32,
                    cpu_charged: steps,
                    cached: false,
                    cache_stored: false,
                    output_sha256,
                });
            };
            if let Ok(cache_id) = self
                .ledger
                .add_cache(root, CACHE_ENTRY_BYTES, self.cache_clock)
            {
                self.caches[slot] = DomainCacheEntry {
                    used: true,
                    domain,
                    input_digest: source.input_digest,
                    token_len: token_len as u8,
                    tokens,
                    ledger_cache_id: cache_id,
                };
                cache_stored = true;
            }
        }
        Ok(StreamOutcome {
            status,
            tokens_emitted: emitted,
            model_steps: steps as u32,
            cpu_charged: steps,
            cached: false,
            cache_stored,
            output_sha256,
        })
    }

    fn find_cache(&self, domain: u16, input_digest: &[u8; 32]) -> Option<DomainCacheEntry> {
        self.caches.iter().copied().find(|entry| {
            entry.used && entry.domain == domain && &entry.input_digest == input_digest
        })
    }

    /// Generate an offline report from explicitly granted memory sources.
    pub fn generate_offline_report(
        &mut self,
        memory: &MemoryService,
        grant: &SourceGrant,
        domain: u16,
        cancel: &mut dyn FnMut() -> bool,
    ) -> Result<OfflineReport, LocalModelError> {
        let model = self.model.ok_or(LocalModelError::ModelNotLoaded)?;
        let source = self.collect_sources(&model, memory, grant)?;
        let evaluation = evaluate_model(&model, cancel)?;
        let mut output = [0u8; MAX_REPORT_BYTES];
        let mut output_len = 0usize;
        let mut event_count = 0u32;
        let outcome = {
            let mut sink = |event: TokenEvent<'_>| -> StreamControl {
                if event.text.is_empty() {
                    return StreamControl::Continue;
                }
                if output_len > 0 {
                    if output.len() <= output_len {
                        return StreamControl::Cancel;
                    }
                    output[output_len] = b' ';
                    output_len += 1;
                }
                let end = output_len + event.text.len();
                if end > output.len() {
                    return StreamControl::Cancel;
                }
                output[output_len..end].copy_from_slice(event.text);
                output_len = end;
                event_count += 1;
                StreamControl::Continue
            };
            self.generate_from_source(model, &source, domain, cancel, &mut sink)?
        };
        if outcome.status == StreamStatus::Cancelled {
            return Err(LocalModelError::Cancelled);
        }
        if event_count != outcome.tokens_emitted {
            return Err(LocalModelError::BufferTooSmall);
        }
        Ok(OfflineReport {
            identity: model.identity(),
            domain,
            source_count: source.count as u8,
            source_ids: source.ids,
            source_value_digests: source.value_digests,
            sources_digest: source.input_digest,
            tokens_emitted: outcome.tokens_emitted,
            output_sha256: outcome.output_sha256,
            output_len,
            output,
            cached: outcome.cached,
            evaluation,
        })
    }

    /// Manual non-model summary tool; works with no loaded model and after failed loads.
    pub fn manual_report(
        &self,
        memory: &MemoryService,
        grant: &SourceGrant,
        out: &mut [u8],
    ) -> Result<ManualReport, LocalModelError> {
        let mut writer = BufferWriter::new(out);
        writer.push(b"manual_summary\n")?;
        let fact_ids = grant.fact_ids();
        let mut digest = Sha256::new();
        digest.update(b"AUXOS-MANUAL-REPORT-V1\0");
        digest.update(&grant.workspace.to_le_bytes());
        for fact_id in fact_ids {
            let fact = memory
                .get_fact(grant.workspace, *fact_id)
                .map_err(|_| LocalModelError::SourceUnavailable)?;
            writer.push(b"source=")?;
            writer.push_u64(u64::from(fact.id))?;
            writer.push(b":")?;
            writer.push_hex(&fact.value_digest)?;
            writer.push(b"\n")?;
            digest.update(&fact.id.to_le_bytes());
            digest.update(&fact.value_digest);
        }
        writer.push(b"manual_tools=ok\n")?;
        Ok(ManualReport {
            source_count: fact_ids.len() as u8,
            digest: digest.finalize(),
        })
    }
}

fn parse_manifest(manifest: &[u8], signing_key: &[u8]) -> Result<ParsedManifest, LocalModelError> {
    if manifest.is_empty() || manifest.last() != Some(&b'\n') {
        return Err(LocalModelError::InvalidManifest);
    }
    let mut schema = None;
    let mut model_id = None;
    let mut tokenizer_id = None;
    let mut runtime_id = None;
    let mut license_id = None;
    let mut evaluation_set_id = None;
    let mut weights = None;
    let mut tokenizer = None;
    let mut runtime = None;
    let mut license = None;
    let mut eval_set = None;
    let mut eval_results = None;
    let mut scheme = None;
    let mut signature = None;
    let mut signed_end = None;
    let mut pos = 0usize;
    while pos < manifest.len() {
        let rest = &manifest[pos..];
        let Some(rel_end) = rest.iter().position(|&byte| byte == b'\n') else {
            return Err(LocalModelError::InvalidManifest);
        };
        let line_end = pos + rel_end;
        let line = &manifest[pos..line_end];
        if line.is_empty() {
            return Err(LocalModelError::InvalidManifest);
        }
        if let Some(value) = strip_key(line, b"signature=") {
            if signature.is_some() || line_end + 1 != manifest.len() {
                return Err(LocalModelError::InvalidManifest);
            }
            signature = Some(parse_hex32(value)?);
            signed_end = Some(pos);
        } else if signature.is_some() {
            return Err(LocalModelError::InvalidManifest);
        } else if let Some(value) = strip_key(line, b"schema=") {
            if schema.is_some() || value != b"1" {
                return Err(LocalModelError::InvalidManifest);
            }
            schema = Some(1u8);
        } else if let Some(value) = strip_key(line, b"model_id=") {
            set_once(&mut model_id, IdentityText::from_bytes(value)?)?;
        } else if let Some(value) = strip_key(line, b"tokenizer_id=") {
            set_once(&mut tokenizer_id, IdentityText::from_bytes(value)?)?;
        } else if let Some(value) = strip_key(line, b"runtime_id=") {
            set_once(&mut runtime_id, IdentityText::from_bytes(value)?)?;
        } else if let Some(value) = strip_key(line, b"license_id=") {
            set_once(&mut license_id, IdentityText::from_bytes(value)?)?;
        } else if let Some(value) = strip_key(line, b"evaluation_set_id=") {
            set_once(&mut evaluation_set_id, IdentityText::from_bytes(value)?)?;
        } else if let Some(value) = strip_key(line, b"weights_sha256=") {
            set_once(&mut weights, parse_hex32(value)?)?;
        } else if let Some(value) = strip_key(line, b"tokenizer_sha256=") {
            set_once(&mut tokenizer, parse_hex32(value)?)?;
        } else if let Some(value) = strip_key(line, b"runtime_sha256=") {
            set_once(&mut runtime, parse_hex32(value)?)?;
        } else if let Some(value) = strip_key(line, b"license_sha256=") {
            set_once(&mut license, parse_hex32(value)?)?;
        } else if let Some(value) = strip_key(line, b"evaluation_set_sha256=") {
            set_once(&mut eval_set, parse_hex32(value)?)?;
        } else if let Some(value) = strip_key(line, b"evaluation_results_sha256=") {
            set_once(&mut eval_results, parse_hex32(value)?)?;
        } else if let Some(value) = strip_key(line, b"signature_scheme=") {
            if scheme.is_some() || value != b"hmac-sha256" {
                return Err(LocalModelError::InvalidManifest);
            }
            scheme = Some(());
        } else {
            return Err(LocalModelError::InvalidManifest);
        }
        pos = line_end + 1;
    }
    let Some(signed_end) = signed_end else {
        return Err(LocalModelError::InvalidManifest);
    };
    let Some(signature) = signature else {
        return Err(LocalModelError::InvalidManifest);
    };
    if schema.is_none() || scheme.is_none() {
        return Err(LocalModelError::InvalidManifest);
    }
    let expected = hmac_sha256(signing_key, &manifest[..signed_end]);
    if !constant_time_eq(&expected, &signature) {
        return Err(LocalModelError::SignatureInvalid);
    }
    Ok(ParsedManifest {
        model_id: model_id.ok_or(LocalModelError::InvalidManifest)?,
        tokenizer_id: tokenizer_id.ok_or(LocalModelError::InvalidManifest)?,
        runtime_id: runtime_id.ok_or(LocalModelError::InvalidManifest)?,
        license_id: license_id.ok_or(LocalModelError::InvalidManifest)?,
        evaluation_set_id: evaluation_set_id.ok_or(LocalModelError::InvalidManifest)?,
        weights_sha256: weights.ok_or(LocalModelError::InvalidManifest)?,
        tokenizer_sha256: tokenizer.ok_or(LocalModelError::InvalidManifest)?,
        runtime_sha256: runtime.ok_or(LocalModelError::InvalidManifest)?,
        license_sha256: license.ok_or(LocalModelError::InvalidManifest)?,
        evaluation_set_sha256: eval_set.ok_or(LocalModelError::InvalidManifest)?,
        evaluation_results_sha256: eval_results.ok_or(LocalModelError::InvalidManifest)?,
    })
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), LocalModelError> {
    if slot.is_some() {
        return Err(LocalModelError::InvalidManifest);
    }
    *slot = Some(value);
    Ok(())
}

fn strip_key<'a>(line: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if line.len() >= prefix.len() && &line[..prefix.len()] == prefix {
        Some(&line[prefix.len()..])
    } else {
        None
    }
}

fn parse_hex32(value: &[u8]) -> Result<[u8; 32], LocalModelError> {
    if value.len() != 64 {
        return Err(LocalModelError::InvalidManifest);
    }
    let mut out = [0u8; 32];
    let mut index = 0usize;
    while index < 32 {
        let high = hex_nibble(value[index * 2]).ok_or(LocalModelError::InvalidManifest)?;
        let low = hex_nibble(value[index * 2 + 1]).ok_or(LocalModelError::InvalidManifest)?;
        out[index] = (high << 4) | low;
        index += 1;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut index = 0usize;
    while index < 32 {
        diff |= left[index] ^ right[index];
        index += 1;
    }
    diff == 0
}

fn parse_weights(bytes: &[u8]) -> Result<Weights, LocalModelError> {
    if bytes.len() < 12 || &bytes[..8] != WEIGHTS_MAGIC {
        return Err(LocalModelError::InvalidWeights);
    }
    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    let vocab = u16::from_le_bytes([bytes[10], bytes[11]]) as usize;
    if version != 1 || vocab == 0 || vocab > MAX_VOCAB {
        return Err(LocalModelError::InvalidWeights);
    }
    let expected = 12 + vocab * vocab * 2;
    if bytes.len() != expected {
        return Err(LocalModelError::InvalidWeights);
    }
    let mut matrix = [[0i16; MAX_VOCAB]; MAX_VOCAB];
    let mut pos = 12usize;
    let mut row = 0usize;
    while row < vocab {
        let mut column = 0usize;
        while column < vocab {
            matrix[row][column] = i16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
            pos += 2;
            column += 1;
        }
        row += 1;
    }
    Ok(Weights {
        vocab_count: vocab,
        matrix,
    })
}

fn parse_tokenizer(bytes: &[u8]) -> Result<Tokenizer, LocalModelError> {
    if bytes.len() < 12 || &bytes[..8] != TOKENIZER_MAGIC {
        return Err(LocalModelError::InvalidTokenizer);
    }
    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    let count = u16::from_le_bytes([bytes[10], bytes[11]]) as usize;
    if version != 1 || count == 0 || count > MAX_VOCAB {
        return Err(LocalModelError::InvalidTokenizer);
    }
    let mut tokenizer = Tokenizer {
        count,
        lengths: [0u8; MAX_VOCAB],
        tokens: [[0u8; MAX_TOKEN_BYTES]; MAX_VOCAB],
    };
    let mut pos = 12usize;
    for index in 0..count {
        if pos >= bytes.len() {
            return Err(LocalModelError::InvalidTokenizer);
        }
        let length = usize::from(bytes[pos]);
        pos += 1;
        if length == 0 || length > MAX_TOKEN_BYTES || pos + length > bytes.len() {
            return Err(LocalModelError::InvalidTokenizer);
        }
        for &byte in &bytes[pos..pos + length] {
            if !(0x21..=0x7e).contains(&byte) {
                return Err(LocalModelError::InvalidTokenizer);
            }
        }
        tokenizer.tokens[index][..length].copy_from_slice(&bytes[pos..pos + length]);
        tokenizer.lengths[index] = length as u8;
        pos += length;
    }
    if pos != bytes.len() {
        return Err(LocalModelError::InvalidTokenizer);
    }
    if count != MAX_VOCAB
        || tokenizer.token(BOS_TOKEN) != b"<bos>"
        || tokenizer.token(SOURCES_TOKEN) != b"sources"
        || tokenizer.token(7) != b"alpha"
        || tokenizer.token(8) != b"beta"
        || tokenizer.token(9) != b"gamma"
        || tokenizer.token(10) != b"delta"
        || tokenizer.token(NONE_TOKEN) != b"none"
        || tokenizer.token(EOS_TOKEN) != b"<eos>"
    {
        return Err(LocalModelError::InvalidTokenizer);
    }
    Ok(tokenizer)
}

fn parse_eval_set(bytes: &[u8], vocab_count: usize) -> Result<EvalSet, LocalModelError> {
    if bytes.len() < 12 || &bytes[..8] != EVAL_SET_MAGIC {
        return Err(LocalModelError::InvalidEvaluationSet);
    }
    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    let count = u16::from_le_bytes([bytes[10], bytes[11]]) as usize;
    if version != 1 || count == 0 || count > MAX_EVAL_CASES {
        return Err(LocalModelError::InvalidEvaluationSet);
    }
    let mut cases = [EvalCase::empty(); MAX_EVAL_CASES];
    let mut pos = 12usize;
    for case in cases.iter_mut().take(count) {
        if pos >= bytes.len() {
            return Err(LocalModelError::InvalidEvaluationSet);
        }
        let prompt_len = usize::from(bytes[pos]);
        pos += 1;
        if prompt_len == 0 || prompt_len > MAX_EVAL_PROMPT_BYTES || pos + prompt_len >= bytes.len()
        {
            return Err(LocalModelError::InvalidEvaluationSet);
        }
        case.prompt[..prompt_len].copy_from_slice(&bytes[pos..pos + prompt_len]);
        case.prompt_len = prompt_len as u8;
        pos += prompt_len;
        let expected_len = usize::from(bytes[pos]);
        pos += 1;
        if expected_len == 0 || expected_len > MAX_OUTPUT_TOKENS || pos + expected_len > bytes.len()
        {
            return Err(LocalModelError::InvalidEvaluationSet);
        }
        for &token in &bytes[pos..pos + expected_len] {
            if usize::from(token) >= vocab_count {
                return Err(LocalModelError::InvalidEvaluationSet);
            }
        }
        case.expected[..expected_len].copy_from_slice(&bytes[pos..pos + expected_len]);
        case.expected_len = expected_len as u8;
        pos += expected_len;
    }
    if pos != bytes.len() {
        return Err(LocalModelError::InvalidEvaluationSet);
    }
    Ok(EvalSet { count, cases })
}

fn parse_loaded_model(
    manifest: ParsedManifest,
    weights_bytes: &[u8],
    tokenizer_bytes: &[u8],
    license_bytes: &[u8],
    evaluation_set_bytes: &[u8],
    pinned_bytes: u64,
    cancel: &mut dyn FnMut() -> bool,
) -> Result<LoadedModel, LocalModelError> {
    if cancel() {
        return Err(LocalModelError::Cancelled);
    }
    if Sha256::digest(weights_bytes) != manifest.weights_sha256 {
        return Err(LocalModelError::ArtifactHashMismatch("weights"));
    }
    if Sha256::digest(tokenizer_bytes) != manifest.tokenizer_sha256 {
        return Err(LocalModelError::ArtifactHashMismatch("tokenizer"));
    }
    if Sha256::digest(license_bytes) != manifest.license_sha256 {
        return Err(LocalModelError::ArtifactHashMismatch("license"));
    }
    if Sha256::digest(evaluation_set_bytes) != manifest.evaluation_set_sha256 {
        return Err(LocalModelError::ArtifactHashMismatch("evaluation_set"));
    }
    let weights = parse_weights(weights_bytes)?;
    let tokenizer = parse_tokenizer(tokenizer_bytes)?;
    if weights.vocab_count != tokenizer.count {
        return Err(LocalModelError::InvalidTokenizer);
    }
    let eval_set = parse_eval_set(evaluation_set_bytes, weights.vocab_count)?;
    if cancel() {
        return Err(LocalModelError::Cancelled);
    }
    let model = LoadedModel {
        manifest,
        weights,
        tokenizer,
        eval_set,
        pinned_bytes,
    };
    let evaluation = evaluate_model(&model, cancel)?;
    if evaluation.results_sha256 != manifest.evaluation_results_sha256
        || !evaluation.manifest_matched
        || !evaluation.all_passed
    {
        return Err(LocalModelError::EvaluationResultsMismatch);
    }
    Ok(model)
}

fn add_feature_counts(tokenizer: &Tokenizer, data: &[u8], counts: &mut [u16; MAX_VOCAB]) {
    let mut index = 0usize;
    while index < data.len() {
        if is_token_char(data[index]) {
            let start = index;
            while index < data.len() && is_token_char(data[index]) {
                index += 1;
            }
            let word_len = index - start;
            if word_len <= MAX_TOKEN_BYTES {
                let mut lowered = [0u8; MAX_TOKEN_BYTES];
                for offset in 0..word_len {
                    let byte = data[start + offset];
                    lowered[offset] = if byte.is_ascii_uppercase() {
                        byte + 32
                    } else {
                        byte
                    };
                }
                let word = &lowered[..word_len];
                for (token, count) in counts
                    .iter_mut()
                    .enumerate()
                    .skip(FEATURE_START)
                    .take(FEATURE_END - FEATURE_START + 1)
                {
                    if token < tokenizer.count && tokenizer.token(token) == word {
                        *count = count.saturating_add(1);
                    }
                }
            }
        } else {
            index += 1;
        }
    }
}

fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn next_token(weights: &Weights, last: usize, counts: &[u16; MAX_VOCAB]) -> usize {
    let mut best = 0usize;
    let mut best_score = i32::MIN;
    let vocab = weights.vocab_count.min(MAX_VOCAB);
    let mut token = 0usize;
    while token < vocab {
        let mut score = i32::from(weights.matrix[last.min(MAX_VOCAB - 1)][token]);
        if last == SOURCES_TOKEN && (FEATURE_START..=FEATURE_END).contains(&token) {
            score += i32::from(counts[token]) * 2;
        }
        if score > best_score {
            best_score = score;
            best = token;
        }
        token += 1;
    }
    best
}

fn generate_tokens(model: &LoadedModel, prompt: &[u8]) -> ([u8; MAX_OUTPUT_TOKENS], usize) {
    let mut counts = [0u16; MAX_VOCAB];
    add_feature_counts(&model.tokenizer, prompt, &mut counts);
    let mut tokens = [0u8; MAX_OUTPUT_TOKENS];
    let mut token_len = 0usize;
    let mut last = BOS_TOKEN;
    let mut steps = 0u64;
    while steps < GENERATION_CPU_RESERVATION {
        let token = next_token(&model.weights, last, &counts);
        steps += 1;
        if token == EOS_TOKEN {
            break;
        }
        if token_len < MAX_OUTPUT_TOKENS {
            tokens[token_len] = token as u8;
            token_len += 1;
        }
        last = token;
    }
    (tokens, token_len)
}

fn tokens_digest(tokens: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"AUXOS-LOCAL-TOKENS-V1\0");
    hasher.update(&(tokens.len() as u32).to_le_bytes());
    hasher.update(tokens);
    hasher.finalize()
}

fn results_digest(cases: &[u8], offsets: &[usize], count: usize) -> [u8; 32] {
    let mut buffer = [0u8; 160];
    buffer[..8].copy_from_slice(EVAL_RESULTS_MAGIC);
    buffer[8..10].copy_from_slice(&1u16.to_le_bytes());
    buffer[10..12].copy_from_slice(&(count as u16).to_le_bytes());
    let mut len = 12usize;
    let mut index = 0usize;
    while index < count {
        let start = offsets[index];
        let end = if index + 1 < count {
            offsets[index + 1]
        } else {
            cases.len()
        };
        let total = end - start;
        buffer[len] = total as u8;
        len += 1;
        buffer[len..len + total].copy_from_slice(&cases[start..end]);
        len += total;
        index += 1;
    }
    Sha256::digest(&buffer[..len])
}

fn evaluate_model(
    model: &LoadedModel,
    cancel: &mut dyn FnMut() -> bool,
) -> Result<EvaluationReport, LocalModelError> {
    let mut output_tokens = [0u8; MAX_OUTPUT_TOKENS * MAX_EVAL_CASES];
    let mut offsets = [0usize; MAX_EVAL_CASES];
    let mut total_len = 0usize;
    let mut passed = 0u8;
    let mut case_index = 0usize;
    while case_index < model.eval_set.count {
        if cancel() {
            return Err(LocalModelError::Cancelled);
        }
        let case = model.eval_set.cases[case_index];
        let (tokens, tokens_len) = generate_tokens(model, case.prompt());
        offsets[case_index] = total_len;
        output_tokens[total_len..total_len + tokens_len].copy_from_slice(&tokens[..tokens_len]);
        total_len += tokens_len;
        let expected = case.expected();
        if tokens_len == expected.len()
            && &output_tokens[offsets[case_index]..total_len] == expected
        {
            passed += 1;
        }
        case_index += 1;
    }
    let digest = results_digest(
        &output_tokens[..total_len],
        &offsets[..model.eval_set.count],
        model.eval_set.count,
    );
    if passed as usize != model.eval_set.count {
        return Err(LocalModelError::EvaluationMismatch);
    }
    if digest != model.manifest.evaluation_results_sha256 {
        return Err(LocalModelError::EvaluationResultsMismatch);
    }
    Ok(EvaluationReport {
        cases: model.eval_set.count as u8,
        passed,
        all_passed: passed as usize == model.eval_set.count,
        results_sha256: digest,
        manifest_matched: true,
    })
}

fn replay_cached(
    tokenizer: &Tokenizer,
    entry: &DomainCacheEntry,
    cancel: &mut dyn FnMut() -> bool,
    sink: &mut dyn FnMut(TokenEvent<'_>) -> StreamControl,
) -> Result<StreamOutcome, LocalModelError> {
    let token_len = usize::from(entry.token_len);
    let mut emitted = 0u32;
    let mut index = 0usize;
    while index < token_len {
        if cancel() {
            return Ok(StreamOutcome {
                status: StreamStatus::Cancelled,
                tokens_emitted: emitted,
                model_steps: 0,
                cpu_charged: 0,
                cached: true,
                cache_stored: false,
                output_sha256: tokens_digest(&entry.tokens[..token_len]),
            });
        }
        let token = usize::from(entry.tokens[index]);
        let event = TokenEvent {
            index: emitted,
            token_id: entry.tokens[index],
            text: tokenizer.token(token),
        };
        emitted += 1;
        if sink(event) == StreamControl::Cancel || cancel() {
            return Ok(StreamOutcome {
                status: StreamStatus::Cancelled,
                tokens_emitted: emitted,
                model_steps: 0,
                cpu_charged: 0,
                cached: true,
                cache_stored: false,
                output_sha256: tokens_digest(&entry.tokens[..token_len]),
            });
        }
        index += 1;
    }
    Ok(StreamOutcome {
        status: StreamStatus::Completed,
        tokens_emitted: emitted,
        model_steps: 0,
        cpu_charged: 0,
        cached: true,
        cache_stored: false,
        output_sha256: tokens_digest(&entry.tokens[..token_len]),
    })
}
