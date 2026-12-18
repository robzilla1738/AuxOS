//! AuxOS DIRECT actions service (`DIRECT`, Release 1).
//!
//! Provides a structured notes-to-draft intent, a direct control route through a strictly
//! restricted host-language adapter, approval binding to plan/source digests, and a local
//! transactional executor over the copy-on-write encrypted storage service. Both routes produce
//! the same approved branch diff; source changes invalidate stale plans before mutation; the
//! entire action is deterministic/offline with no model dependency.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

use auxos_block_service::BlockDevice;
use auxos_boot_handoff::sha256::Sha256;
use auxos_storage_service::{
    BranchId, DomainId, MAX_CHUNK_BYTES, MAX_OBJECT_CHUNKS, MAX_OBJECTS, StorageError,
    StorageService,
};

pub const ACTION_DOMAIN: DomainId = 1;
pub const SOURCE_NAME: &[u8] = b"source";
pub const DRAFT_NAME: &[u8] = b"draft";
pub const MAX_SOURCE_BYTES: usize = 128;
pub const MAX_DRAFT_BYTES: usize = 320;
pub const MAX_SCRIPT_BYTES: usize = 96;
pub const SOURCE_OBJECT_MAX_BYTES: usize = MAX_CHUNK_BYTES * MAX_OBJECT_CHUNKS;
pub const ACTION_DRAFT_SCHEMA: &[u8] = b"auxos.direct.notes_to_draft.v1";

const DRAFT_PREFIX: &str = "# Draft\n\n";
const DRAFT_SUFFIX: &str = "\n\nGenerated offline by auxos.actions.v1\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionError {
    InvalidBranches,
    UnsupportedTemplate,
    InvalidArguments,
    InvalidScript,
    UndeclaredOperation,
    InvalidSource,
    SourceMissing,
    SourceTooLarge,
    DraftTooLarge,
    ApprovalMismatch,
    StaleSource,
    TargetExists,
    Storage(StorageError),
}

impl fmt::Display for ActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(error) => write!(f, "storage:{error}"),
            other => f.write_str(match other {
                Self::InvalidBranches => "invalid_branches",
                Self::UnsupportedTemplate => "unsupported_template",
                Self::InvalidArguments => "invalid_arguments",
                Self::InvalidScript => "invalid_script",
                Self::UndeclaredOperation => "undeclared_operation",
                Self::InvalidSource => "invalid_source",
                Self::SourceMissing => "source_missing",
                Self::SourceTooLarge => "source_too_large",
                Self::DraftTooLarge => "draft_too_large",
                Self::ApprovalMismatch => "approval_mismatch",
                Self::StaleSource => "stale_source",
                Self::TargetExists => "target_exists",
                Self::Storage(_) => "storage",
            }),
        }
    }
}

impl From<StorageError> for ActionError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Template {
    Standard,
}

impl Template {
    const fn code(self) -> u8 {
        match self {
            Self::Standard => 1,
        }
    }

    fn parse(token: &str) -> Option<Self> {
        match token {
            "standard" => Some(Self::Standard),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotesToDraftIntent {
    pub base_branch: BranchId,
    pub target_branch: BranchId,
    pub template: Template,
}

impl NotesToDraftIntent {
    pub fn new(
        base_branch: BranchId,
        target_branch: BranchId,
        template: Template,
    ) -> Result<Self, ActionError> {
        if base_branch == 0 || target_branch == 0 || base_branch == target_branch {
            return Err(ActionError::InvalidBranches);
        }
        Ok(Self {
            base_branch,
            target_branch,
            template,
        })
    }
}

/// Direct control route wrapper; parsing goes through the restricted host-language adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectControl<'a> {
    pub script: &'a [u8],
}

impl<'a> DirectControl<'a> {
    pub const fn new(script: &'a [u8]) -> Self {
        Self { script }
    }
}

/// Plan binding the exact source draft and target branch operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionPlan {
    pub intent: NotesToDraftIntent,
    pub source_digest: [u8; 32],
    pub draft_digest: [u8; 32],
    pub draft_len: u16,
    pub draft_bytes: [u8; MAX_DRAFT_BYTES],
    pub plan_digest: [u8; 32],
    pub model_required: bool,
}

impl ActionPlan {
    pub fn draft(&self) -> &[u8] {
        &self.draft_bytes[..usize::from(self.draft_len)]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Approval {
    pub plan_digest: [u8; 32],
    pub source_digest: [u8; 32],
    pub approver: u32,
    pub approved_tick: u64,
}

impl Approval {
    pub fn for_plan(
        plan: &ActionPlan,
        approver: u32,
        approved_tick: u64,
    ) -> Result<Self, ActionError> {
        if approver == 0 {
            return Err(ActionError::ApprovalMismatch);
        }
        Ok(Self {
            plan_digest: plan.plan_digest,
            source_digest: plan.source_digest,
            approver,
            approved_tick,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BranchDiff {
    pub base_branch: BranchId,
    pub target_branch: BranchId,
    pub base_object_count: usize,
    pub target_object_count: usize,
    pub added_name: [u8; 16],
    pub added_name_len: u8,
    pub added_digest: [u8; 32],
    pub added_len: u32,
    pub plan_digest: [u8; 32],
    pub diff_digest: [u8; 32],
}

impl BranchDiff {
    pub fn added_name(&self) -> &[u8] {
        &self.added_name[..usize::from(self.added_name_len)]
    }
}

fn feed_u16(hasher: &mut Sha256, value: u16) {
    hasher.update(&value.to_le_bytes());
}

fn feed_u32(hasher: &mut Sha256, value: u32) {
    hasher.update(&value.to_le_bytes());
}

fn feed_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    feed_u32(hasher, bytes.len() as u32);
    hasher.update(bytes);
}

fn plan_digest(
    intent: &NotesToDraftIntent,
    source_digest: &[u8; 32],
    draft_digest: &[u8; 32],
    draft_len: u16,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ACTION_DRAFT_SCHEMA);
    hasher.update(&[0]);
    feed_u16(&mut hasher, intent.base_branch);
    feed_u16(&mut hasher, intent.target_branch);
    hasher.update(&[intent.template.code()]);
    hasher.update(source_digest);
    hasher.update(draft_digest);
    feed_u16(&mut hasher, draft_len);
    hasher.finalize()
}

fn diff_digest(diff: &BranchDiff) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"auxos.direct.branch_diff.v1");
    hasher.update(&[0]);
    feed_u16(&mut hasher, diff.base_branch);
    feed_u16(&mut hasher, diff.target_branch);
    feed_u32(&mut hasher, diff.base_object_count as u32);
    feed_u32(&mut hasher, diff.target_object_count as u32);
    feed_bytes(&mut hasher, diff.added_name());
    hasher.update(&diff.added_digest);
    feed_u32(&mut hasher, diff.added_len);
    hasher.update(&diff.plan_digest);
    hasher.finalize()
}

fn generate_draft(
    notes: &[u8],
    template: Template,
) -> Result<([u8; MAX_DRAFT_BYTES], u16), ActionError> {
    if notes.is_empty() || notes.len() > MAX_SOURCE_BYTES {
        return Err(if notes.is_empty() {
            ActionError::InvalidSource
        } else {
            ActionError::SourceTooLarge
        });
    }
    if core::str::from_utf8(notes).is_err() || notes.contains(&0) {
        return Err(ActionError::InvalidSource);
    }
    let prefix = match template {
        Template::Standard => DRAFT_PREFIX.as_bytes(),
    };
    let suffix = match template {
        Template::Standard => DRAFT_SUFFIX.as_bytes(),
    };
    let total = prefix
        .len()
        .checked_add(notes.len())
        .and_then(|value| value.checked_add(suffix.len()))
        .ok_or(ActionError::DraftTooLarge)?;
    if total > MAX_DRAFT_BYTES {
        return Err(ActionError::DraftTooLarge);
    }
    let mut draft = [0u8; MAX_DRAFT_BYTES];
    draft[..prefix.len()].copy_from_slice(prefix);
    draft[prefix.len()..prefix.len() + notes.len()].copy_from_slice(notes);
    draft[prefix.len() + notes.len()..total].copy_from_slice(suffix);
    Ok((draft, total as u16))
}

fn source_buffer_filled(
    store: &StorageService<impl BlockDevice>,
    base_branch: BranchId,
) -> Result<([u8; MAX_SOURCE_BYTES], usize), ActionError> {
    let object_id = match store.object_id_by_name(ACTION_DOMAIN, base_branch, SOURCE_NAME) {
        Ok(id) => id,
        Err(StorageError::ObjectNotFound) | Err(StorageError::BranchNotFound) => {
            return Err(ActionError::SourceMissing);
        }
        Err(error) => return Err(ActionError::Storage(error)),
    };
    let mut buffer = [0u8; MAX_SOURCE_BYTES];
    let length = match store.read_object(ACTION_DOMAIN, base_branch, object_id, &mut buffer) {
        Ok(length) => length,
        Err(StorageError::BufferTooSmall) => return Err(ActionError::SourceTooLarge),
        Err(error) => return Err(ActionError::Storage(error)),
    };
    Ok((buffer, length))
}

fn build_plan<S: BlockDevice>(
    store: &StorageService<S>,
    intent: NotesToDraftIntent,
) -> Result<ActionPlan, ActionError> {
    if intent.base_branch == 0
        || intent.target_branch == 0
        || intent.base_branch == intent.target_branch
    {
        return Err(ActionError::InvalidBranches);
    }
    let (source_buffer, length) = source_buffer_filled(store, intent.base_branch)?;
    let notes = &source_buffer[..length];
    let (draft_bytes, draft_len) = generate_draft(notes, intent.template)?;
    let draft = &draft_bytes[..usize::from(draft_len)];
    let source_digest = Sha256::digest(notes);
    let draft_digest = Sha256::digest(draft);
    let plan_digest = plan_digest(&intent, &source_digest, &draft_digest, draft_len);
    Ok(ActionPlan {
        intent,
        source_digest,
        draft_digest,
        draft_len,
        draft_bytes,
        plan_digest,
        model_required: false,
    })
}

/// Structured typed intent route.
pub fn plan_structured_intent<S: BlockDevice>(
    store: &StorageService<S>,
    intent: NotesToDraftIntent,
) -> Result<ActionPlan, ActionError> {
    build_plan(store, intent)
}

/// Restricted host-language adapter: `notes_to_draft base=N target=N template=standard`.
pub fn parse_restricted_script(script: &[u8]) -> Result<NotesToDraftIntent, ActionError> {
    if script.is_empty() || script.len() > MAX_SCRIPT_BYTES {
        return Err(ActionError::InvalidScript);
    }
    for &byte in script {
        if !(byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'=' || byte == b' ') {
            return Err(ActionError::InvalidScript);
        }
    }
    let Ok(text) = core::str::from_utf8(script) else {
        return Err(ActionError::InvalidScript);
    };
    if text.starts_with(' ') || text.ends_with(' ') {
        return Err(ActionError::InvalidScript);
    }
    let mut parts = text.split(' ');
    let Some(operation) = parts.next() else {
        return Err(ActionError::InvalidScript);
    };
    if operation != "notes_to_draft" {
        return Err(ActionError::UndeclaredOperation);
    }
    let mut base: Option<u16> = None;
    let mut target: Option<u16> = None;
    let mut template: Option<Template> = None;
    for token in parts {
        if token.is_empty() {
            return Err(ActionError::InvalidScript);
        }
        let Some((key, value)) = token.split_once('=') else {
            return Err(ActionError::InvalidArguments);
        };
        match key {
            "base" => {
                if base.is_some() {
                    return Err(ActionError::InvalidArguments);
                }
                base = Some(parse_decimal_u16(value)?);
            }
            "target" => {
                if target.is_some() {
                    return Err(ActionError::InvalidArguments);
                }
                target = Some(parse_decimal_u16(value)?);
            }
            "template" => {
                if template.is_some() {
                    return Err(ActionError::InvalidArguments);
                }
                template = Some(Template::parse(value).ok_or(ActionError::UnsupportedTemplate)?);
            }
            _ => return Err(ActionError::InvalidArguments),
        }
    }
    let (Some(base_branch), Some(target_branch), Some(template)) = (base, target, template) else {
        return Err(ActionError::InvalidArguments);
    };
    NotesToDraftIntent::new(base_branch, target_branch, template)
}

fn parse_decimal_u16(value: &str) -> Result<u16, ActionError> {
    if value.is_empty() || value.len() > 5 || value.starts_with('+') || value.starts_with('-') {
        return Err(ActionError::InvalidArguments);
    }
    let mut parsed: u32 = 0;
    for byte in value.bytes() {
        if !byte.is_ascii_digit() {
            return Err(ActionError::InvalidArguments);
        }
        parsed = parsed
            .checked_mul(10)
            .and_then(|current| current.checked_add(u32::from(byte - b'0')))
            .ok_or(ActionError::InvalidArguments)?;
        if parsed > u32::from(u16::MAX) {
            return Err(ActionError::InvalidArguments);
        }
    }
    if parsed == 0 {
        return Err(ActionError::InvalidBranches);
    }
    Ok(parsed as u16)
}

/// Direct control route through the restricted host-language adapter.
pub fn plan_direct_control<S: BlockDevice>(
    store: &StorageService<S>,
    control: DirectControl<'_>,
) -> Result<ActionPlan, ActionError> {
    let intent = parse_restricted_script(control.script)?;
    build_plan(store, intent)
}

/// Validate approval and source freshness, then apply the local branch transaction.
pub fn execute_transaction<S: BlockDevice>(
    store: &mut StorageService<S>,
    plan: &ActionPlan,
    approval: &Approval,
) -> Result<BranchDiff, ActionError> {
    if approval.approver == 0
        || approval.plan_digest != plan.plan_digest
        || approval.source_digest != plan.source_digest
    {
        return Err(ActionError::ApprovalMismatch);
    }
    if plan.intent.base_branch == 0
        || plan.intent.target_branch == 0
        || plan.intent.base_branch == plan.intent.target_branch
    {
        return Err(ActionError::InvalidBranches);
    }
    if plan.draft_len == 0
        || usize::from(plan.draft_len) > MAX_DRAFT_BYTES
        || plan.draft_len as usize > SOURCE_OBJECT_MAX_BYTES
    {
        return Err(ActionError::DraftTooLarge);
    }
    let (current_source, source_len) = source_buffer_filled(store, plan.intent.base_branch)?;
    let current_digest = Sha256::digest(&current_source[..source_len]);
    if current_digest != plan.source_digest {
        return Err(ActionError::StaleSource);
    }
    let draft = plan.draft();
    if draft.len() != usize::from(plan.draft_len) || Sha256::digest(draft) != plan.draft_digest {
        return Err(ActionError::DraftTooLarge);
    }
    let base_object_count = match store.branch_object_count(ACTION_DOMAIN, plan.intent.base_branch)
    {
        Ok(count) => count,
        Err(StorageError::BranchNotFound) => return Err(ActionError::SourceMissing),
        Err(error) => return Err(ActionError::Storage(error)),
    };
    match store.branch_object_count(ACTION_DOMAIN, plan.intent.target_branch) {
        Ok(_) => return Err(ActionError::TargetExists),
        Err(StorageError::BranchNotFound) => {}
        Err(error) => return Err(ActionError::Storage(error)),
    }
    if base_object_count >= MAX_OBJECTS {
        return Err(ActionError::TargetExists);
    }
    store.clone_branch(
        ACTION_DOMAIN,
        plan.intent.base_branch,
        plan.intent.target_branch,
    )?;
    let _ = store.put_object(ACTION_DOMAIN, plan.intent.target_branch, DRAFT_NAME, draft)?;
    let target_object_count =
        store.branch_object_count(ACTION_DOMAIN, plan.intent.target_branch)?;
    let mut added_name = [0u8; 16];
    added_name[..DRAFT_NAME.len()].copy_from_slice(DRAFT_NAME);
    let mut diff = BranchDiff {
        base_branch: plan.intent.base_branch,
        target_branch: plan.intent.target_branch,
        base_object_count,
        target_object_count,
        added_name,
        added_name_len: DRAFT_NAME.len() as u8,
        added_digest: plan.draft_digest,
        added_len: u32::from(plan.draft_len),
        plan_digest: plan.plan_digest,
        diff_digest: [0u8; 32],
    };
    diff.diff_digest = diff_digest(&diff);
    Ok(diff)
}
