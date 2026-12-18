//! Per-task capability handles gating VM-preview syscalls.
//!
//! Every task carries a fixed-size handle table. Preview syscalls check that the calling
//! task holds a live grant for the required capability instead of trusting a task-kind
//! check alone. Handles encode `(generation << 8) | slot`, and revocation bumps the slot
//! generation so stale handles can never be reused.

/// Maximum number of capability handles per task.
pub(crate) const MAX_HANDLES: usize = 8;
/// The single right carried by preview grants today (an explicit use right).
pub(crate) const RIGHT_USE: u8 = 1;

/// Capability kinds used by the VM preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapKind {
    BlockRead,
    BlockWrite,
    DisplayPresent,
    InputRead,
    Clock,
    Random,
    Net,
}

impl CapKind {
    /// Stable object identifier bound into every grant of this kind.
    pub(crate) const fn object(self) -> u32 {
        match self {
            Self::BlockRead | Self::BlockWrite => 1,
            Self::DisplayPresent => 2,
            Self::InputRead => 3,
            Self::Clock => 4,
            Self::Random => 5,
            Self::Net => 6,
        }
    }
}

/// One granted capability: kind, object id, and rights bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Capability {
    pub(crate) kind: CapKind,
    pub(crate) object: u32,
    pub(crate) rights: u8,
}

impl Capability {
    /// Construct a use-only grant for `kind`.
    pub(crate) const fn use_only(kind: CapKind) -> Self {
        Self {
            kind,
            object: kind.object(),
            rights: RIGHT_USE,
        }
    }
}

/// One handle-table slot with its generation counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HandleSlot {
    pub(crate) cap: Option<Capability>,
    pub(crate) generation: u32,
}

/// Fixed-size per-task handle table.
pub(crate) type HandleTable = [HandleSlot; MAX_HANDLES];

/// An unused slot with generation zero.
pub(crate) const EMPTY_SLOT: HandleSlot = HandleSlot {
    cap: None,
    generation: 0,
};

/// A table with no grants.
pub(crate) const EMPTY_TABLE: HandleTable = [EMPTY_SLOT; MAX_HANDLES];

const FIRST_GENERATION: u32 = 1;
const GENERATION_MASK: u32 = 0x00FF_FFFF;

/// Grant `cap`, returning its handle. Reuses an existing identical grant when present.
pub(crate) fn grant(table: &mut HandleTable, cap: Capability) -> Option<u32> {
    for (index, slot) in table.iter().enumerate() {
        if let Some(existing) = slot.cap
            && existing == cap
        {
            let generation = slot.generation & GENERATION_MASK;
            return Some((generation << 8) | index as u32);
        }
    }
    for (index, slot) in table.iter_mut().enumerate() {
        if slot.cap.is_none() {
            let current = slot.generation & GENERATION_MASK;
            let generation = if current == 0 {
                FIRST_GENERATION
            } else {
                current
            };
            slot.generation = generation;
            slot.cap = Some(cap);
            return Some((generation << 8) | index as u32);
        }
    }
    None
}

/// Resolve `handle` if its slot is occupied and its generation still matches.
pub(crate) fn lookup(table: &HandleTable, handle: u32) -> Option<Capability> {
    let index = (handle & 0xFF) as usize;
    let generation = (handle >> 8) & GENERATION_MASK;
    let slot = table.get(index)?;
    if generation == 0 || (slot.generation & GENERATION_MASK) != generation {
        return None;
    }
    slot.cap
}

/// True when `table` holds a live use-right grant for `kind`.
pub(crate) fn has(table: &HandleTable, kind: CapKind) -> bool {
    table.iter().any(|slot| {
        matches!(
            slot.cap,
            Some(cap) if cap.kind == kind && cap.rights & RIGHT_USE != 0
        )
    })
}

/// Revoke every grant, bumping each revoked slot's generation to invalidate old handles.
pub(crate) fn revoke_all(table: &mut HandleTable) {
    for slot in table.iter_mut() {
        if slot.cap.take().is_some() {
            let current = slot.generation & GENERATION_MASK;
            let next = current.wrapping_add(1) & GENERATION_MASK;
            slot.generation = if next == 0 { FIRST_GENERATION } else { next };
        }
    }
}

/// Kernel-static capability manifest for a task kind.
pub(crate) fn for_kind(kind: u64) -> HandleTable {
    let mut table = EMPTY_TABLE;
    #[cfg(feature = "vm-preview")]
    {
        if kind == crate::process::VM_PREVIEW_KIND {
            let grants = [
                CapKind::BlockRead,
                CapKind::BlockWrite,
                CapKind::DisplayPresent,
                CapKind::InputRead,
                CapKind::Clock,
                CapKind::Random,
                CapKind::Net,
            ];
            for kind in grants {
                let _ = grant(&mut table, Capability::use_only(kind));
            }
        }
    }
    #[cfg(not(feature = "vm-preview"))]
    let _ = kind;
    table
}

/// Verify grant/lookup/revocation semantics without any shared state.
#[cfg(feature = "vm-preview")]
pub(crate) fn selftest() -> bool {
    let mut table = EMPTY_TABLE;
    if has(&table, CapKind::BlockRead)
        || has(&table, CapKind::Random)
        || has(&table, CapKind::Net)
    {
        return false;
    }
    let Some(handle) = grant(&mut table, Capability::use_only(CapKind::BlockRead)) else {
        return false;
    };
    if lookup(&table, handle).map(|cap| cap.kind) != Some(CapKind::BlockRead) {
        return false;
    }
    if lookup(&table, handle.wrapping_add(1)).is_some() {
        return false;
    }
    if lookup(&table, handle ^ (1 << 8)).is_some() {
        return false;
    }
    if !has(&table, CapKind::BlockRead) || has(&table, CapKind::DisplayPresent) {
        return false;
    }
    let duplicate = grant(&mut table, Capability::use_only(CapKind::BlockRead));
    if duplicate != Some(handle) {
        return false;
    }
    revoke_all(&mut table);
    if has(&table, CapKind::BlockRead) || lookup(&table, handle).is_some() {
        return false;
    }
    let preview = for_kind(crate::process::VM_PREVIEW_KIND);
    let required = [
        CapKind::BlockRead,
        CapKind::BlockWrite,
        CapKind::DisplayPresent,
        CapKind::InputRead,
        CapKind::Clock,
        CapKind::Random,
        CapKind::Net,
    ];
    if !required.iter().all(|kind| has(&preview, *kind)) {
        return false;
    }
    let grant_count = preview.iter().filter(|slot| slot.cap.is_some()).count();
    if grant_count != required.len() {
        return false;
    }
    if for_kind(0) != EMPTY_TABLE {
        return false;
    }
    let mut table = EMPTY_TABLE;
    let no_rights = Capability {
        kind: CapKind::Clock,
        object: CapKind::Clock.object(),
        rights: 0,
    };
    let Some(no_rights_handle) = grant(&mut table, no_rights) else {
        return false;
    };
    if has(&table, CapKind::Clock) || lookup(&table, no_rights_handle) != Some(no_rights) {
        return false;
    }
    let Some(second) = grant(&mut table, Capability::use_only(CapKind::Clock)) else {
        return false;
    };
    if lookup(&table, second).map(|cap| cap.kind) != Some(CapKind::Clock)
        || !has(&table, CapKind::Clock)
    {
        return false;
    }
    let mut roll = EMPTY_TABLE;
    roll[0].generation = GENERATION_MASK;
    let Some(wrapped) = grant(&mut roll, Capability::use_only(CapKind::InputRead)) else {
        return false;
    };
    if lookup(&roll, wrapped).map(|cap| cap.kind) != Some(CapKind::InputRead) {
        return false;
    }
    revoke_all(&mut roll);
    if lookup(&roll, wrapped).is_some() || has(&roll, CapKind::InputRead) {
        return false;
    }
    let Some(after) = grant(&mut roll, Capability::use_only(CapKind::InputRead)) else {
        return false;
    };
    let carried = (after >> 8) & GENERATION_MASK;
    if carried != FIRST_GENERATION {
        return false;
    }
    if lookup(&roll, after).map(|cap| cap.kind) != Some(CapKind::InputRead) {
        return false;
    }
    true
}
