//! Executable SMP decision model and deterministic cross-core interleaving script.
//!
//! The script is a concrete serialized linearization of authority/IPC operations tagged with
//! the logical core that executes each decision in the live QEMU SMP selftest. Every expected
//! decision in this table is checked against both the `SPEC` executable authority model and
//! the zero-allocation kernel model in host differential tests before the kernel compares
//! live decisions against this model on two running cores.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Opaque handle representation used by the scripted decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptHandle {
    pub slot: u16,
    pub generation: u16,
}

/// Object kind subset used by the scripted decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptKind {
    Memory,
    Endpoint,
}

/// IPC transfer mode used by the scripted decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptMode {
    Copy,
    Move,
}

/// Structured script operations; kernel and host tests translate each to their authority API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptOp {
    IssueRoot {
        task: u16,
        kind: ScriptKind,
        rights: u8,
    },
    CreateTask {
        parent: u16,
        budget_limit: u64,
        bootstrap_source: Option<ScriptHandle>,
        bootstrap_rights: u8,
    },
    Derive {
        task: u16,
        source: ScriptHandle,
        rights: u8,
    },
    Send {
        sender: u16,
        endpoint: ScriptHandle,
        payload: ScriptHandle,
        mode: ScriptMode,
    },
    Revoke {
        task: u16,
        handle: ScriptHandle,
    },
    Receive {
        receiver: u16,
        endpoint: ScriptHandle,
    },
    Admit {
        task: u16,
        handle: ScriptHandle,
        rights: u8,
        cost: u64,
    },
    ReclaimRevoked,
    KillTask {
        task: u16,
    },
    ReclaimTask {
        task: u16,
    },
}

/// Expected decision tag for one script step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedDecision {
    Ok(&'static str),
    Err(&'static str),
}

/// One scripted decision executed on a logical core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptStep {
    pub core: u8,
    pub op: ScriptOp,
    pub expected: ExpectedDecision,
}

pub const SCRIPT_LEN: usize = 16;
/// Rights bit mask READ | WRITE | DERIVE | TRANSFER | REVOKE (bit values match authority model).
pub const RIGHTS_READ_WRITE_TRANSFER: u8 = 0x01 | 0x02 | 0x10;
/// Rights bit mask READ | DERIVE | TRANSFER | REVOKE.
pub const RIGHTS_BRANCH: u8 = 0x01 | 0x08 | 0x10 | 0x20;
/// Rights bit mask READ | TRANSFER.
pub const RIGHTS_LEAF: u8 = 0x01 | 0x10;
/// Rights bit mask ALL (0xFF).
pub const RIGHTS_ALL: u8 = 0xFF;

const H_MEM0: ScriptHandle = ScriptHandle {
    slot: 0,
    generation: 1,
};
const H_EP0: ScriptHandle = ScriptHandle {
    slot: 1,
    generation: 1,
};
const H_MEM1: ScriptHandle = ScriptHandle {
    slot: 1,
    generation: 1,
};
const H_BRANCH0: ScriptHandle = ScriptHandle {
    slot: 2,
    generation: 1,
};
const H_LEAF0: ScriptHandle = ScriptHandle {
    slot: 3,
    generation: 1,
};
const H_BRANCH1: ScriptHandle = ScriptHandle {
    slot: 2,
    generation: 1,
};
const H_T1_EP: ScriptHandle = ScriptHandle {
    slot: 0,
    generation: 1,
};

/// Deterministic interleaving script; test decisions alternate cores while setup runs on core 0.
pub const SCRIPT: [ScriptStep; SCRIPT_LEN] = [
    ScriptStep {
        core: 0,
        op: ScriptOp::IssueRoot {
            task: 0,
            kind: ScriptKind::Memory,
            rights: RIGHTS_ALL,
        },
        expected: ExpectedDecision::Ok("RootIssued"),
    },
    ScriptStep {
        core: 0,
        op: ScriptOp::IssueRoot {
            task: 0,
            kind: ScriptKind::Endpoint,
            rights: RIGHTS_ALL,
        },
        expected: ExpectedDecision::Ok("RootIssued"),
    },
    ScriptStep {
        core: 0,
        op: ScriptOp::CreateTask {
            parent: 0,
            budget_limit: 4,
            bootstrap_source: Some(H_EP0),
            bootstrap_rights: RIGHTS_READ_WRITE_TRANSFER,
        },
        expected: ExpectedDecision::Ok("TaskCreated"),
    },
    ScriptStep {
        core: 0,
        op: ScriptOp::IssueRoot {
            task: 1,
            kind: ScriptKind::Memory,
            rights: RIGHTS_ALL,
        },
        expected: ExpectedDecision::Ok("RootIssued"),
    },
    ScriptStep {
        core: 0,
        op: ScriptOp::Derive {
            task: 0,
            source: H_MEM0,
            rights: RIGHTS_BRANCH,
        },
        expected: ExpectedDecision::Ok("Derived"),
    },
    ScriptStep {
        core: 0,
        op: ScriptOp::Derive {
            task: 0,
            source: H_BRANCH0,
            rights: RIGHTS_LEAF,
        },
        expected: ExpectedDecision::Ok("Derived"),
    },
    ScriptStep {
        core: 0,
        op: ScriptOp::Derive {
            task: 1,
            source: H_MEM1,
            rights: RIGHTS_LEAF,
        },
        expected: ExpectedDecision::Ok("Derived"),
    },
    ScriptStep {
        core: 0,
        op: ScriptOp::Send {
            sender: 0,
            endpoint: H_EP0,
            payload: H_LEAF0,
            mode: ScriptMode::Move,
        },
        expected: ExpectedDecision::Ok("TransferQueued"),
    },
    ScriptStep {
        core: 1,
        op: ScriptOp::Revoke {
            task: 0,
            handle: H_BRANCH0,
        },
        expected: ExpectedDecision::Ok("Revoked"),
    },
    ScriptStep {
        core: 0,
        op: ScriptOp::Receive {
            receiver: 0,
            endpoint: H_EP0,
        },
        expected: ExpectedDecision::Ok("TransferRejectedRevoked"),
    },
    ScriptStep {
        core: 1,
        op: ScriptOp::Admit {
            task: 0,
            handle: H_LEAF0,
            rights: 0x01,
            cost: 1,
        },
        expected: ExpectedDecision::Err("GrantRevoked"),
    },
    ScriptStep {
        core: 0,
        op: ScriptOp::ReclaimRevoked,
        expected: ExpectedDecision::Ok("RevocationsReclaimed"),
    },
    ScriptStep {
        core: 1,
        op: ScriptOp::Admit {
            task: 0,
            handle: H_MEM0,
            rights: 0x01,
            cost: 1,
        },
        expected: ExpectedDecision::Ok("Admitted"),
    },
    ScriptStep {
        core: 1,
        op: ScriptOp::Send {
            sender: 1,
            endpoint: H_T1_EP,
            payload: H_BRANCH1,
            mode: ScriptMode::Move,
        },
        expected: ExpectedDecision::Ok("TransferQueued"),
    },
    ScriptStep {
        core: 0,
        op: ScriptOp::KillTask { task: 1 },
        expected: ExpectedDecision::Ok("TaskKilled"),
    },
    ScriptStep {
        core: 1,
        op: ScriptOp::ReclaimTask { task: 1 },
        expected: ExpectedDecision::Ok("TaskReclaimed"),
    },
];

/// Return a script step by index.
pub const fn step(index: usize) -> Option<ScriptStep> {
    if index < SCRIPT_LEN {
        Some(SCRIPT[index])
    } else {
        None
    }
}
