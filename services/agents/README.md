# AuxOS Release 2 — Agent Groups and Lifecycle Service (`services/agents`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` fixed-capacity orchestration
service implementing task **AGENT** (Release 2): bounded agent groups, attenuated delegation,
typed handoff flow control, checkpoints, explicit reauthorization across restart, exactly-once
committed output, and cascading stop controls reconciled against the task-tree accounting
ledger (`services/accounting`) and capability rights (`kernel/caps`).

## Software Scope

This crate is deterministic, allocation-free behavior over fixed arrays:

- **Groups and agents**: up to `MAX_GROUPS = 4`, `MAX_AGENTS = 12`, `MAX_GROUP_AGENTS = 8`
  per group and delegation depth `MAX_AGENT_DEPTH = 4`. Every live agent owns one ledger task
  whose parent matches its agent parent; top-level agents and the accounting root are the
  containment boundary.
- **Delegation authority**: each agent carries `Rights` plus up to `MAX_CAPS_PER_AGENT = 4`
  `CapGrant` entries. Group ceilings are fixed at creation. Top-level grants must be subsets
  of the group ceiling; child grants must be subsets of both the group ceiling and the live
  parent's rights/caps, and the parent needs `Rights::DERIVE`. A failed transition does not
  mutate authority, queues or ledger state (a rejected handoff send only increments
  backpressure telemetry).
- **Leases**: every agent-scoped call presents `Lease { agent, generation, token, epoch }`.
  Tokens are never reused, generations bump on reauthorization, and epochs bump on restart.
  Validation rejects stale epoch, missing/stopped agent, interrupted state, stale generation,
  revoked/mismatched token, and missing rights with distinct errors.
- **Typed handoffs and flow control**: `HandoffBody` is a closed enum (`Work`, `Result`,
  `Ack`, `Cancel`) carried in `Handoff` with monotonic `HandoffId`. Each agent inbox is
  bounded by the group queue capacity (1..=4). Enqueue to a full inbox returns `QueueFull`
  and counts a backpressure event; draining reopens capacity. Receive requires `Rights::READ`,
  send requires `Rights::WRITE`, targets must be running and in the same group, and FIFO order
  is preserved across checkpoints/restart.
- **Checkpoints**: `checkpoint_agent` records an explicit per-agent watermark (generation,
  epoch, committed-output count, last handoff ID, inbox length, ledger `TaskView`).
  `capture_checkpoint` reconciles the ledger and snapshots the whole core state keyed by
  monotonic `CheckpointId`.
- **Restart and reauthorization**: `restart_from_checkpoint` advances the epoch above both
  the live and checkpoint epochs, revokes every token, clears agent rights/caps, and marks
  every live agent `Interrupted`. It preserves durable committed outputs, queued handoffs,
  per-agent checkpoints and accounting state. Old leases fail (`StaleEpoch`,
  `AgentNotRunning`, `StaleGeneration`); there is no path that revives a token.
  Reauthorization is explicit and top-down: `reauthorize_root` grants a top-level interrupted
  agent a subset of its active group ceiling; `reauthorize_child` requires the parent's live
  `DERIVE` lease and grants only a subset of the parent's *current* rights/caps. Each grant
  issues a fresh token and generation, so an old lease never becomes valid again and reduced
  parent grants bound child reauthorization. Group, agent, token, handoff, and output ID
  generators stay monotonic across checkpoint restore, so IDs issued after a snapshot are
  never reissued to restored state.
- **Committed output**: `commit_output(lease, key, digest)` stores one record per logical key
  in a bounded output journal. A repeated key returns `DuplicateOutput` before mutation,
  including after restart when the committed record was captured by the checkpoint.
- **Stop controls**: `stop_agent(lease, target, reason)` permits self-stop or stopping a
  descendant (requires `Rights::SIGNAL` for descendants). `stop_agent_as_root` is the service
  root control usable on interrupted/top-level subtrees. `stop_group` closes a group
  permanently and stops every member. All three cascade through descendants: every stopped
  agent slot is cleared, active tokens are revoked, queued handoffs from/to stopped agents
  are dropped and counted, the corresponding ledger task subtrees are failed (reclaiming
  memory/pinned/cache and preserving CPU charges on the nearest live ancestor), and all
  cached checkpoints are invalidated so an older snapshot cannot revive stopped agents,
  revoked authority or duplicate output state.
- **Accounting reconciliation**: allocations (`allocate_memory`, `allocate_pinned`), frees,
  and CPU charges use the real `auxos-accounting-service::Ledger` task tree. `accounting_audit`
  returns ledger `Reconciliation` plus cross-checks: active task count vs live agents,
  recorded CPU charges vs ledger root CPU (unexplained charge), remaining allocation bytes,
  outstanding reservations, and `balanced` / `quiescent_clean` flags. After stopping every
  agent, a clean service has exactly the root task, zero allocations/reservations, and root
  CPU charge equal to all recorded CPU ticks.

The crate has no model, network, filesystem, allocator or clock dependency and links only the
workspace accounting ledger and capability `Rights` types.

## Public API Summary

- Lifecycle: `AgentService::new`, `create_group`, `group_view`, `spawn_root_agent`,
  `spawn_child_agent`, `agent_view`, `checkpoint_agent`, `capture_checkpoint`,
  `restart_from_checkpoint`, `reauthorize_root`, `reauthorize_child`.
- Communication: `send_handoff`, `receive_handoff` with `HandoffBody` / `HandoffKind`.
- Effects/accounting: `commit_output`, `output_view`, `allocate_memory`, `free_memory`,
  `allocate_pinned`, `free_pinned`, `charge_cpu`, `accounting_audit`.
- Stop controls: `stop_agent`, `stop_agent_as_root`, `stop_group`.
- Introspection: `epoch`, `stats`, `active_agent_count`, `committed_output_count`,
  `pending_handoff_count`.

Errors are structured `AgentError` values (`Display` included) and all public types derive
`Debug`. No production `unwrap`, `expect`, `panic` or unsafe code is used.

## Invariants

1. A live agent has exactly one live ledger task; a failed operation never leaves an orphan
   agent, task, token or queue entry.
2. Child rights and capability grants are always subsets of the parent's live authority and
   the group ceiling; attenuation is checked at spawn and reauthorization.
3. Only agents in `Running` state with a current-epoch, current-generation, active token can
   mutate state, send/receive handoffs, allocate, charge, commit, checkpoint or spawn.
4. Restart increments the epoch monotonically, revokes every token and leaves all live agents
   `Interrupted` with no rights/caps. Consumed checkpoints are removed; all other checkpoints
   are invalidated on restart and on stop.
5. Committed output keys are unique forever within the retained journal; duplicate keys are
   rejected. Outputs survive agent stops and (when captured) restarts.
6. Stopping a subtree or group removes all descendant agents, revokes their tokens, drops
   pending handoffs touching them, fails their ledger task tree, and invalidates checkpoints.
   A stopped agent or closed group cannot be reauthorized or respawned.
7. Ledger reconciliation always balances: `active_tasks == 1 + live_agents`,
   `unexplained_cpu_ticks == 0`; when no agents remain, `remaining_allocation_bytes == 0`,
   reservations are zero and `root_charged.cpu == expected_cpu_ticks`.

## Verification

```sh
cargo +stable clippy -p auxos-agents-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-agents-service --offline --locked -- --nocapture
```

The contract drill prints:

```
AGENT_DRILL status=pass parent_child_stop=1 restart_no_revived_authority=1 duplicate_output_prevented=1 allocation_charge_reconciled=1 flow_control_typed_handoffs=1 reauthorization=1
```

Coverage: attenuation at group and parent edges, typed handoff ordering and bounded-queue
backpressure, per-agent and whole-service checkpoints, restart interrupting parent and child
with all old/forged leases rejected, top-down reduced reauthorization, preserved pending
handoffs, duplicate output rejection after restart, parent/child/group cascading stops with
memory/pinned reclamation and CPU preservation, checkpoint invalidation, root stop of
interrupted subtrees, and clean accounting reconciliation.

## Temporary Scaffolding / Removal Plan

The service is production policy code with no test-only branches or mocks. The whole-service
checkpoint currently stores an in-memory `CoreState` snapshot because Release 2 agent control
is deterministic and host-tested; when native supervision and persistent storage are wired,
replace `SavedCheckpoint` with checkpoints serialized through the encrypted storage service
(`services/storage`) while retaining the same epoch/generation tokens, revocation, output
journal, and invalidation rules. Wire group stop/reauthorization controls to real kernel
`CAPS` task handles and supervisor lifecycles, and keep this crate's lease validation,
bounded queues, and ledger reconciliation as the policy core. The contract drill remains as a
host regression test.
