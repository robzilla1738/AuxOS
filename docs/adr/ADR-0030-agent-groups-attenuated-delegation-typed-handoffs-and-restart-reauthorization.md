# ADR-0030: Agent Groups, Attenuated Delegation, Typed Handoffs, Checkpoints, and Restart Reauthorization

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `AGENT` (Release 2)
- **Owners**: Agent Runtime & Capability Policy

## Problem

AGENT requires bounded agent-group orchestration with attenuated delegation, lease-based
agent scoping, typed handoff flow control, checkpoints, explicit reauthorization across
restart, exactly-once committed output, cascading stop controls, and reconciliation against
task-tree accounting and capability rights. Old authority must never revive after restart
or stop, queues and checkpoints must remain bounded and consistent, and every lifecycle
transition must balance ledger resources.

## Decision

1. **Groups, agents, and attenuated authority (`services/agents`)**:
   - Fixed bounds: `MAX_GROUPS = 4`, `MAX_AGENTS = 12`, `MAX_GROUP_AGENTS = 8`,
     `MAX_AGENT_DEPTH = 4`, up to four capability grants per agent. Every live agent owns
     exactly one live ledger task whose parent matches its agent parent; group ceilings are
     fixed at creation.
   - Top-level spawn requires grants that are subsets of the group ceiling; child spawn
     requires grants that are subsets of both the group ceiling and the live parent's
     rights/caps, and the parent must hold `Rights::DERIVE`. Failed transitions leave
     authority, queues, and ledger state unchanged.
   - Every agent-scoped call presents `Lease { agent, generation, token, epoch }`. Tokens are
     never reused, generations advance on reauthorization, epochs advance on restart, and
     stale/forged/revoked/mismatched/insufficient leases fail with distinct errors.
2. **Typed handoffs and bounded flow control**:
   - Closed `HandoffBody` enum (`Work`, `Result`, `Ack`, `Cancel`) with monotonic ids and
     bounded inboxes; enqueue to a full inbox returns `QueueFull` and records backpressure
     without mutation. Sends require `Rights::WRITE`, receives require `Rights::READ`,
     targets must be running in the same group, and FIFO order persists across checkpoints
     and restart.
3. **Checkpoints, restart, and explicit reauthorization**:
   - Per-agent checkpoints record generation, epoch, committed-output count, last handoff id,
     inbox state, and ledger task view; whole-service checkpoints snapshot core state keyed
     by monotonic checkpoint id.
   - `restart_from_checkpoint` advances epoch above live and checkpoint epochs, revokes every
     token, clears all agent rights/caps, and marks live agents `Interrupted`, while
     preserving durable committed outputs, queued handoffs, checkpoints, and accounting state.
     No path revives an old token.
   - Reauthorization is explicit and top-down: root reauthorization grants a subset of the
     group ceiling to an interrupted top-level agent; child reauthorization requires the
     parent's live `DERIVE` lease and grants only subsets of the parent's current
     rights/caps. Each grant issues a fresh token/generation, so reduced parent authority
     bounds child reauthorization.
4. **Committed output, stop cascades, and accounting reconciliation**:
   - `commit_output` stores one record per logical key in a bounded journal; duplicate keys
     are rejected before mutation, including after restart when the committed record was
     captured by a checkpoint.
   - `stop_agent` permits self-stop or stopping descendants (requiring `Rights::SIGNAL` for
     descendants), with root controls for interrupted/top-level subtrees; `stop_group`
     closes a group permanently. All stops cascade through descendants, clear slots, revoke
     tokens, drop queued handoffs touching stopped agents, fail corresponding ledger task
     subtrees (reclaiming memory/pinned/cache while preserving CPU charges on the nearest
     live ancestor), and invalidate cached checkpoints.
   - Memory/pinned allocations, frees, and CPU charges use the real
     `auxos-accounting-service::Ledger`; `accounting_audit` returns ledger reconciliation
     plus cross-checks (active tasks vs live agents, recorded vs ledger CPU, remaining
     allocations/reservations, `balanced`/`quiescent_clean`).
5. **Software scope**:
   - Deterministic allocation-free `no_std` model with no test-only branches, mocks, or
     fault hooks. Whole-service checkpoints snapshot an in-memory `CoreState`; integration
     with encrypted persistent storage, native kernel `CAPS` task handles, and supervised
     restarts remains future work.

## Rejected Alternatives

- **Allowing children to inherit or exceed parent/group authority**: Rejected; spawn and
  reauthorization enforce subset checks and require live parent `DERIVE`.
- **Preserving tokens across restart or reauthorizing implicitly**: Rejected; restart
  invalidates all tokens/authority and requires explicit reduced re-grants with new
  generations.
- **Non-typed or unbounded handoff queues**: Rejected; closed handoff enum, bounded inbox,
  FIFO ordering, and backpressure accounting preserve isolation and termination.
- **Removing agents without reconciling ledger tasks or invalidating checkpoints**: Rejected;
  stop cascades reclaim resources, drop affected queued handoffs, fail task subtrees, and
  invalidate checkpoints so stopped agents/authority cannot revive.
- **Deduplicating committed output only in memory**: Rejected; durable journal rejects
  duplicate keys before mutation and survives restart when captured.

## Invariant

- Every live agent maps 1:1 to a live ledger task; failed operations leave no orphan agent,
  task, token, or queue entry.
- Child rights/caps are always subsets of the parent's live authority and group ceiling;
  only running agents with current-epoch, current-generation, active tokens can mutate state.
- Restart revokes all tokens and leaves agents interrupted with no rights; old leases never
  become valid again; committed outputs survive and remain deduplicated.
- Stopping a subtree/group removes descendants, revokes tokens, drops touching handoffs,
  fails ledger subtrees, and invalidates checkpoints; closed groups/stopped agents cannot
  be reauthorized or respawned.
- Accounting reconciles: `active_tasks == 1 + live_agents`, `unexplained_cpu_ticks == 0`,
  and after all agents stop allocations/reservations are zero with root CPU matching
  recorded charges.

## Verification Method

- `cargo +stable fmt -p auxos-agents-service --check`,
  `cargo +stable clippy -p auxos-agents-service --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-agents-service --offline --locked -- --nocapture`
  exercise the contract drill printing
  `AGENT_DRILL status=pass parent_child_stop=1 restart_no_revived_authority=1 duplicate_output_prevented=1 allocation_charge_reconciled=1 flow_control_typed_handoffs=1 reauthorization=1`.
- `./build/verify.py verify-agent --out-dir target/verify-out/AGENT` runs the pin-gated
  AGENT verification suite (integration wiring in the root verifier).

## Migration Trigger

When supervised persistent runtime/storage and native kernel task handles are available:
replace the in-memory `SavedCheckpoint` snapshot with checkpoints serialized through
encrypted `services/storage`, and bind group stop/reauthorization controls to real kernel
`CAPS` task handles, IPC leases, and supervisor lifecycles. Preserve epoch/generation
tokens, revocation, output-journal deduplication, checkpoint invalidation, and ledger
reconciliation rules; retain the host contract drill as regression coverage.
