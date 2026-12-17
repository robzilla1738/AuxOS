# Implement AuxOS

You are implementing a new operating system. Read **AuxOS-Roadmap.md** and **auxos.graph.json** together. Preserve the product vision, trust boundaries, acceptance criteria and repository instructions. Treat the roadmap as design intent and the graph as the initial work breakdown. The repository and test results determine what is actually implemented.

## Start

1. Inspect the working tree and applicable instructions. Preserve existing changes. Keep this handoff in a dedicated planning directory. Work in the intended OS repository. If no project exists, initialize the Rust workspace there.
2. Use Python 3.10 or newer in this directory. Run `python3 ready.py --state state.empty.json` and `python3 ready.py --show BASE`. The first command validates the graph. The second prints the first work unit. Establish build inputs, tests, machine definitions and evidence storage under BASE.
3. Copy the empty ledger to a working state file. Use `python3 ready.py --state state.json` after each verified change. Start any ready work whose resources are available. Prefer items that unblock multiple descendants. Coordinate edits to shared files and isolate competing implementations.
4. Implement real behavior. Decompose a large task into smaller changes with named invariants, dependencies and observable tests. Keep the parent open until the entire acceptance condition holds. Use the suggested paths as ownership boundaries, adapting them to the repository.
5. Continue through the graph whenever prerequisites pass. If a toolchain, physical target or credential is unavailable, record the exact missing dependency and continue other work. Use simulations for development and label them explicitly. Do not mark a physical test complete on emulation.

## What earns a pass

- Use all applicable requirements from the roadmap, including the scorecard, and the task-specific acceptance text. Resolve discrepancies by keeping the stronger requirement and documenting the decision. Preserve prior gates and the original benchmark inputs.
- Include real code, positive and negative tests, recovery behavior, reproducible build instructions and evidence. Include documentation for interfaces and a removal plan for temporary scaffolding. Keep privileged mocks, placeholder returns and bypasses out of production builds.
- Separate implementation from evaluation. Verify on a clean revision using a protected harness. Preserve raw logs, test seeds, binary hashes, machine and model versions, known assumptions and a review summary. Use a second implementation or independent check where practical.
- Keep deployment, signing and external publication outside routine implementation. Test these paths with dedicated fixtures and test keys. Never infer authority over real systems, data or signing keys from this plan.
- A green check from the helper establishes graph consistency and file integrity only. It cannot verify the truth of evidence, source freshness, reviewer independence or authorization. Verify those separately. No OS functionality ships in this starter package.

## Evidence ledger

For every accepted task, add a record under its ID in the working ledger’s `passed` object. Keep the graph and roadmap hashes. The following record shows field meanings only.

```json
{
  "revision": "<immutable source revision>",
  "environment": "<toolchain, target, device and firmware if relevant>",
  "command": "<reproduction command>",
  "review": "<independent verdict and reference>",
  "artifact": "evidence/BASE/report.json",
  "sha256": "<lowercase SHA-256 of the evidence file>"
}
```

Keep evidence files under the ledger directory. Reference the raw outputs and their hashes in each report. Remove a pass and all dependent passes when an input changes in a way that could invalidate them. Recheck older evidence against the merged revision before each gate. For a changed graph or roadmap, regenerate the two SHA-256 fields only after review and revalidation. If no task is ready and every task is reviewed, rerun the integrated release checks before reporting completion.

## Handoff between runs

Record the source revision, working ledger location, ready IDs, in-progress changes, unresolved decisions, failing reproduction commands and next executable action. Keep blocked work outside the passed ledger. Describe measured results separately from proposed targets. End each run with a resumable state, preserving all pending work.
