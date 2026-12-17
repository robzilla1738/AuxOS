# AuxOS | Moonshot roadmap

**AI implementation edition · Rust / Rune / WebAssembly**

Build a computer where a person can delegate a task, explore alternatives and keep control of the outcome. The kernel, user services, desktop and intelligence runtime are one design with distinct trust boundaries.

## Start here

In the handoff package, read START-HERE.md and load auxos.graph.json. For standalone use, read section 17 and the task appendix. Run the available tasks in dependency order. All thresholds are design targets, and no task is assumed complete.

---

## 02 · What makes AuxOS worth building

*Product vision*

> Give people a computer where they can run competing solutions side by side, inspect the differences and keep the best parts of each. Give agents a private branch for every attempt.

**The first signature experience**  
“Compare two fixes for the slow startup in my project. Run the tests, show me the tradeoffs and prepare a release. Keep it local until I approve publication.”

### One desk, three branches

**01 · Select**  
The user drops a project onto the Rune desktop. AuxOS pins a snapshot and displays the files, test command, allowed changes and local compute budget. No cloud service or repository write access is implied.

**02 · Explore**  
Two workers get separate writable branches and the same read-only input. A third process runs a pinned benchmark on both builds. The workers cannot change the scoring rules or read each other’s scratch data.

**03 · Compare**  
Rune lines up the diffs, actual traces, regressions and energy used. Selecting a claim opens its evidence. The user edits either result directly, combines changes or discards both. A change invalidates stale evidence.

**04 · Commit**  
The chosen branch merges only if the base is still current. Publication is a separate action. A system-owned panel shows the exact artifact and destination. The user can stop before dispatch and inspect the receipt afterward.

### Why build an operating system for this?

A desktop assistant can propose a patch. AuxOS can give each attempt a private storage history, a CPU and device budget, a surface, and a lifetime that ends across every delegated process. The same controls apply to a handwritten tool, a remote collaborator or a model.

**The acceptance test**  
Disconnect the network, stop both agents and reopen the project. The evidence, editable work and manual controls must still be there. A person should be able to finish the job.

---

## 03 · Six releases, one rising standard

*Program map*

> Each release gathers evidence from a set of dependent tasks. Run any task whose prerequisites pass. Only the integration gates are sequential. The work behind them can overlap.

| Gate | Release | Evidence |
| --- | --- | --- |
| G0 | First light | Native Rune, isolated processes and revocable grants |
| G1 | Living desktop | Physical workstation, durable edits and recovery |
| G2 | Agents with real limits | Local inference, bounded delegation and GPU accounting |
| G3 | Intent becomes the desktop | Composed tools, collaboration and qualified accelerators |
| G4 | AuxOS builds AuxOS | Reproducible self-hosting and controlled improvement |
| G5 | Beyond one machine | Portable work, distributed compute and verified migration |

### What depends on what

**Machine**  
Boot, address spaces and message passing lead to restartable services. Storage recovery, device isolation and input ownership must work before real user data moves onto the machine.

**Experience**  
Run Rune and the task protocol on a development host alongside kernel bring-up. Move those same tests onto AuxOS. Retire the host from the release path as each native gate passes.

**Intelligence**  
Start with a scripted planner, then substitute a local model. The model can change which plan wins. Authorization, budgets and recovery must behave identically.

**Reading guide**  
Pages 4–10 define the architecture. Pages 11–16 give release gates. Pages 17–19 turn them into a dispatch procedure, a scorecard and engineering rules. Page 20 lists technical references.

---

## 04 · Where each decision belongs

*System architecture*

> Build a new Rust capability microkernel. Keep model choice, desktop policy and file formats in replaceable processes. Every agent gets an identity and a bill for the resources it consumes.

### The proposed boundary

**Hardware + boot**  
Begin with x86-64, UEFI and a versioned boot handoff. Use QEMU with a fixed virtual machine definition and one physical reference board. The loader verifies the image and passes a memory map, boot measurements and device descriptions.

**Microkernel**  
Own address spaces, page frames, threads, scheduling contexts, IPC endpoints, notifications, interrupt routing, capability tables and device memory mappings. Keep the syscall surface small and versioned. Use no_std Rust with reviewed assembly boundaries. [03]

**System services**  
A bootstrap supervisor distributes the initial handles and drops surplus rights. Separate services manage storage, drivers, networking, credentials, identity, task policy, update and recovery. Grant independent restart domains to services with different failure costs.

**Human control**  
A minimal compositor and input router own focus, trusted prompts and secure attention. The Rune desktop owns workspaces, search and interaction. A crashed shell must leave an independent recovery surface reachable.

**Components**  
Put each untrusted principal in an isolated process. Prefer Wasm components with typed imports for portability. Use native Rust processes for drivers, latency-sensitive tools and model engines. Keep both behind the same service protocols. [06, 07]

### Two contracts that can evolve separately

The kernel enforces rights on local objects. User services interpret a versioned task description that records purpose, inputs, permitted changes and limits. An agent is a supervised process group with that contract. A model update never requires a new syscall.

**Trust follows the claim**  
For memory isolation, account for the loader, kernel, hardware and DMA configuration. For approval integrity, add the input path, prompt renderer, policy and executor. Publish both lists per build.

---

## 05 · Make delegation precise

*Architecture / Authority*

> Every handle answers which object and which operations. Every task answers on whose behalf, for how long, at what cost and under whose power to stop it.

### Kernel rules

**Issue**  
A handle indexes a process-local slot with a generation, object reference and rights. A copied integer carries no authority in another process. Only a valid issuing operation can install a slot. Define exhaustion and generation wrap behavior. [04, 05]

**Transfer**  
Distinguish move, copy and derive. Require a transfer right and an accepting endpoint. Reserve receiving capacity first, then commit the whole message or leave the sender unchanged. Track the parent grant of every delegated handle.

**Attenuate**  
Child rights must be a subset of the parent’s. Charge descendants to the same budget tree. Reserve a child’s allocation atomically, so two siblings cannot both spend the last unit. Bound outstanding objects and delegation depth.

**Revoke**  
Invalidate the branch at one ordered event. Reject subsequent admissions through any descendant, including queued transfers. Walk and reclaim resources asynchronously. Keep this decision distinct from the slower work of stopping execution.

### Define what “stopped” means

A revocation receipt records when new work was barred. A separate completion record covers CPU threads parked, mappings removed, stale address translations flushed on every core, device work drained or reset and memory cleared before reuse. Quarantine a device that cannot confirm completion.

Already observed bytes and actions already accepted by another service can outlive a grant. Use snapshots, short-lived sessions, isolated workers and explicit release of outputs. A separate valid grant to the same object remains valid.

**First proof obligation**  
Model derive, move, send, revoke, process death and slot reuse as state transitions. Show rights never increase along a lineage and no call admitted after revocation succeeds through that lineage. Compare the same histories against the kernel.

---

## 06 · From a sentence to a receipt

*Architecture / Intent*

> The planner may be wrong. Build a deterministic executor that can still answer what was permitted, what actually happened and what remains uncertain.

### The task contract

**Inputs**  
Record principal, originating session, purpose, pinned object versions, allowed readers and a unique task ID. Treat text from files, tools and models as data. Resolve an ambiguous target through a picker before planning continues.

**Plan**  
Describe a directed graph of typed actions. Each declares inputs, outputs, possible side effects, deadlines, maximum spend and a cancellation rule. Reject cycles unless expressed as supervised loops with finite bounds and a stop condition.

**Authority**  
Intersect existing grants, user or organization policy and the task request. Missing rights trigger a smaller plan or an explicit request to the grant holder. Track data origins through derived artifacts. Reading a private input and holding a network handle never by themselves authorize its release.

**Preview**  
Run local writes on a branch. Bind approval to the canonical plan digest, payload, destination identity, current input versions, expiry and policy version. Recheck at dispatch. If any bound value changes, invalidate the approval.

### A send that survives a crash

The executor records a durable pending operation and stable operation ID before contacting an external provider. It checks the grant at the dispatch boundary. A confirmed reply becomes a receipt. A lost reply becomes “outcome unknown.” Query the provider for status or retry only under its documented deduplication guarantee.

When reconciliation is impossible, show what may have happened and require a person to decide. A local rollback does not retract a publication. Model any compensating action as a new authorized task.

**Test the difficult interval**  
In a simulated publish, cut power immediately after acceptance and before the receipt is stored. Recovery must show one confirmed publication or an explicit unknown outcome. A second unconditional publication fails the release.

---

## 07 · A desktop people can trust

*Architecture / Rune*

> Make the workspace the stable object. A person can move between a canvas, an outline, a command palette and a generated tool without losing selection, undo history or control.

### Own the platform port

Rune’s upstream project is pre-release. Pin a single revision. Its headless tooling, window interfaces and CPU rasterizer are useful starting points. An AuxOS target still needs a user runtime, platform bindings, text and font access, input, timing, surfaces, and a tested presentation path. [01, 02]

**Host fixture**  
On a supported host, capture a small reference view with fixed fonts and time. Audit the reachable dependency graph for OS assumptions. Cross-compile one text-and-button scene and report every missing runtime call.

**Native path**  
Bring up an AuxOS user-space Rust target, allocator, synchronization, clock and event loop. Feed a bounded Rune paint list into a CPU surface. Use a separately mapped display buffer, explicit ownership transfer and completion fences.

**Accelerated path**  
Implement the selected graphics API or a Rune backend over the native driver. Compare semantic trees and raster tolerances with the CPU path. Keep CPU presentation for recovery, low-power devices and regression tests.

### A surface is an interface to actions

Generated views contain validated widgets, stable IDs and references to actions already in the task. Enforce node, memory and layout limits. Preserve focus, keyboard navigation, screen-reader roles, input methods, bidirectional text, contrast, scaling and reduced motion across edits.

Reserve a protected display region and input route for approval. Mark synthetic events. A component may neither cover that region nor confirm through a scripted click. Headless tests use a mock approver that cannot be linked into release images.

**Design test**  
After a model refresh, the user’s cursor, edits and window placement survive. If the view fails validation, open a standard editable Rune form for the same task. The approval surface never depends on agent-generated markup.

---

## 08 · Branch work, then choose what lives

*Architecture / Data*

> A workspace is a named history of objects, collaborators, decisions and unfinished tasks. Opening an old version restores the work while current policy decides what can run.

### Separate four kinds of state

**System**  
Ship immutable, signed release images in two boot slots. Store mutable configuration and user data independently. Validate schema compatibility before activation. Hold a recovery checkpoint until both rollback and restore have been exercised.

**Workspace**  
Use stable object IDs over versioned manifests and content-addressed chunks within each privacy domain. Publish a new root only after data and metadata are durable. Keep a file-and-folder projection, atomic rename and explicit export to ordinary formats.

**Memory**  
Separate temporary context, saved preferences, project facts and private notes. Each durable memory carries source, author, scope, expiry and correction history. Require a visible save rule. Retrieved memories can inform a plan and cannot change policy.

**Evidence**  
Keep a compact event history of decisions, costs, versions and effects. Encrypt and scope access. Exclude raw prompts, screen captures, credentials and document contents by default. Make detailed diagnostic capture opt-in and time limited.

### Collaboration without surprise

Merge independently editable text with a tested convergence protocol. For binary artifacts, contested fields and project settings, present an explicit three-way comparison. A remote peer must receive fresh local grants. Never merge approvals, spending authority or live handles as document data.

On deletion, block retrieval immediately, invalidate derived indexes and embeddings, then collect unreachable chunks. Report retained snapshots, offline replicas, backup expiry and any export outside local control. Reapply deletion records before exposing restored data.

**Recovery drill**  
Interrupt every persistence boundary in a branch merge. Mount either the previous or the complete new root. Restore to a second machine, verify all acknowledged writes, then confirm deleted facts stay out of retrieval.

---

## 09 · Protect the next frame

*Architecture / Compute*

> The foreground has a deadline. Background intelligence has a budget. The scheduler must keep those two promises through a large model load, a hot battery and a stalled accelerator.

### One task account, several enforcement points

**Kernel**  
Reserve CPU time for input, display, audio and recovery. Schedule background work with weighted shares and hard limits. Carry bounded scheduling donations across synchronous service calls and charge the initiating task for work done on its behalf.

**Memory**  
Charge private pages, pinned buffers, model weights, context caches and device memory. Account shared allocations once with an explicit sharing rule. Under pressure, evict rebuildable caches, pause batch work and checkpoint low-priority jobs first.

**Devices**  
Broker submissions per principal. Record engine time, queue wait, residency and transfer bytes separately. Label counters as measured, estimated or unavailable. Where reset, isolation or preemption is weak, serialize bounded jobs or keep the device exclusive. [08, 09]

**Placement**  
Filter by data locality, approved model versions, quality floor and device support. Rank feasible placements by measured latency, energy and memory under current load. Re-evaluate on power or thermal changes. Going online requires a separate data-release grant.

### Own the model lifecycle

Use signed manifests over weights, tokenizer, runtime, license and evaluation results. Load model extensions in isolated workers. Scope caches to a privacy domain. Permit quantization changes only after a paired quality evaluation. Reserve capacity before loading a model and release it on cancellation.

Benchmark CPU, GPU and NPU on the same task. Include cold starts, transfer overhead, failed attempts, throttling and idle power. Publish joules per accepted result alongside time to first useful output.

**Admission rule**  
When a job cannot be bounded tightly enough to protect the display, move it to another engine, reduce the batch or queue it. An absent counter is an unknown cost. Never record it as zero.

---

## 10 · Make the guarantees reviewable

*Architecture / Assurance*

> Start with one claim small enough to defend. Expand its scope as the implementation, hardware evidence and independent review catch up.

### An evidence ladder

**Specification**  
Write a threat model for hostile components, faulty devices, untrusted content, interrupted updates and compromised service processes. Include the human approval path. Name excluded channels, physical assumptions and firmware dependencies. [05b, 08]

**Model**  
Specify grant lineage and task transitions in a small executable model. Explore bounded interleavings for revoke, send, cancellation, crash and recovery. Publish the state bounds. Keep every failing history as a regression case.

**Implementation**  
Compare traces from the model, host and native kernel. Review every unsafe Rust block against an explicit invariant. Check memory, lifetime and concurrency assumptions separately. Require independent review for any new privileged interface.

**Proof**  
Mechanize attenuation and post-revoke admission for the abstract model. Then prove a refinement for one concrete handle operation and extend to concurrent transfers. State exactly which source revision, build flags and machine features the result covers.

### Recovery and supply chain

Pin source, toolchains and build environments. Have two independent builders compare unsigned payloads byte for byte. Separate package publishing, offline root trust and release approval. Verify signed versions, expiry and rollback limits. Rehearse signing-key rotation and recovery without a network. [10, 11]

A recovery image may return to a known-good version within a security floor. Authorize older exceptions through a separate owner recovery procedure. Never let a restored disk silently revive revoked grants. Keep a recovery key path independent of the normal user session.

**What blocks shipment**  
An unexplained authority increase, lost acknowledged data, a broken trusted prompt or a recovery image that cannot unlock a supported backup blocks the release. Passing a test suite alone cannot establish whole-system security.

---

## 11 · First light

*Release 0 / Gate G0*

> Boot an original Rust kernel, run an unprivileged Rune surface and show that one process can lose access while another continues working.

**Integration contract**  
Boot, authority model, Rune host fixture and board qualification can start independently once the build inputs are pinned. Compare native decisions to the reference model.

### Build in dependency order

**01 · Boot**  
Define the loader handoff and serial panic format. Establish exception tables, page permissions, a physical-frame allocator, monotonic time and a preemptive timer. Exercise a first user-mode fault without losing the kernel.

**02 · Isolate**  
Launch a supervisor and two protected processes. Add interrupt delivery, bounded IPC, capability transfer, cancellation and resource reclamation. Start on one core. Bring up a second core before claiming concurrent revocation.

**03 · Persist**  
Use a read-only boot image, isolated virtual block driver, writable scratch volume and a minimal recoverable root record. Put input and display behind owned endpoints. Never map unrestricted device access into the demo process.

**04 · Render**  
Boot straight to a native Rune view with a counter, focus indicator and grant status. Drive it by keyboard. Revoke its document handle from a separate supervisor control and show a denied read while input stays responsive.

### Gate 0   /   Repeatable machine

Require 100 consecutive cold VM boots, a native interactive view and zero disagreements across 10,000 seeded grant histories within published bounds. Demonstrate serial boot and memory discovery on the physical board. Publish the image, build recipe, model, seeds and boot trace.

**Hold the line**  
A host-rendered screenshot is useful progress but cannot pass this gate. If the Rune port is incomplete, keep boot and access tests running, publish the missing platform calls and leave Gate 0 open.

---

## 12 · Living desktop

*Release 1 / Gate G1*

> Spend a working session on AuxOS. Open a project, write notes, search, run a tool, recover from a failed update and continue where you left off.

**Integration contract**  
Combine Gate 0 and the storage protocol on one fixed workstation. Publish exact firmware, peripherals and unsupported features. Run desktop tests on both the VM and physical target.

### Build the parts a demo usually skips

**01 · Hardware**  
Complete multicore scheduling, IOMMU domains, interrupt remapping, PCI discovery, NVMe, USB keyboard and pointer, wired networking, display scanout and power-off. Test physical device reset and memory isolation before handling private data.

**02 · Services**  
Ship per-user login, secure randomness, key storage, encrypted volumes, time, a socket broker, DNS and TLS, a signed component loader and offline recovery. Give each service a restart policy and a bounded queue.

**03 · Desktop**  
Deliver a Rune launcher, workspaces, tiled and floating windows, search, text editor, terminal, file view, notifications, task inspector and scoped clipboard. Animate with springs while honoring reduced motion. Keep shortcuts and direct manipulation complete.

**04 · Intent**  
Connect a structured command such as “collect these notes into a draft” to typed actions. Add a host-side natural-language experiment using the same contract. Ship the useful action with a manual route and test it headlessly.

### Gate 1   /   Usable for a defined job

Run the complete desktop scenario from clean, upgraded and recovered images. Save, search, restart services, restore a previous file and install a signed update. Require zero lost acknowledged edits and successful offline recovery after every tested interruption.

**Name the support level honestly**  
Call this a developer desktop. Reserve a broader daily-driver claim for tested web access, conferencing, accessibility, device support, sleep, battery, backup and recovery on each advertised configuration.

---

## 13 · Agents with real limits

*Release 2 / Gate G2*

> Launch a local agent, inspect its resources, delegate work, correct its memory and stop the entire task from a trusted system control.

**Integration contract**  
Combine Gate 1 with the task, storage and accounting interfaces. Keep authority tests in an independent verification harness that the model and runtime cannot change.

### Build one complete agent lifecycle

**01 · Execute**  
Implement a Wasm component host in an isolated process. Bind typed imports to explicit handles. Test resource release on traps, cancellation and process death. Add native Rust workers through the same task service and compare their effect histories.

**02 · Infer**  
Load a small local model on CPU. Add streaming tokens, cancellation, signed model manifests and scoped retrieval. Run the reference task on a real GPU in a bounded queue. Bring one NPU through discovery, loading and telemetry qualification.

**03 · Delegate**  
Give each job a principal, parent, purpose, budget, memory scope, event stream and expiry. Add typed handoff channels with flow control. Checkpoint application state at safe boundaries. Reauthorize on resume. Never serialize live handles into checkpoints.

**04 · Inspect**  
Display resource charges, sources, current grants and proposed effects. Let a worker generate a bounded Rune panel, render it headlessly and check focus order and action bindings. Keep approval and audit storage outside the worker.

### Gate 2   /   A controlled team

A parent and two children turn selected project notes into a local report. Halt one child, revoke the parent, restart the model host and reboot the machine. Across 1,000 randomized sequences, require no post-revocation admission, duplicate local commit or unexplained budget overrun.

**Device evidence**  
Require real GPU accounting with a published error bound. A simulated NPU proves protocol coverage only. A missing qualified NPU keeps the G3 device requirement open and must remain visible in the device matrix.

---

## 14 · Intent becomes the desktop

*Release 3 / Gate G3*

> Make a task portable across tools and people. Start with a sentence, inspect an editable plan, change a single step and return after a reboot to the same work.

**Integration contract**  
Combine Gate 2, branch recovery, trusted confirmation and versioned provider discovery. Execute the same task corpus through direct controls and model-generated plans.

### Ship a complete interaction model

**01 · Compose**  
Index installed providers by typed inputs, outputs, effects, quality and resource cost. A deterministic resolver rejects incompatible providers. Offer alternative plans with time, privacy and compute differences before work begins.

**02 · Collaborate**  
Ship shared branches, per-person views, presence, review requests and offline reconciliation. Use typed handoffs that include evidence, remaining work and unused budget. Elect a single authorized committer for each external action.

**03 · Adapt**  
Let users pin any generated view as a reusable tool. Save layout and action references separately from grants. Support standing rules with explicit scope, expiry, rate and budget limits. Verified performance can prompt a proposal for a broader rule.

**04 · Integrate**  
Qualify a GPU and NPU under thermal load. Add native audio, camera, Wi-Fi, Bluetooth, sleep, external displays and a screen reader. Isolate browser and legacy tools behind scoped file, network and clipboard bridges.

### Gate 3   /   Win on outcomes

Pass the DESK hardware suite and the 100-task comparison on page 18. Require at least 90 verified completions, 30% fewer median manual interventions on paired successes and no unauthorized effect. Pass the release-preparation demonstration, including a stale approval and an interrupted send.

**Protect direct control**  
Every reference workflow must offer a keyboard-accessible route to inspect, stop, edit and finish the work. Test it with inference disabled. A faster planner cannot compensate for a broken escape route.

---

## 15 · AuxOS builds AuxOS

*Release 4 / Gate G4*

> A developer edits the kernel, builds the system, tests it in isolation, installs the candidate and can return to the previous working release without leaving AuxOS.

**Integration contract**  
Combine Gate 3, physical hardware tests, recovery keys and independent builders. Begin toolchain work as soon as process contracts exist. Separate code proposals from release authority.

### Make self-hosting a reproducible result

**01 · Toolchain**  
Port the native Rust standard library, compiler host, Cargo, linker, debugger, source control, build scripts and package cache. Support files, pipes, thread primitives and virtual memory through explicit process contracts. Document the bootstrap compiler.

**02 · Evolution**  
Let an agent turn a consented failure trace into a branch, a regression test and a patch. A clean builder reruns independent tests, checks the authority diff and compares performance. Humans review source, approve the exact image and control rollout.

**03 · Operations**  
Run persistent supervised task graphs with restart, reconciliation and bounded retries. Ship a history connecting each change to the initiating person, grant, service, resource charge and result. Provide offline export with redaction.

**04 · Ecosystem**  
Ship an SDK, local simulator, skill marketplace, package registry, dependency provenance, interface compatibility tests, review policy and publisher revocation. Show new permissions at upgrade. Qualify a second hardware configuration and start a second architecture port.

### Gate 4   /   Close the loop

From a documented bootstrap on AuxOS, build the next native compiler and OS, then repeat on a clean machine. Compare declared reproducible payloads. Boot the result, rerun all prior gates and the scorecard, interrupt activation and restore the previous version with user data intact. No guest may perform the native build.

**Permanent separation**  
An agent may propose its own replacement. It may never approve the change, alter its evaluator, sign the release or enlarge its authority. Record independent evidence for all four boundaries.

---

## 16 · A workspace that outlives a machine

*Release 5 / Gate G5*

> Move an active project between devices you control, borrow idle compute without giving away a workspace and compare possible system upgrades before committing to one.

### Four research bets with shipping tests

**Continuity**  
Checkpoint typed task state, referenced versions, edit history and presentation hints. Resume across x86-64 and AArch64 with fresh grants and compatible components. Disconnect the old device mid-handoff. The new device must recover edits and reconcile pending effects before dispatch.

**Personal compute**  
Discover nearby permitted machines and compare local execution with remote delegation. Release only selected data to an authenticated worker under a bounded lease. Include transfer and standby costs. Ship if it cuts median energy per accepted task by 25% on a named suite while preserving the quality floor.

**Counterfactual OS**  
Fork a snapshot into isolated test machines. Run the same consented workload against several scheduler, model or desktop revisions. Replay recorded external responses and suppress real side effects. Test whether the winning candidate predicts measured improvements on withheld hardware.

**Verified upgrades**  
Require machine-checkable annotations for authority changes and migration preconditions. Start with a storage service upgrade. Prove a selected property for the migration model, then compare every observed implementation transition against it under interruption.

### Keep the ambitious work alive early

Start continuity experiments with Release 2 checkpoints, distributed execution with Release 3 delegation and upgrade prediction with Release 1 traces. For prediction, require correct direction on at least 16 of 20 held-out comparisons. Give each a fixed evaluation set and a measurable pass condition. Record a failed hypothesis and test the next design without lowering the target.

**The hard boundary**  
A disconnected device cannot always know whether another device already acted. Keep local editing available. Hold contested external effects until the designated authority or provider can reconcile them. Never promise universal offline exactly-once delivery.

---

## 17 · Start with the dependency graph

*AI implementation / Dispatch*

> Give the implementation AI the Markdown roadmap and task graph together. The graph decides what can run. The architecture and scorecard decide what passes.

### Execution loop

**01 · Inventory**  
Read the repository instructions, inventory existing code and preserve local changes. Load auxos.graph.json. Start at BASE if no evidence exists. Record assumptions and implementation decisions in versioned design records.

**02 · Dispatch**  
After BASE, start BOOT, SPEC, RUNE, BOARD and TASK independently. Use isolated branches for concurrent changes. Share protocols through fixtures and contract tests. Serialize edits to the same interface through one integrator.

**03 · Implement**  
Choose a ready ID. Split it further if needed. Write an acceptance test, observe the expected failure, implement the complete behavior and run positive, negative and recovery cases. Keep platform substitutes in test builds only.

**04 · Verify**  
A separate verification pass checks a clean checkout, expected outcomes, compiled feature flags and raw evidence. Re-run dependent gates when a contract, dependency, model or hardware assumption changes. Record any untested boundary.

**05 · Continue**  
Attach evidence to the source revision. Mark a task passed only after verification. Recompute ready IDs and continue. When blocked, name the missing input, the smallest reproduction and the exact unblock condition. Work on independent IDs.

### The first integrated demonstration

Use BOOT, VM, IPC and CAPS to show two isolated processes. Connect the read-grant decision to a native Rune button via PORT and SURFACE. Revoke one grant, keep the second process responsive and compare the event sequence to SPEC. G0 also needs the storage and hardware evidence.

**Completion rule**  
A passing task requires implementation, tests, build instructions, failure behavior and a verifiable result. A plan, a mock, a generated screenshot or an unexecuted test cannot establish a native result.

---

## 18 · Measure what the user can feel

*Execution / Scorecard*

> These are proposed release targets, with no performance claims implied. Freeze the hardware, workload, comparison method and pass thresholds before measuring a candidate.

### Reference suite and pass conditions

**Interaction · R3**  
On a qualified 120 Hz display at 2560 × 1440, target p95 physical input-to-photon latency below 25 ms and fewer than 1% missed presentation deadlines across 200,000 frames of scrolling, typing and local inference. Measure externally and keep compositor traces.

**Control · R2**  
Under 100 active jobs and 1,000 grants, target p99 stop-request to closed admission below 50 ms. Accept zero later admissions through the revoked branch. Report full CPU and device quiescence separately, including timeouts and quarantines.

**Recovery · R1+**  
Inject 10,000 seeded interruptions across persist, merge and update boundaries, including explicit flush points. Require zero lost acknowledged writes, partial visible roots or unbootable slot pairs. Repeat critical cases on a physical power-cut rig.

**Compute · R3**  
Use paired runs with fixed model inputs and acceptance tests. Beat the best feasible fixed placement by 20% in median joules per accepted result on the mixed workload. Hold quality within one percentage point and keep the interaction target. Publish the full distribution.

**Utility · R3**  
Freeze 20 tasks in each of five groups covering writing, research, software, media and administration. Compare scripted direct input with intent on paired variants. Count explicit user choices, corrections and approvals. Include all failed and abandoned tasks.

### How a result earns trust

Use 10 held-out variants per task. Require correct artifacts on at least nine variants to pass that task. Compare median intervention counts on paired successes against a nonzero baseline. Report both completion rates, uncertainty, retries and per-group results. An unauthorized effect fails the release regardless of score.

**Release evidence**  
Publish raw redacted results, harness revision, model and driver hashes, firmware, power mode, ambient conditions and known failures. Report each tested machine separately. A missing result stays open.

---

## 19 · Prevent debt from becoming design

*Execution / Ownership*

> Zero future rework is impossible to guarantee. Commit to zero unowned exceptions, zero silent authority expansion and zero permanent dependency on a prototype.

### Preserve the reason behind each choice

Keep a decision record for each kernel object, task protocol, storage format, display boundary and model interface. Include the problem, rejected alternatives, invariant, verification method and migration trigger. Every successor agent should be able to challenge the choice using the same evidence.

### Decide before the risk becomes a rewrite

**Hardware**  
Before target selection, rank candidate boards by documentation, firmware terms, debug access, IOMMU isolation, display support and reset behavior. If the graphics queue cannot recover independently, keep display and inference on separate engines. Qualify a different board if required.

**Dependency drift**  
Pin Rune and the Wasm engine. Keep adapters small, track upstream changes and rerun conformance tests before every upgrade. A long-lived fork needs a named maintainer, licensing review, compatibility suite and published divergence.

**Trust growth**  
Every privileged change lists new rights, memory and failure exposure, recovery behavior and proof impact. A reviewer independent of the implementation can block the release. Keep experimental modules out of the release build graph.

**Interface churn**  
Require two consumers, migration fixtures, downgrade tests and a removal plan before declaring an interface stable. For each temporary adapter record its owner, expiry gate and deletion test. Expired exceptions fail the build.

### Operate in public

Publish design records, a driver matrix, contribution guide, issue templates, a private security reporting path and per-release benchmark reports. Require a clean independent install for every release. Keep the SDK, example components and migration guide in the same release train.

**When a gate fails**  
Keep it open. Preserve the failing trace, isolate the first divergence and fix the cause. Continue independent work. A simulator cannot establish hardware qualification, and a model proof covers only the stated model.

---

## 20 · What the design builds on

*Technical notes / Primary sources*

> These references describe existing projects and standards. The AuxOS architecture, task graph, thresholds and research bets are proposals. Each title links to its source.

### Runtime and interface

**01** [Rune · upstream repository](https://github.com/anomalyco/rune) — Revision pinning, pre-release status and headless use.

**02** [Rune · architecture](https://github.com/anomalyco/rune/blob/dev/ARCHITECTURE.md) — Platform hosts, CPU rasterizer, rendering and testing paths.

**03** [Rust · x86_64-unknown-none](https://doc.rust-lang.org/rustc/platform-support/x86_64-unknown-none.html) — Freestanding kernel target, allocator and standard library limits.

### Isolation and components

**04** [Zircon · handles](https://fuchsia.dev/fuchsia-src/concepts/kernel/handles) — Process-local references, object rights and transfer semantics.

**05** [seL4 · capabilities](https://docs.sel4.systems/Tutorials/capabilities.html) — Capability derivation, delegation and revocation.

**05b** [seL4 · what the proofs assume](https://sel4.systems/Verification/assumptions.html) — Hardware, DMA, machine model and side-channel boundaries.

**06** [WebAssembly · WIT reference](https://component-model.bytecodealliance.org/design/wit.html) — Typed interfaces and resource contracts between components.

**07** [Wasmtime · minimal platform host](https://docs.wasmtime.dev/api/src/min_platform_host/main.rs.html) — Example of custom platform work for a constrained runtime.

### Devices and release engineering

**08** [Linux · VFIO](https://docs.kernel.org/driver-api/vfio.html) — DMA and interrupt remapping, device groups and isolation limits.

**09** [Linux · DRM client usage stats](https://docs.kernel.org/gpu/drm-usage-stats.html) — Per-client GPU reporting and optional driver accounting fields.

**10** [The Update Framework · specification](https://theupdateframework.github.io/specification/latest/) — Trust roles, signed update metadata and freshness checks.

**11** [Reproducible Builds · definition](https://reproducible-builds.org/docs/definition/) — The conditions for byte-identical specified build artifacts.

---

## Appendix · Implementation task graph

The release number identifies the integration gate that first requires each work item. The listed prerequisites determine readiness. Paths are proposed module boundaries. Keep the gate open until the corresponding release and scorecard requirements also pass.

### BASE · Release 0

**Requires** None  
**Suggested path** `build`

Establish a reproducible workspace, pinned Rust toolchain, offline dependency manifest, isolated test outputs and a single documented verification entry point.

**Pass when**  
Two clean builds produce identical unsigned fixture bytes. A missing pin fails before compilation. Record source, environment, commands and hashes.

### BOOT · Release 0

**Requires** BASE  
**Suggested path** `boot`

Define the UEFI handoff, linker layout, exception vectors, serial panic output and deterministic QEMU boot fixture.

**Pass when**  
A fresh image emits the expected machine and memory record. A malformed handoff stops safely with an identifiable reason.

### SPEC · Release 0

**Requires** BASE  
**Suggested path** `spec/authority`

Model capability generations, transfer, revocation, task death and quota accounting as executable state transitions.

**Pass when**  
Publish explored bounds and replay seeds. Detect a deliberately invalid model transition and preserve its counterexample as a negative fixture.

### RUNE · Release 0

**Requires** BASE  
**Suggested path** `ui/host`

Pin Rune, render an inspector with a document action and export a fixed-clock tree, frame and keyboard script. Audit target dependencies.

**Pass when**  
Two clean host runs agree on focus, labels and actions. Enumerate required CPU paint, text, runtime and display bindings.

### BOARD · Release 0

**Requires** BASE  
**Suggested path** `platform/boards`

Select an x86-64 workstation and define a firmware and peripheral matrix including DMA isolation, display, storage, power, reset, GPU and NPU options.

**Pass when**  
Record physical device identities and documentation gaps. Distinguish candidate, detected, functional and qualified devices. Identify a viable alternate board.

### TASK · Release 0

**Requires** BASE  
**Suggested path** `spec/tasks`

Define versioned task, effect, budget, error, cancellation, evidence and approval schemas with canonical encoding and stable IDs.

**Pass when**  
Round-trip two independent consumers against fixtures. Reject ambiguous targets, unknown required fields and unbounded cycles. Version all fixtures.

### VM · Release 0

**Requires** BOOT  
**Suggested path** `kernel/memory`

Implement physical frames, virtual address spaces, permissions, fault containment, timer preemption, thread state and a user-mode supervisor.

**Pass when**  
Two separate user processes run. A denied access faults only its caller. Reallocated frames contain no previous user data. Reclaim every test allocation.

### IPC · Release 0

**Requires** VM, SPEC  
**Suggested path** `kernel/ipc`

Implement bounded endpoints, notifications, interrupt delivery, cancellation, atomic handle moves and backpressure.

**Pass when**  
A full channel, receiver death or cancelled transfer preserves ownership. The model agrees with the kernel on accepted and refused transfers.

### CAPS · Release 0

**Requires** IPC  
**Suggested path** `kernel/caps`

Implement derivation, rights reduction, generation validation, branch revocation, depth limits and deferred reclamation.

**Pass when**  
Across 10,000 seeded histories, no model disagreement or accepted post-revoke request. Check in-flight messages, sibling independence and slot reuse.

### PORT · Release 0

**Requires** VM, RUNE  
**Suggested path** `runtime/auxos`

Bring up a userspace Rust target, allocator, synchronization, monotonic clock, text, font access and the Rune CPU paint path.

**Pass when**  
Run an unprivileged native text scene from a cold VM boot. List linked runtime symbols and show no host drawing service is required.

### SURFACE · Release 0

**Requires** PORT, IPC, CAPS  
**Suggested path** `ui/platform`

Implement display and input services, buffer handoff, completion fences and a native Rune grant inspector.

**Pass when**  
Keyboard input changes the native view. Revoke its document handle and observe a denial while an unrelated process continues. Compare against the host semantic fixture.

### BLOCK · Release 0

**Requires** IPC  
**Suggested path** `services/block`

Add a read-only boot volume, virtual block service, writable scratch area, checksummed manifests and recoverable root publication.

**Pass when**  
Interrupt each flush boundary. Mount the previous or next complete root, retain every acknowledged write, and report corrupt media explicitly.

### METAL · Release 0

**Requires** BOARD, BOOT  
**Suggested path** `platform/bringup`

Bring serial output, boot measurement and memory discovery to the selected physical board.

**Pass when**  
Capture native serial output and reconcile the recorded memory map with firmware. Record firmware version and board revision.

### G0 · Release 0

**Requires** TASK, SURFACE, BLOCK, METAL  
**Suggested path** `verify/g0`

Integrate First light and rerun all Release 0 checks on the merged image.

**Pass when**  
100 consecutive cold VM boots, native interactive Rune grant demonstration, 10,000 matching histories and physical serial evidence. Include all Gate 0 requirements.

### SMP · Release 1

**Requires** CAPS  
**Suggested path** `kernel/smp`

Implement multicore scheduling, cross-core interrupts, address invalidation and bounded synchronization.

**Pass when**  
On at least two cores, interleave revoke, map, transfer and process exit. No stale access after quiescence. Compare each decision with the model.

### DMA · Release 1

**Requires** METAL, SMP  
**Suggested path** `kernel/devices`

Implement PCI discovery, interrupt isolation, IOMMU domains, device assignment, buffer lifetimes and reset quarantine.

**Pass when**  
Verify isolation and cleanup on physical hardware. A device with insufficient isolation remains unavailable to untrusted clients.

### IO · Release 1

**Requires** DMA, BLOCK  
**Suggested path** `drivers/native`

Bring up native NVMe, USB input, wired networking, display scanout and power-off under supervised drivers.

**Pass when**  
Exercise each physical device, unplug supported peripherals and restart drivers. Check bounded failure and resource reclamation.

### SERV · Release 1

**Requires** CAPS, TASK  
**Suggested path** `services/supervisor`

Distribute boot capabilities, reduce supervisor authority, support isolated restarts, monotonic clocks and bounded service queues.

**Pass when**  
Kill each supervised service in turn. No surplus handles, restart storm or silent reuse of pending privileged operations.

### KEYS · Release 1

**Requires** SERV  
**Suggested path** `services/identity`

Implement entropy readiness, identity, login, scoped credentials, encrypted key storage and an owner recovery path with reviewed primitives.

**Pass when**  
Use test keys in VM fixtures. Fail closed without trusted randomness. Verify session separation, key rotation, logout and independent recovery using test keys.

### STORE · Release 1

**Requires** BLOCK, KEYS  
**Suggested path** `services/storage`

Build encrypted domain-local chunk storage, durable manifests, stable IDs, atomic rename, branch, clone, snapshot, export and restore.

**Pass when**  
Recover interrupted merges without torn roots. Restore to a clean second target. Exercise schema compatibility and per-domain visibility.

### NET · Release 1

**Requires** IO, KEYS  
**Suggested path** `services/network`

Implement scoped socket provisioning, DNS, authenticated transport, clock validation and endpoint restrictions.

**Pass when**  
Complete an authorized fixture exchange. Deny undeclared destinations. A bad certificate, time uncertainty or missing grant cannot silently relax policy.

### UPDATE · Release 1

**Requires** STORE, IO  
**Suggested path** `services/update`

Build verified boot, signed components, immutable A/B activation, freshness and rollback rules, schema checkpoints and offline recovery.

**Pass when**  
Rehearse interruption, stale metadata, corrupt payload, signing-key rotation and compatible rollback. Rejected versions never become active.

### COMP · Release 1

**Requires** SURFACE, SERV  
**Suggested path** `ui/compositor`

Implement focus, secure attention, protected prompts, surface quotas, input provenance, clipboard and a separate recovery UI.

**Pass when**  
Untrusted surfaces cannot cover the test prompt or approve through synthetic input. Shell termination leaves recovery controls usable.

### SHELL · Release 1

**Requires** COMP, STORE  
**Suggested path** `ui/shell`

Ship workspaces, launcher, window management, spring motion, notifications, file view, search, editor, terminal and task inspector.

**Pass when**  
Complete the desktop workflow by keyboard. Check IME, scaling, bidirectional text, screen-reader navigation, reduced motion and persistent edits after restart.

### DIRECT · Release 1

**Requires** TASK, STORE, COMP  
**Suggested path** `services/actions`

Implement one structured notes-to-draft intent, a direct control, a restricted host language adapter and a local transaction executor.

**Pass when**  
Both routes produce the same approved branch diff. A changed source invalidates the stale plan. The action remains usable with all models offline.

### RECOVER · Release 1

**Requires** UPDATE, STORE  
**Suggested path** `verify/recovery`

Create reproducible persistence, merge, update and physical power interruption suites.

**Pass when**  
Run 10,000 seeded interruptions and physical critical cases. Record zero lost acknowledged writes, partial roots or unbootable slot pairs.

### G1 · Release 1

**Requires** G0, NET, SHELL, DIRECT, RECOVER  
**Suggested path** `verify/g1`

Integrate Living desktop with the reference drivers, signed updater and native display.

**Pass when**  
Pass clean, upgraded and recovered desktop workflows on the physical target and applicable VM paths. Attach the complete Release 1 matrix.

### WASM · Release 2

**Requires** SERV, PORT, TASK  
**Suggested path** `runtime/components`

Port a Wasm component host and generated WIT bindings. Isolate workers and provide native Rust parity for the same actions.

**Pass when**  
Wasm and native fixtures have equivalent authority and effect traces. Trap, cancel and terminate workers with no stranded budget or handles.

### BUDGET · Release 2

**Requires** SMP, SERV  
**Suggested path** `services/accounting`

Implement task-tree charging, reservations, CPU donations, priorities, pinned memory, cache accounting and reclaim under pressure.

**Pass when**  
Concurrent children cannot overspend the parent. Reconcile ledger totals including shared pages and process failure. Preserve recovery resources.

### EFFECT · Release 2

**Requires** DIRECT, NET, UPDATE  
**Suggested path** `services/effects`

Separate proposal, policy, canonical approval, durable dispatch, reconciliation and compensation. Carry source labels into derived outputs and enforce authorized source-to-destination flows. Keep credential use inside the executor.

**Pass when**  
Run the lost-reply fixture against providers with and without deduplication. Verify no blind resend, no stale approval, and explicit unknown outcomes. Block release of restricted derivatives despite network access.

### AUDIT · Release 2

**Requires** EFFECT  
**Suggested path** `services/evidence`

Capture scoped tamper-evident decisions, model versions, result references and measured charges with redaction, retention and export.

**Pass when**  
Trace an external fixture to its grant and operator. Detect missing records within the anchored history. Keep raw secrets and payloads out of default logs.

### MEM · Release 2

**Requires** STORE, TASK  
**Suggested path** `services/memory`

Implement scoped retrieval, editable facts, provenance, expiry, derived indexes, deletion records and restore filtering.

**Pass when**  
Correct and delete a fact. Verify isolation across workspaces and no retrieval after backup restore. Report retained inaccessible copies separately.

### LOCAL · Release 2

**Requires** WASM, MEM, BUDGET  
**Suggested path** `runtime/models`

Serve a signed local CPU model with streaming, cancellation, model and tokenizer identity, domain-specific caches and a fixed evaluation set.

**Pass when**  
Generate an offline report from granted sources. Cancellation releases resources. A failed model load leaves manual tools operational.

### GPU · Release 2

**Requires** DMA, IO, BUDGET  
**Suggested path** `drivers/gpu`

Implement a bounded GPU queue, reset handling, charging counters, transfer accounting and memory clearing on qualified hardware.

**Pass when**  
Run a real compute workload, reconcile against independent reference measurements and publish error bounds. Record unsafe-to-share devices as exclusive.

### NPROBE · Release 2

**Requires** DMA, IO  
**Suggested path** `drivers/npu/probe`

Bring up NPU discovery and inspect model loading, firmware, counter and reset support on candidate hardware.

**Pass when**  
Publish a measured capability matrix or an explicit unsupported result with diagnostic evidence. Only NPU can establish full qualification.

### AGENT · Release 2

**Requires** LOCAL, EFFECT, AUDIT  
**Suggested path** `services/agents`

Implement agent groups, attenuated delegation, flow control, checkpoints, reauthorization, typed handoffs and stop controls.

**Pass when**  
Interrupt parent and child lifecycles across restart. No revived authority, duplicate committed output, leaked allocation or unexplained charge.

### VIEWS · Release 2

**Requires** AGENT, SHELL  
**Suggested path** `ui/generated`

Validate bounded generated Rune trees, bind only declared actions, preserve edits and support a built-in editable fallback.

**Pass when**  
Headless scripts check action identity, accessibility, invalid layouts, model refresh, focus and inability to activate a protected approval.

### G2 · Release 2

**Requires** G1, VIEWS, GPU, NPROBE  
**Suggested path** `verify/g2`

Integrate the controlled agent team, real device accounting and task inspector.

**Pass when**  
Pass 1,000 seeded lifecycle runs plus the 100-job, 1,000-grant stop test. Meet the Release 2 scorecard and report device quiescence separately.

### NPU · Release 3

**Requires** NPROBE, BUDGET, LOCAL  
**Suggested path** `drivers/npu`

Qualify an NPU with supported model operations, memory isolation, loading, teardown, telemetry and reset. Select another target if needed.

**Pass when**  
Run real inference on named hardware. Verify quality, transfer costs, resource accounting limits and recovery. A simulator is insufficient.

### RENDER · Release 3

**Requires** GPU, COMP  
**Suggested path** `ui/graphics`

Implement a native accelerated Rune presentation backend with explicit fences, device-loss handling and CPU recovery.

**Pass when**  
Compare semantic output, text and image tolerances with CPU rendering. Restart the renderer and preserve the protected surface and user edits.

### PLACE · Release 3

**Requires** NPU, GPU, LOCAL, RENDER  
**Suggested path** `services/placement`

Select engine, precision, batch size and cache residency under deadlines, privacy constraints, memory pressure and thermal change.

**Pass when**  
Meet the interaction and compute targets on the frozen suite. Include cold load and energy of failed attempts. No unapproved cloud fallback.

### PLAN · Release 3

**Requires** AGENT, VIEWS  
**Suggested path** `services/intent`

Resolve typed providers, validate effectful plans and support versioned reusable views, manual edits and bounded standing policies.

**Pass when**  
Show alternate plans, invalidate mismatched approvals and preserve user changes. Successful past work cannot expand authority.

### SHARE · Release 3

**Requires** AGENT, STORE, NET  
**Suggested path** `services/collaboration`

Implement per-person views, shared branches, text convergence, explicit three-way merges and designated external commit ownership.

**Pass when**  
Reorder, duplicate and partition edits. Converge or present a conflict. Reject imported approvals and reconcile pending effects before reassignment.

### COMPAT · Release 3

**Requires** NET, COMP, DMA  
**Suggested path** `runtime/guests`

Provide isolated browser and legacy tool environments with explicit bridges for display, clipboard, storage, device and network use.

**Pass when**  
Run a web workflow and a legacy tool. Revoking a bridge stops subsequent access. Restarting a guest leaves native workspaces intact.

### RADIO · Release 3

**Requires** NET, DMA  
**Suggested path** `drivers/radio`

Bring up native Wi-Fi and Bluetooth with per-user pairing, protected credentials, explicit discovery and power controls.

**Pass when**  
Rejoin an authorized test network after link loss and resume. Verify unpairing, radio-off state and account separation on real hardware.

### POWER · Release 3

**Requires** IO, BUDGET, KEYS  
**Suggested path** `platform/power`

Implement idle states, battery and thermal telemetry, suspend, wake, lock-on-resume and restoration of device mappings.

**Pass when**  
Cycle suspend and wake 100 times under mixed load. Preserve edits and keep sessions locked. No revived grant, lost input device or corrupt mount.

### MEDIA · Release 3

**Requires** IO, COMP, BUDGET  
**Suggested path** `services/media`

Deliver native low-latency audio mixing, camera capture, screen sharing, scoped recording grants and trusted capture indicators.

**Pass when**  
Run a test call under inference load on physical devices. Verify muted input, capture denial, visible recording state and stop on revocation. Measure and report audio underruns.

### ACCESS · Release 3

**Requires** SHELL, VIEWS, MEDIA  
**Suggested path** `ui/accessibility`

Build semantic navigation, a native screen reader, magnification, live announcements, adjustable contrast, input methods and alternative controls.

**Pass when**  
Finish the reference workflow and protected confirmation with keyboard and spoken output alone. Run the same actions under variable scale, right-to-left layout and reduced motion.

### DESK · Release 3

**Requires** ACCESS, RADIO, POWER, COMPAT, RENDER, RECOVER  
**Suggested path** `verify/desktop`

Qualify a daily-driver configuration covering browser, conferencing, external display, removable media, multi-user switching, accessibility, backup and offline recovery.

**Pass when**  
Publish a pass or failure per device and workflow. Require a complete successful configuration with real Wi-Fi, audio, camera, resume, display reconnect and restored files before claiming daily-driver support.

### CORPUS · Release 3

**Requires** TASK, DIRECT  
**Suggested path** `verify/outcomes`

Freeze 100 tasks across five categories, ten withheld variants per task, independent graders and paired direct manipulation scripts.

**Pass when**  
Publish hashes, expected artifacts, nonzero direct intervention baseline, failure accounting and the split between development and withheld data.

### G3 · Release 3

**Requires** G2, PLACE, PLAN, SHARE, DESK, CORPUS  
**Suggested path** `verify/g3`

Run the Release 3 comparisons and the two-branch project scenario, including interrupted publication and stale approval.

**Pass when**  
Meet all scorecard thresholds, independently verify at least 90 tasks, reduce median interventions by 30% and record zero unauthorized effects. Test manual completion without inference.

### HOST · Release 4

**Requires** PORT, SERV, STORE  
**Suggested path** `toolchain/host`

Port the Rust host standard library, process control, pipes, threading, file APIs, virtual memory and build-script isolation.

**Pass when**  
Compile and execute a native multi-process build fixture from a clean checkout. Report platform gaps and verify build isolation.

### COMPILER · Release 4

**Requires** HOST, NET, SHELL  
**Suggested path** `toolchain/bootstrap`

Bootstrap rustc, Cargo, linker, debugger, source control, dependency cache and native build commands.

**Pass when**  
Build a working successor compiler and use it to rebuild AuxOS without a guest or host service. Record the bootstrap trust chain and compare unsigned artifacts.

### PROOF · Release 4

**Requires** SPEC, CAPS, SMP  
**Suggested path** `proofs/authority`

Mechanize attenuation and revocation for the model. Prove refinement for a concrete handle operation and extend the argument to concurrent transfers.

**Pass when**  
Recheck proof artifacts against pinned definitions. List assumptions and unsupported cases. An unproven concurrency claim remains open.

### REGISTRY · Release 4

**Requires** WASM, UPDATE, PLAN  
**Suggested path** `sdk/registry`

Build the component SDK, agent skill marketplace, package registry, developer simulator, conformance kit, documentation, contribution and revocation paths.

**Pass when**  
Two independent consumers install, update and migrate. New permissions require a grant. Revoked publishers cannot ship accepted updates.

### PATCH · Release 4

**Requires** COMPILER, UPDATE, AUDIT  
**Suggested path** `services/evolution`

Create an agent patch pipeline using isolated branches, independent tests, authority diffs, reproducible builds and owner-controlled signing.

**Pass when**  
Dry-run an improvement with test keys. Show evaluator change and self-approval are denied. Verify staged activation, rollback and data preservation.

### FLEET · Release 4

**Requires** IO, RENDER, UPDATE  
**Suggested path** `platform/qualification`

Qualify a second physical configuration and implement portable board interfaces for an AArch64 target.

**Pass when**  
Publish per-configuration results. Demonstrate a second physical configuration and serial boot on the second architecture. Label any emulated path.

### LIFE · Release 4

**Requires** SHARE, PLAN  
**Suggested path** `verify/workflows`

Exercise persistent task graphs with cancellation, power interruption, service replacement, partition, retry and reboot.

**Pass when**  
Seed a fault at every transition. Verify single local commit, reconciled or explicitly unknown external results and a redacted causal history.

### G4 · Release 4

**Requires** G3, PATCH, PROOF, REGISTRY, FLEET, LIFE  
**Suggested path** `verify/g4`

Self-host the next release on AuxOS and repeat on an independent clean machine. Rerun all prior gates on declared configurations.

**Pass when**  
Compare byte-identical declared unsigned payloads. Boot the result, interrupt activation and restore it with acknowledged data intact. Publish the proof scope.

### MOVE · Release 5

**Requires** FLEET, SHARE  
**Suggested path** `research/continuity`

Resume typed workspaces across x86-64 and AArch64 with fresh grants, compatible components and conflict reconciliation.

**Pass when**  
Disconnect the originating machine during handoff. Verify edit preservation, fresh authorization and no duplicate external effect on real devices.

### POOL · Release 5

**Requires** SHARE, PLACE  
**Suggested path** `research/compute`

Delegate selected workloads to authenticated permitted machines with scoped inputs, cancellation and bounded leases.

**Pass when**  
Cut median energy per accepted task by 25% against local-only execution on the declared suite, accounting for both ends and transfers. Maintain quality.

### FORK · Release 5

**Requires** UPDATE, AUDIT  
**Suggested path** `research/prediction`

Fork isolated workload snapshots to compare candidate scheduler, model and desktop revisions without real external effects.

**Pass when**  
On 20 held-out comparisons, correctly predict the direction of the primary metric change in at least 16. Report uncertainty and all errors.

### MIGRATE · Release 5

**Requires** PROOF, STORE, UPDATE  
**Suggested path** `research/upgrades`

Specify and prove a selected storage migration property. Compare observed native transitions with the migration model.

**Pass when**  
Check proof artifacts and show interrupted migrations retain all acknowledged objects. Report model coverage and any implementation gap.

### G5 · Release 5

**Requires** G4, MOVE, POOL, FORK, MIGRATE  
**Suggested path** `verify/g5`

Integrate cross-device continuity, delegated compute, comparative testing and verified migration on an independently rebuilt release.

**Pass when**  
Pass all four research evaluations on the frozen protocols and rerun prior regressions. Keep failed research claims open with reproducible counterexamples.
