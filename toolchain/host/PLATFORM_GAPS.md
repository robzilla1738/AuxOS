# HOST Platform Gaps Report

Task **HOST** (Release 4) host runtime surface is implemented and verified on the pinned macOS
arm64 development host with real OS processes, pipes, threads, files, and rustc compilation.
The following gaps remain before a complete native AuxOS Rust host standard library port:

| Area | Current implementation | Remaining gap / unblock condition |
| --- | --- | --- |
| Process control | `ProcessApi`/`ChildProcess` spawn real child processes with piped stdio, timeout kill, exit code capture | Uses host `std::process`; native AuxOS process creation/spawn/wait, job control and process-group isolation require `IO`/`DMA`/kernel supervisor process syscalls |
| Pipes / stdio | Real OS pipes with threaded stdout/stderr capture | Native AuxOS pipe/endpoint mapping and blocking/timeout semantics require kernel IPC/notification integration |
| Threading | Bounded `run_parallel` scoped threads with cancellation | Host `std::thread`; native AuxOS SMP scheduler/futex/thread-local storage prerequisites remain (`SMP` + `BUDGET`) |
| File APIs / sandbox | `SandboxFs` canonical-root confinement, symlink/path escape rejection, atomic-ish write+sync | No kernel-enforced mount namespace/chroot; build scripts could still open arbitrary host paths via absolute host syscalls. Native supervisor-mediated file capabilities require AuxOS VFS/IO services |
| Virtual memory | Zeroed page-bounded `AnonymousRegion` with bounds/accounting checks | Heap-backed; no OS `mmap` guard pages or native AuxOS page-table user mappings; requires native VM/frame mapping integration (`VM`/`IO`) |
| Build-script isolation | Clean env (`env_clear` + allowlist), sandbox cwd/home/tmp, timeout kill, secret non-leak tests | No network/process-group/resource-rlimit confinement; no seccomp/pledge equivalent. Native isolation requires supervised build-service process capability limits |
| Rust std / sysroot | Host `std` builds and runs the clean-checkout multi-process fixture with pinned `rustc` | Full self-hosted Rust `std` sysroot on AuxOS (filesystem, process, pipes, threads, `std::time`, dynamic loading, build scripts) remains gated on native `IO`, `NET`, `SMP`, and compiler bootstrap work (`COMPILER`) |

The multi-process build fixture compiled/executed from a clean sandbox checkout and isolation
negative checks are real host executions, not simulations; they certify the host-side surface
only. They do not claim a completed AuxOS-native host std port.
