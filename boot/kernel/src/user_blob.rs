//! Position-independent Ring-3 supervisor and worker programs embedded in kernel `.rodata`.
//!
//! The blobs are pure code plus RIP-relative message strings with no absolute relocations.
//! They execute from per-process user code pages mapped read-execute at `USER_CODE_BASE`.

// SAFETY: These symbols are defined by the `global_asm!` block below as immutable `.rodata.user`
// labels bracketing each program image for the lifetime of the kernel.
unsafe extern "C" {
    static user_supervisor_start: u8;
    static user_supervisor_end: u8;
    static user_worker_fault_start: u8;
    static user_worker_fault_end: u8;
    static user_worker_ok_start: u8;
    static user_worker_ok_end: u8;
    static user_surface_peer_start: u8;
    static user_surface_peer_end: u8;
    static user_smp_worker_start: u8;
    static user_smp_worker_end: u8;
}

fn range(start: *const u8, end: *const u8) -> &'static [u8] {
    let start_addr = start as usize;
    let end_addr = end as usize;
    let len = end_addr.saturating_sub(start_addr);
    // SAFETY: Linker labels bracket immutable blob bytes in `.rodata.user` for 'static;
    // `start_addr <= end_addr` for each blob and the range is never mutated.
    unsafe { core::slice::from_raw_parts(start, len) }
}

/// Ring-3 supervisor blob: spawns both workers, waits for both, validates their statuses.
pub(crate) fn supervisor() -> &'static [u8] {
    range(
        &raw const user_supervisor_start,
        &raw const user_supervisor_end,
    )
}

/// Worker blob that writes a secret pattern, computes, then faults on a kernel address.
pub(crate) fn worker_fault() -> &'static [u8] {
    range(
        &raw const user_worker_fault_start,
        &raw const user_worker_fault_end,
    )
}

/// Worker blob that verifies spawn denial, computes, logs, and exits cleanly.
pub(crate) fn worker_ok() -> &'static [u8] {
    range(
        &raw const user_worker_ok_start,
        &raw const user_worker_ok_end,
    )
}

/// Unrelated SURFACE peer blob: logs heartbeats while the inspector runs, then exits cleanly.
pub(crate) fn surface_peer() -> &'static [u8] {
    range(
        &raw const user_surface_peer_start,
        &raw const user_surface_peer_end,
    )
}

/// SMP user worker blob: maps one anonymous page, touches it, spins briefly for preemption,
/// then exits cleanly with status 0.
pub(crate) fn smp_worker() -> &'static [u8] {
    range(
        &raw const user_smp_worker_start,
        &raw const user_smp_worker_end,
    )
}

// SAFETY: Programs are position-independent x86-64 instructions plus messages inside
// `.rodata.user`, copied verbatim into mapped user code pages. They use only Ring-3
// instructions, RIP-relative data references, `int 0x80`, and the user stack.
core::arch::global_asm!(
    r#"
.pushsection .rodata.user, "a"

.global user_supervisor_start
user_supervisor_start:
    lea rdi, [rip + sup_msg_start]
    mov esi, 16
    mov eax, 1
    int 0x80
    mov eax, 2
    mov edi, 1
    int 0x80
    test rax, rax
    js 2f
    mov r12, rax
    mov eax, 2
    mov edi, 2
    int 0x80
    test rax, rax
    js 2f
    mov r13, rax
    sub rsp, 16
    mov rdi, r12
    mov rsi, rsp
    mov eax, 3
    int 0x80
    test rax, rax
    js 3f
    mov r14, [rsp]
    mov rdi, r13
    mov rsi, rsp
    mov eax, 3
    int 0x80
    test rax, rax
    js 3f
    mov r15, [rsp]
    add rsp, 16
    mov rax, 0x80000001
    cmp r14, rax
    jne 2f
    test r15, r15
    jnz 2f
    lea rdi, [rip + sup_msg_verified]
    mov esi, 19
    mov eax, 1
    int 0x80
    xor edi, edi
    mov eax, 4
    int 0x80
2:
    lea rdi, [rip + sup_msg_fail]
    mov esi, 15
    mov eax, 1
    int 0x80
    mov edi, 1
    mov eax, 4
    int 0x80
3:
    add rsp, 16
    jmp 2b
sup_msg_start:
    .ascii "supervisor_start"
sup_msg_verified:
    .ascii "supervisor_verified"
sup_msg_fail:
    .ascii "supervisor_fail"
.global user_supervisor_end
user_supervisor_end:

.global user_worker_fault_start
user_worker_fault_start:
    mov rax, 0x5A5A5A5A5A5A5A5A
    mov rcx, 0x40001000
    mov [rcx], rax
    mov eax, 5
    int 0x80
    mov r12, rax
    add r12, 5
1:
    mov eax, 5
    int 0x80
    cmp rax, r12
    jb 1b
    mov rcx, 0x02000000
    mov rax, [rcx]
    mov edi, 99
    mov eax, 4
    int 0x80
.global user_worker_fault_end
user_worker_fault_end:

.global user_worker_ok_start
user_worker_ok_start:
    mov eax, 2
    mov edi, 1
    int 0x80
    test rax, rax
    jns 2f
    lea rdi, [rip + ok_msg_denied]
    mov esi, 21
    mov eax, 1
    int 0x80
    mov eax, 5
    int 0x80
    mov r12, rax
    add r12, 5
1:
    mov eax, 5
    int 0x80
    cmp rax, r12
    jb 1b
    lea rdi, [rip + ok_msg_done]
    mov esi, 13
    mov eax, 1
    int 0x80
    xor edi, edi
    mov eax, 4
    int 0x80
2:
    lea rdi, [rip + ok_msg_fail]
    mov esi, 13
    mov eax, 1
    int 0x80
    mov edi, 97
    mov eax, 4
    int 0x80
ok_msg_denied:
    .ascii "worker_b_spawn_denied"
ok_msg_done:
    .ascii "worker_b_done"
ok_msg_fail:
    .ascii "worker_b_fail"

.global user_worker_ok_end
user_worker_ok_end:

.global user_surface_peer_start
user_surface_peer_start:
    lea rdi, [rip + peer_msg_start]
    mov esi, 31
    mov eax, 1
    int 0x80
    mov eax, 5
    int 0x80
    mov r13, rax
    mov r14, 100
    mov r12, 7
1:
    mov eax, 5
    int 0x80
    sub rax, r13
    cmp rax, r14
    jb 1b
    lea rdi, [rip + peer_msg_progress]
    mov esi, 34
    mov eax, 1
    int 0x80
    add r14, 100
    dec r12
    jnz 1b
2:
    mov eax, 5
    int 0x80
    sub rax, r13
    cmp rax, 800
    jb 2b
    lea rdi, [rip + peer_msg_done]
    mov esi, 30
    mov eax, 1
    int 0x80
    xor edi, edi
    mov eax, 4
    int 0x80
peer_msg_start:
    .ascii "AUXOS_SURFACE_PEER status=start"
peer_msg_progress:
    .ascii "AUXOS_SURFACE_PEER status=progress"
peer_msg_done:
    .ascii "AUXOS_SURFACE_PEER status=done"

.global user_surface_peer_end
user_surface_peer_end:

.global user_smp_worker_start
user_smp_worker_start:
    mov eax, 7
    mov edi, 1
    int 0x80
    test rax, rax
    js 2f
    mov byte ptr [rax], 0x5A
    mov rcx, 8000000
1:
    dec rcx
    jnz 1b
    xor edi, edi
    mov eax, 4
    int 0x80
2:
    mov edi, 77
    mov eax, 4
    int 0x80
.global user_smp_worker_end
user_smp_worker_end:

.popsection
"#
);
