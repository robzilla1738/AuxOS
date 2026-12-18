//! Preemptive multicore user scheduler, thread state machine, process teardown, and VM/SMP
//! supervisor finalization.

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use auxos_kernel_memory::{FrameError, PAGE_SIZE, PAGE_SIZE_USIZE, PagePermissions};

use crate::arch::{self, MAX_CPUS, USER_CS, USER_DS};
use crate::cap_table::{self, CapKind, EMPTY_TABLE, HandleTable};
use crate::memory;
use crate::paging::{self, PagingError};
#[cfg(feature = "vm-preview")]
use crate::process::VM_PREVIEW_KIND;
use crate::process::{
    MAX_USER_MESSAGE, PORT_KIND, SMP_WORKER_KIND, STATUS_FAULT, SURFACE_KIND, SURFACE_PEER_KIND,
    SysError, USER_CODE_BASE, USER_DATA_BASE, USER_STACK_BASE, USER_STACK_PAGES, USER_STACK_TOP,
    WORKER_FAULT_KIND, WORKER_OK_KIND,
};
use crate::serial::{self, EXIT_VM_FAILED};
use crate::serial_println;
use crate::smp;
use crate::sync::SpinLock;
use crate::uaccess;
use crate::user_blob;

const MAX_TASKS: usize = 8;
const KERNEL_STACK_SIZE: usize = 16 * 1024;
const QUANTUM_TICKS: u32 = 2;
const NO_TASK: u64 = u64::MAX;
const USER_RFLAGS: u64 = 0x202;
const MAX_EVENTS: usize = 128;
const MAX_EVENT_MESSAGE: usize = MAX_USER_MESSAGE;
const EXIT_SIGNAL_SPIN_LIMIT: u32 = 100_000_000;
const REAP_SPIN_LIMIT: u32 = 400_000_000;
/// High user stack region reserved for the unprivileged PORT runtime (2 MiB).
#[cfg(any(
    feature = "port-runtime",
    feature = "surface-runtime",
    feature = "vm-preview"
))]
const PORT_STACK_BASE: u64 = 0x7F00_0000;
#[cfg(any(
    feature = "port-runtime",
    feature = "surface-runtime",
    feature = "vm-preview"
))]
const PORT_STACK_PAGES: u64 = 512;
#[cfg(any(
    feature = "port-runtime",
    feature = "surface-runtime",
    feature = "vm-preview"
))]
const PORT_STACK_TOP: u64 = PORT_STACK_BASE + PORT_STACK_PAGES * PAGE_SIZE;
/// Anonymous heap window for PORT's `SYS_MAP_ANON` allocations.
const PORT_HEAP_BASE: u64 = 0x5000_0000;

/// Cooperative/preemptive thread lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ThreadState {
    Unused,
    Runnable,
    Running,
    Blocked,
    Zombie,
}

#[derive(Clone, Copy)]
struct Task {
    pid: u64,
    parent: Option<u64>,
    state: ThreadState,
    status: u64,
    pml4: u64,
    kernel_stack_top: u64,
    saved_rsp: u64,
    user_entry: u64,
    user_rsp: u64,
    quantum_left: u32,
    can_spawn: bool,
    kind: u64,
    anon_next: u64,
    affinity: u32,
    exit_cpu: u8,
    handles: HandleTable,
}

impl Task {
    const fn empty() -> Self {
        Self {
            pid: 0,
            parent: None,
            state: ThreadState::Unused,
            status: 0,
            pml4: 0,
            kernel_stack_top: 0,
            saved_rsp: 0,
            user_entry: 0,
            user_rsp: 0,
            quantum_left: 0,
            can_spawn: false,
            kind: 0,
            anon_next: 0,
            affinity: 0,
            exit_cpu: u8::MAX,
            handles: EMPTY_TABLE,
        }
    }
}

#[repr(C, align(16))]
struct KernelStack([u8; KERNEL_STACK_SIZE]);

#[derive(Clone, Copy)]
struct EventEntry {
    pid: u64,
    kind: u8,
    len: u8,
    vector: u64,
    error_code: u64,
    cr2: u64,
    message: [u8; MAX_EVENT_MESSAGE],
}

impl EventEntry {
    const fn empty() -> Self {
        Self {
            pid: 0,
            kind: 0,
            len: 0,
            vector: 0,
            error_code: 0,
            cr2: 0,
            message: [0; MAX_EVENT_MESSAGE],
        }
    }
}

static mut TASKS: [Task; MAX_TASKS] = [Task::empty(); MAX_TASKS];
static mut KERNEL_STACKS: [KernelStack; MAX_TASKS] =
    [const { KernelStack([0; KERNEL_STACK_SIZE]) }; MAX_TASKS];
static mut EVENTS: [EventEntry; MAX_EVENTS] = [EventEntry::empty(); MAX_EVENTS];
static mut IDLE_RSP: [u64; MAX_CPUS] = [0; MAX_CPUS];
static mut DEAD_RSP: [u64; MAX_CPUS] = [0; MAX_CPUS];
static EVENT_COUNT: AtomicUsize = AtomicUsize::new(0);
static SCHED_LOCK: SpinLock<()> = SpinLock::new(());
static EVENT_LOCK: SpinLock<()> = SpinLock::new(());

static CURRENT_TASK: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(NO_TASK) }; MAX_CPUS];
static TASK_EXIT_SIGNAL: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];
static NEXT_PID: AtomicU64 = AtomicU64::new(1);
static TICKS: AtomicU64 = AtomicU64::new(0);
static PREEMPTIONS: AtomicU64 = AtomicU64::new(0);
static PREEMPTIONS_PER_CPU: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static FAULT_COUNT: AtomicU64 = AtomicU64::new(0);
static SPAWN_DENIED: AtomicU64 = AtomicU64::new(0);
static RECLAIM_ERRORS: AtomicU64 = AtomicU64::new(0);
static PROCESS_ZERO_CHECKS: AtomicU64 = AtomicU64::new(0);
static FRAME_BASELINE: AtomicU64 = AtomicU64::new(0);
static DEADLOCK_DETECTED: AtomicU32 = AtomicU32::new(0);

/// Structured supervisor finalization failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinalizeError {
    NoSupervisor,
    SupervisorNotExited,
    SupervisorNonZeroStatus,
    ChildNotReaped,
    FaultCountMismatch,
    SpawnDenialMismatch,
    NoTimerPreemption,
    ReclaimError,
    ProcessZeroCheckFailed,
    FrameLeak,
    ReuseNotZero,
    PendingTasks,
}

impl FinalizeError {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NoSupervisor => "no_supervisor",
            Self::SupervisorNotExited => "supervisor_not_exited",
            Self::SupervisorNonZeroStatus => "supervisor_nonzero_status",
            Self::ChildNotReaped => "child_not_reaped",
            Self::FaultCountMismatch => "fault_count_mismatch",
            Self::SpawnDenialMismatch => "spawn_denial_mismatch",
            Self::NoTimerPreemption => "no_timer_preemption",
            Self::ReclaimError => "reclaim_error",
            Self::ProcessZeroCheckFailed => "process_zero_check_failed",
            Self::FrameLeak => "frame_leak",
            Self::ReuseNotZero => "reuse_not_zero",
            Self::PendingTasks => "pending_tasks",
        }
    }
}

// SAFETY: The assembly saves callee-saved registers, switches CR3 (rdx), switches RSP (rsi),
// and optionally publishes a post-stack-switch completion flag through rcx before returning
// to the target context. Kernel stacks are static mapped RW-NX kernel buffers, and the
// saved-rsp pointer belongs to the current CPU's active task/idle slot. TASK_EXIT_SIGNAL is
// an aligned AtomicU64 whose value is only transitioned 0 -> 1 exactly once before another
// CPU's bounded wait observes it.
core::arch::global_asm!(
    r#"
.pushsection .text
.global auxos_switch_context
auxos_switch_context:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov [rdi], rsp
    mov cr3, rdx
    mov rsp, rsi
    test rcx, rcx
    jz 1f
    mov qword ptr [rcx], 1
1:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.popsection
"#
);

// SAFETY: Defined by the `global_asm!` block with SysV AMD64 arguments
// `rdi = old_rsp_ptr`, `rsi = new_rsp`, `rdx = new_cr3`, `rcx = optional signal_ptr`.
unsafe extern "C" {
    fn auxos_switch_context(old_rsp: *mut u64, new_rsp: u64, new_cr3: u64, signal_ptr: *mut u64);
}

fn task_ptr(index: usize) -> *mut Task {
    let base = core::ptr::addr_of_mut!(TASKS).cast::<Task>();
    base.wrapping_add(index)
}

fn event_ptr(index: usize) -> *mut EventEntry {
    let base = core::ptr::addr_of_mut!(EVENTS).cast::<EventEntry>();
    base.wrapping_add(index)
}

fn read_event_locked(index: usize) -> EventEntry {
    // SAFETY: Caller holds EVENT_LOCK and passes index below MAX_EVENTS; raw pointer avoids
    // creating an aliased reference into static storage.
    unsafe { core::ptr::read_volatile(event_ptr(index)) }
}

fn write_event_locked(index: usize, entry: EventEntry) {
    // SAFETY: Caller holds EVENT_LOCK and passes index below MAX_EVENTS.
    unsafe { core::ptr::write_volatile(event_ptr(index), entry) };
}

fn push_event_locked(entry: EventEntry) -> bool {
    let index = EVENT_COUNT.load(Ordering::SeqCst);
    if index >= MAX_EVENTS {
        return false;
    }
    write_event_locked(index, entry);
    EVENT_COUNT.store(index + 1, Ordering::SeqCst);
    true
}

fn legacy_zero_check_kind(kind: u64) -> bool {
    #[cfg(feature = "vm-preview")]
    if kind == VM_PREVIEW_KIND {
        return false;
    }
    kind != PORT_KIND && kind != SURFACE_KIND
}

fn anon_heap_kind(kind: u64) -> bool {
    if kind == PORT_KIND || kind == SURFACE_KIND || kind == SMP_WORKER_KIND {
        return true;
    }
    #[cfg(feature = "vm-preview")]
    {
        kind == VM_PREVIEW_KIND
    }
    #[cfg(not(feature = "vm-preview"))]
    {
        false
    }
}

/// Buffer one Ring-3 log message for deterministic per-process emission at completion.
pub(crate) fn record_user_log(pid: u64, message: &[u8]) -> bool {
    if message.is_empty() || message.len() > MAX_EVENT_MESSAGE {
        return false;
    }
    if message.starts_with(b"AUXOS_PORT_")
        || message.starts_with(b"AUXOS_SURFACE_")
        || message.starts_with(b"AUXOS_VM_")
    {
        let Ok(text) = core::str::from_utf8(message) else {
            return false;
        };
        serial_println!("{}", text);
        return true;
    }
    let mut entry = EventEntry::empty();
    entry.pid = pid;
    entry.kind = 0;
    entry.len = message.len() as u8;
    entry.message[..message.len()].copy_from_slice(message);
    let _guard = EVENT_LOCK.lock();
    push_event_locked(entry)
}

fn record_fault_event(pid: u64, vector: u64, error_code: u64, cr2: u64) -> bool {
    let mut entry = EventEntry::empty();
    entry.pid = pid;
    entry.kind = 1;
    entry.vector = vector;
    entry.error_code = error_code;
    entry.cr2 = cr2;
    let _guard = EVENT_LOCK.lock();
    push_event_locked(entry)
}

fn flush_events() {
    let _guard = EVENT_LOCK.lock();
    let mut count = EVENT_COUNT.load(Ordering::SeqCst);
    if count > MAX_EVENTS {
        count = MAX_EVENTS;
    }
    // Stable insertion sort by pid keeps each process's events in program order while making
    // concurrent scheduling interleavings deterministic across cold boots.
    for index in 1..count {
        let key = read_event_locked(index);
        let mut slot = index;
        while slot > 0 {
            let previous = read_event_locked(slot - 1);
            if previous.pid <= key.pid {
                break;
            }
            write_event_locked(slot, previous);
            slot -= 1;
        }
        write_event_locked(slot, key);
    }
    for index in 0..count {
        let entry = read_event_locked(index);
        if entry.kind == 1 {
            serial_println!(
                "AUXOS_VM_FAULT pid={} vec={} err={:#x} cr2={:#x} action=terminated",
                entry.pid,
                entry.vector,
                entry.error_code,
                entry.cr2
            );
        } else {
            let message = match core::str::from_utf8(&entry.message[..entry.len as usize]) {
                Ok(text) => text,
                Err(_) => continue,
            };
            if message.starts_with("AUXOS_PORT_")
                || message.starts_with("AUXOS_SURFACE_")
                || message.starts_with("AUXOS_VM_")
            {
                serial_println!("{}", message);
            } else {
                serial_println!("AUXOS_VM_USER pid={} msg={}", entry.pid, message);
            }
        }
    }
    EVENT_COUNT.store(0, Ordering::SeqCst);
}

fn read_task(index: usize) -> Task {
    // SAFETY: Caller holds SCHED_LOCK and passes a valid task slot index below MAX_TASKS.
    unsafe { core::ptr::read_volatile(task_ptr(index)) }
}

fn write_task(index: usize, task: Task) {
    // SAFETY: Caller holds SCHED_LOCK and passes a valid task slot index below MAX_TASKS.
    unsafe { core::ptr::write_volatile(task_ptr(index), task) };
}

fn update_task(index: usize, update: impl FnOnce(&mut Task)) {
    let mut task = read_task(index);
    update(&mut task);
    write_task(index, task);
}

fn saved_rsp_ptr(index: usize) -> *mut u64 {
    // SAFETY: Caller passes a valid slot index; raw field projection avoids a `&mut` alias
    // across context switches.
    unsafe { core::ptr::addr_of_mut!((*task_ptr(index)).saved_rsp) }
}

fn idle_rsp_ptr(cpu: usize) -> *mut u64 {
    // SAFETY: Only the owning CPU writes its slot; raw pointer used for context save.
    unsafe { core::ptr::addr_of_mut!(IDLE_RSP[cpu]) }
}

fn dead_rsp_ptr(cpu: usize) -> *mut u64 {
    // SAFETY: Only the owning CPU writes its scratch slot; raw pointer used for context save.
    unsafe { core::ptr::addr_of_mut!(DEAD_RSP[cpu]) }
}

fn read_idle_rsp(cpu: usize) -> u64 {
    // SAFETY: Owning CPU reads its own initialized idle context pointer with interrupts off.
    unsafe { core::ptr::read_volatile(idle_rsp_ptr(cpu)) }
}

fn kernel_stack_top(index: usize) -> u64 {
    // SAFETY: `KERNEL_STACKS` is a static aligned array; index is below MAX_TASKS.
    let base = core::ptr::addr_of_mut!(KERNEL_STACKS).cast::<u8>() as u64;
    base + ((index + 1) * KERNEL_STACK_SIZE) as u64
}

fn current_index_for(cpu: usize) -> Option<usize> {
    let raw = CURRENT_TASK[cpu].load(Ordering::SeqCst);
    if raw == NO_TASK {
        None
    } else {
        Some(raw as usize)
    }
}

fn current_index() -> Option<usize> {
    current_index_for(smp::current_cpu_index())
}

fn set_current(cpu: usize, index: Option<usize>) {
    let raw = match index {
        Some(value) => value as u64,
        None => NO_TASK,
    };
    CURRENT_TASK[cpu].store(raw, Ordering::SeqCst);
}

fn find_free_task() -> Option<usize> {
    (0..MAX_TASKS).find(|&index| read_task(index).state == ThreadState::Unused)
}

fn find_task_by_pid(pid: u64) -> Option<usize> {
    for index in 0..MAX_TASKS {
        let task = read_task(index);
        if task.state != ThreadState::Unused && task.pid == pid {
            return Some(index);
        }
    }
    None
}

/// Pick the next runnable task for `cpu` in round-robin order after `after`.
fn pick_next_runnable(after: Option<usize>, cpu: usize) -> Option<usize> {
    let start = match after {
        Some(index) => (index + 1) % MAX_TASKS,
        None => 0,
    };
    let affinity_bit = 1u32.checked_shl(cpu as u32).unwrap_or(0);
    for offset in 0..MAX_TASKS {
        let index = (start + offset) % MAX_TASKS;
        let task = read_task(index);
        if task.state == ThreadState::Runnable && (task.affinity & affinity_bit) != 0 {
            return Some(index);
        }
    }
    None
}

fn initialize_thread_stack(top: u64) -> u64 {
    let aligned = top & !0xF;
    let entry = auxos_thread_bootstrap as *const () as usize as u64;
    let saved = aligned - 64;
    // SAFETY: The thread kernel stack is a static 16 KiB mapped RW-NX kernel buffer; offsets
    // `[aligned-64, aligned)` lie inside it and are exclusively owned by this new thread.
    unsafe {
        core::ptr::write_bytes(saved as *mut u8, 0, 48);
        core::ptr::write_volatile((aligned - 16) as *mut u64, entry);
        core::ptr::write_volatile((aligned - 8) as *mut u64, 0);
    }
    saved
}

fn spawn_error(err: PagingError) -> SysError {
    match err {
        PagingError::Frame(FrameError::OutOfMemory) => SysError::OutOfMemory,
        _ => SysError::OutOfMemory,
    }
}

fn map_initial_page(
    pml4: u64,
    vaddr: u64,
    permissions: PagePermissions,
    contents: Option<&[u8]>,
) -> Result<(), SysError> {
    let frame = memory::alloc_frame().map_err(|_| SysError::OutOfMemory)?;
    if let Some(bytes) = contents {
        let dst = memory::phys_to_virt(frame) as *mut u8;
        // SAFETY: `frame` is a freshly allocated zeroed 4 KiB frame; `bytes` is shorter than
        // one page and copied into its direct-map alias.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        }
    }
    if let Err(err) = paging::map_user_page(pml4, vaddr, frame, permissions) {
        let _ = memory::free_frame(frame);
        return Err(spawn_error(err));
    }
    Ok(())
}

fn create_task(
    kind: u64,
    parent: Option<u64>,
    can_spawn: bool,
    affinity: u32,
) -> Result<usize, SysError> {
    let blob = match kind {
        0 => user_blob::supervisor(),
        WORKER_FAULT_KIND => user_blob::worker_fault(),
        WORKER_OK_KIND => user_blob::worker_ok(),
        SURFACE_PEER_KIND => user_blob::surface_peer(),
        SMP_WORKER_KIND => user_blob::smp_worker(),
        _ => return Err(SysError::InvalidArgument),
    };
    if blob.is_empty() || blob.len() > PAGE_SIZE_USIZE {
        return Err(SysError::InvalidArgument);
    }
    let index = find_free_task().ok_or(SysError::LimitReached)?;
    let pml4 = paging::create_user_space().map_err(spawn_error)?;
    let cleanup = |space: u64| {
        let _ = paging::destroy_user_space(space);
    };
    if let Err(err) = map_initial_page(
        pml4,
        USER_CODE_BASE,
        PagePermissions::USER_EXECUTE,
        Some(blob),
    ) {
        cleanup(pml4);
        return Err(err);
    }
    if let Err(err) = map_initial_page(pml4, USER_DATA_BASE, PagePermissions::USER_DATA, None) {
        cleanup(pml4);
        return Err(err);
    }
    for page in 0..USER_STACK_PAGES {
        let vaddr = USER_STACK_BASE + page * PAGE_SIZE;
        if let Err(err) = map_initial_page(pml4, vaddr, PagePermissions::USER_DATA, None) {
            cleanup(pml4);
            return Err(err);
        }
    }
    let pid = NEXT_PID.fetch_add(1, Ordering::SeqCst);
    let stack_top = kernel_stack_top(index);
    let saved_rsp = initialize_thread_stack(stack_top);
    TASK_EXIT_SIGNAL[index].store(0, Ordering::Release);
    let task = Task {
        pid,
        parent,
        state: ThreadState::Runnable,
        status: 0,
        pml4,
        kernel_stack_top: stack_top,
        saved_rsp,
        user_entry: USER_CODE_BASE,
        user_rsp: USER_STACK_TOP,
        quantum_left: QUANTUM_TICKS,
        can_spawn,
        kind,
        anon_next: 0,
        affinity,
        exit_cpu: u8::MAX,
        handles: cap_table::for_kind(kind),
    };
    write_task(index, task);
    Ok(index)
}

/// Activate `index` as the currently running task on `cpu` (caller holds SCHED_LOCK).
fn activate_task_locked(cpu: usize, index: usize) -> (u64, u64) {
    let task = read_task(index);
    update_task(index, |t| {
        t.state = ThreadState::Running;
        t.quantum_left = QUANTUM_TICKS;
    });
    set_current(cpu, Some(index));
    // SAFETY: Context switch boundary on `cpu` with interrupts disabled; TSS for this CPU is
    // static and owned updates only change RSP0.
    unsafe {
        arch::set_kernel_stack(cpu, task.kernel_stack_top);
    }
    (task.saved_rsp, task.pml4)
}

/// Perform the assembly context switch after releasing the scheduler lock.
fn perform_switch(old_rsp: *mut u64, new_rsp: u64, new_cr3: u64, signal_ptr: *mut u64) {
    // SAFETY: Caller has updated scheduler state and dropped the lock; old_rsp and signal_ptr
    // are valid static/owned locations, new_rsp is a prepared kernel stack pointer, and
    // new_cr3 is a live PML4 frame shared with the kernel mappings.
    unsafe {
        auxos_switch_context(old_rsp, new_rsp, new_cr3, signal_ptr);
    }
}

// SAFETY: Called only from the context-switch machinery on the current task's fresh kernel
// stack with the current task's user PML4 already loaded and interrupts disabled.
#[unsafe(no_mangle)]
extern "C" fn auxos_thread_bootstrap() -> ! {
    let task = {
        let _guard = SCHED_LOCK.lock();
        let Some(index) = current_index() else {
            drop(_guard);
            vm_fail("bootstrap_without_task");
        };
        read_task(index)
    };
    // SAFETY: The scheduler loaded the task PML4, set TSS RSP0 to this kernel stack, and the
    // user code/stack mappings were validated at process creation. The asm frame switches to
    // Ring 3 with all general-purpose registers cleared.
    unsafe {
        enter_user(task.user_entry, task.user_rsp);
    }
}

unsafe fn enter_user(entry: u64, user_rsp: u64) -> ! {
    // SAFETY: Caller guarantees the running address space maps `entry` as executable user code
    // and `[user_rsp - stack_size, user_rsp)` as writable user stack, with a valid GDT user
    // CS/DS selector and IDT installed. `iretq` transfers to Ring 3 with IF=1.
    unsafe {
        core::arch::asm!(
            "push {user_ds}",
            "push rsi",
            "push {rflags}",
            "push {user_cs}",
            "push rdi",
            "xor eax, eax",
            "xor ebx, ebx",
            "xor ecx, ecx",
            "xor edx, edx",
            "xor esi, esi",
            "xor edi, edi",
            "xor ebp, ebp",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            "xor r12d, r12d",
            "xor r13d, r13d",
            "xor r14d, r14d",
            "xor r15d, r15d",
            "iretq",
            user_ds = const USER_DS as u64,
            user_cs = const USER_CS as u64,
            rflags = const USER_RFLAGS,
            in("rsi") user_rsp,
            in("rdi") entry,
            options(noreturn)
        );
    }
}

/// Initialize scheduler accounting with the post-kernel-setup frame baseline.
pub(crate) fn init(baseline_allocated: usize) {
    FRAME_BASELINE.store(baseline_allocated as u64, Ordering::SeqCst);
    for cpu in 0..MAX_CPUS {
        set_current(cpu, None);
    }
}

/// Create the Ring-3 supervisor process pinned to CPU 0.
pub(crate) fn start_supervisor() -> Result<(), SysError> {
    let _guard = SCHED_LOCK.lock();
    let _ = create_task(0, None, true, 1)?;
    Ok(())
}

/// Switch from CPU 0 kernel context into the first runnable CPU-0 user task; returns when all
/// runnable CPU-0 user work has stopped and the scheduler switches back to the idle context.
pub(crate) fn run_until_no_runnable() {
    let plan = {
        let _guard = SCHED_LOCK.lock();
        let Some(first) = pick_next_runnable(None, 0) else {
            return;
        };
        let switch = activate_task_locked(0, first);
        (switch.0, switch.1)
    };
    perform_switch(idle_rsp_ptr(0), plan.0, plan.1, core::ptr::null_mut());
}

/// AP scheduler idle loop: runs tasks whose affinity includes `cpu`, otherwise halts until an
/// IPI wakes it.
pub(crate) fn ap_scheduler_loop(cpu: usize) -> ! {
    loop {
        if crate::smp::run_ap_work_if_pending(cpu) {
            continue;
        }
        let plan = {
            let _guard = SCHED_LOCK.lock();
            pick_next_runnable(None, cpu).map(|next| activate_task_locked(cpu, next))
        };
        if let Some((to_rsp, to_pml4)) = plan {
            perform_switch(idle_rsp_ptr(cpu), to_rsp, to_pml4, core::ptr::null_mut());
        } else {
            // SAFETY: Ring 0 idle loop on this AP stack with no lock held; sti/hlt/cli waits
            // for the next timer/IPI and returns with interrupts disabled.
            unsafe {
                asm!("sti", "hlt", "cli", options(nostack));
            }
        }
    }
}

/// Local APIC timer interrupt entry (vector 32); performs quantum accounting and preemption.
pub(crate) fn on_timer(from_user: bool) {
    crate::timer::eoi();
    let _ = TICKS.fetch_add(1, Ordering::SeqCst);
    if !from_user {
        return;
    }
    let cpu = smp::current_cpu_index();
    let mut switch_plan: Option<(*mut u64, u64, u64)> = None;
    {
        let _guard = SCHED_LOCK.lock();
        let Some(current) = current_index_for(cpu) else {
            return;
        };
        let mut task = read_task(current);
        if task.state != ThreadState::Running {
            return;
        }
        if task.quantum_left > 1 {
            task.quantum_left -= 1;
            write_task(current, task);
            return;
        }
        task.quantum_left = QUANTUM_TICKS;
        write_task(current, task);
        if let Some(next) = pick_next_runnable(Some(current), cpu) {
            update_task(current, |t| t.state = ThreadState::Runnable);
            let (to_rsp, to_pml4) = activate_task_locked(cpu, next);
            let _ = PREEMPTIONS.fetch_add(1, Ordering::SeqCst);
            let _ = PREEMPTIONS_PER_CPU[cpu].fetch_add(1, Ordering::SeqCst);
            switch_plan = Some((saved_rsp_ptr(current), to_rsp, to_pml4));
        }
    }
    if let Some((from_ptr, to_rsp, to_pml4)) = switch_plan {
        perform_switch(from_ptr, to_rsp, to_pml4, core::ptr::null_mut());
    }
}

fn wake_parent(parent_pid: u64) {
    if let Some(parent_index) = find_task_by_pid(parent_pid) {
        update_task(parent_index, |task| {
            if task.state == ThreadState::Blocked {
                task.state = ThreadState::Runnable;
            }
        });
    }
}

/// Terminate the current task, free its address space, and schedule another runnable task.
pub(crate) fn exit_current(code: u64) -> ! {
    terminate_current(code, None);
}

/// Handle a Ring-3 exception, terminating only the faulting process.
pub(crate) fn handle_user_fault(vector: u64, error_code: u64, cr2: u64) -> ! {
    terminate_current(
        0,
        Some(FaultRecord {
            vector,
            error_code,
            cr2,
        }),
    );
}

struct FaultRecord {
    vector: u64,
    error_code: u64,
    cr2: u64,
}

fn terminate_current(code: u64, fault: Option<FaultRecord>) -> ! {
    let cpu = smp::current_cpu_index();
    let (index, to_rsp, to_pml4) = {
        let guard = SCHED_LOCK.lock();
        let Some(index) = current_index_for(cpu) else {
            drop(guard);
            vm_fail("exit_without_task");
        };
        let task = read_task(index);
        let legacy_zero_check = legacy_zero_check_kind(task.kind);
        let data_frame = if legacy_zero_check {
            paging::lookup_mapping(task.pml4, USER_DATA_BASE).map(|e| e.physical_address())
        } else {
            None
        };
        paging::write_cr3(paging::kernel_pml4());
        if task.pml4 != 0 {
            if paging::destroy_user_space(task.pml4).is_err() {
                let _ = RECLAIM_ERRORS.fetch_add(1, Ordering::SeqCst);
            }
            if legacy_zero_check {
                if let Some(frame) = data_frame {
                    if memory::frame_is_zero(frame) {
                        let _ = PROCESS_ZERO_CHECKS.fetch_add(1, Ordering::SeqCst);
                    } else {
                        let _ = RECLAIM_ERRORS.fetch_add(1, Ordering::SeqCst);
                    }
                } else {
                    let _ = RECLAIM_ERRORS.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        let status = match fault {
            Some(record) => {
                let _ = FAULT_COUNT.fetch_add(1, Ordering::SeqCst);
                let _ = record_fault_event(task.pid, record.vector, record.error_code, record.cr2);
                STATUS_FAULT
            }
            None => code,
        };
        update_task(index, |t| {
            t.state = ThreadState::Zombie;
            t.status = status;
            t.pml4 = 0;
            t.exit_cpu = cpu as u8;
            cap_table::revoke_all(&mut t.handles);
        });
        if let Some(parent) = task.parent {
            wake_parent(parent);
        }
        if let Some(next) = pick_next_runnable(Some(index), cpu) {
            let (to_rsp, to_pml4) = activate_task_locked(cpu, next);
            (index, to_rsp, to_pml4)
        } else {
            set_current(cpu, None);
            let to_rsp = read_idle_rsp(cpu);
            (index, to_rsp, paging::kernel_pml4())
        }
    };
    let signal_ptr = TASK_EXIT_SIGNAL[index].as_ptr();
    perform_switch(dead_rsp_ptr(cpu), to_rsp, to_pml4, signal_ptr);
    crate::serial::halt_forever();
}

/// Current Ring-3 task `(pid, pml4)` for syscall handling on the calling CPU.
pub(crate) fn current_identity() -> Option<(u64, u64)> {
    let cpu = smp::current_cpu_index();
    let _guard = SCHED_LOCK.lock();
    let index = current_index_for(cpu)?;
    let task = read_task(index);
    if task.state == ThreadState::Unused || task.state == ThreadState::Zombie {
        None
    } else {
        Some((task.pid, task.pml4))
    }
}

/// True when the calling Ring-3 task holds a live capability of `kind`.
#[cfg(feature = "vm-preview")]
pub(crate) fn current_has_cap(kind: CapKind) -> bool {
    let cpu = smp::current_cpu_index();
    let _guard = SCHED_LOCK.lock();
    let Some(index) = current_index_for(cpu) else {
        return false;
    };
    let task = read_task(index);
    if task.state == ThreadState::Unused || task.state == ThreadState::Zombie {
        return false;
    }
    cap_table::has(&task.handles, kind)
}

/// Idle the current VM preview task for `ms` timer ticks with interrupts enabled for HLT.
#[cfg(feature = "vm-preview")]
pub(crate) fn sleep_ms(ms: u64) {
    let target = TICKS.load(Ordering::SeqCst).saturating_add(ms);
    while TICKS.load(Ordering::SeqCst) < target {
        // SAFETY: `hlt` with the APIC timer armed and interrupts enabled wakes on the next
        // timer tick; interrupts are masked again immediately on return. No scheduler lock
        // is held at this call site.
        unsafe {
            asm!("sti", "hlt", "cli", options(nostack));
        }
    }
}

/// Monotonic timer tick count.
pub(crate) fn tick_count() -> u64 {
    TICKS.load(Ordering::SeqCst)
}

/// Monotonic nanoseconds derived from the kernel's periodic timer ticks (1 ms nominal).
pub(crate) fn monotonic_ns() -> u64 {
    TICKS.load(Ordering::SeqCst).saturating_mul(1_000_000)
}

/// Per-CPU preemption counters for SMP scheduler evidence.
pub(crate) fn preemptions_per_cpu() -> [u64; MAX_CPUS] {
    let mut values = [0u64; MAX_CPUS];
    for (index, slot) in values.iter_mut().enumerate() {
        *slot = PREEMPTIONS_PER_CPU[index].load(Ordering::SeqCst);
    }
    values
}

/// Map zeroed anonymous writable pages into the current PORT task's heap window.
pub(crate) fn map_anon_current(pages: u64) -> Result<u64, SysError> {
    if pages == 0 || pages > 4096 {
        return Err(SysError::InvalidArgument);
    }
    let cpu = smp::current_cpu_index();
    let _guard = SCHED_LOCK.lock();
    let index = current_index_for(cpu).ok_or(SysError::NotFound)?;
    let mut task = read_task(index);
    if task.state != ThreadState::Running || !anon_heap_kind(task.kind) || task.anon_next == 0 {
        return Err(SysError::NotPermitted);
    }
    let bytes = pages.checked_mul(PAGE_SIZE).ok_or(SysError::OutOfMemory)?;
    let end = task
        .anon_next
        .checked_add(bytes)
        .ok_or(SysError::OutOfMemory)?;
    if end > PORT_HEAP_BASE + 0x2000_0000 {
        return Err(SysError::OutOfMemory);
    }
    let base = task.anon_next;
    let mut page = base;
    let mut remaining = pages;
    while remaining > 0 {
        let frame = match memory::alloc_frame() {
            Ok(frame) => frame,
            Err(_) => {
                task.anon_next = page;
                write_task(index, task);
                return Err(SysError::OutOfMemory);
            }
        };
        if paging::map_user_page(task.pml4, page, frame, PagePermissions::USER_DATA).is_err() {
            let _ = memory::free_frame(frame);
            task.anon_next = page;
            write_task(index, task);
            return Err(SysError::OutOfMemory);
        }
        page = match page.checked_add(PAGE_SIZE) {
            Some(next) => next,
            None => {
                task.anon_next = page;
                write_task(index, task);
                return Err(SysError::OutOfMemory);
            }
        };
        remaining -= 1;
    }
    task.anon_next = page;
    write_task(index, task);
    Ok(base)
}

/// Spawn a child process on behalf of the current task if it holds the spawn right.
pub(crate) fn spawn_from_current(kind: u64) -> Result<u64, SysError> {
    let _guard = SCHED_LOCK.lock();
    let cpu = smp::current_cpu_index();
    let index = current_index_for(cpu).ok_or(SysError::NotFound)?;
    let parent = read_task(index);
    if parent.state != ThreadState::Running {
        return Err(SysError::NotFound);
    }
    if !parent.can_spawn {
        let _ = SPAWN_DENIED.fetch_add(1, Ordering::SeqCst);
        return Err(SysError::NotPermitted);
    }
    if kind != WORKER_FAULT_KIND && kind != WORKER_OK_KIND {
        return Err(SysError::InvalidArgument);
    }
    let child = create_task(kind, Some(parent.pid), false, parent.affinity)?;
    Ok(read_task(child).pid)
}

/// Wait for a child of the current task, blocking the caller until it becomes a zombie.
pub(crate) fn wait_child(pid: u64, status_ptr: u64) -> Result<u64, SysError> {
    loop {
        let cpu = smp::current_cpu_index();
        enum WaitStep {
            Switch(*mut u64, u64, u64),
            Zombie(usize, u64, u64),
            Error(SysError),
        }
        let step = {
            let _guard = SCHED_LOCK.lock();
            let current = match current_index_for(cpu) {
                Some(index) => index,
                None => return Err(SysError::NotFound),
            };
            let caller = read_task(current);
            if caller.state != ThreadState::Running {
                return Err(SysError::NotFound);
            }
            if status_ptr != 0 {
                uaccess::validate_user_range(caller.pml4, status_ptr, 8, true)?;
            }
            let child_index = match find_task_by_pid(pid) {
                Some(index) => index,
                None => return Err(SysError::NotFound),
            };
            let child = read_task(child_index);
            if child.parent != Some(caller.pid) {
                return Err(SysError::NotFound);
            }
            if child.state == ThreadState::Zombie {
                WaitStep::Zombie(child_index, child.status, caller.pml4)
            } else if child.state == ThreadState::Unused {
                WaitStep::Error(SysError::NotFound)
            } else {
                update_task(current, |t| t.state = ThreadState::Blocked);
                if let Some(next) = pick_next_runnable(Some(current), cpu) {
                    let (to_rsp, to_pml4) = activate_task_locked(cpu, next);
                    WaitStep::Switch(saved_rsp_ptr(current), to_rsp, to_pml4)
                } else {
                    update_task(current, |t| t.state = ThreadState::Running);
                    let _ = DEADLOCK_DETECTED.fetch_add(1, Ordering::SeqCst);
                    WaitStep::Error(SysError::WouldBlock)
                }
            }
        };
        match step {
            WaitStep::Switch(from_ptr, to_rsp, to_pml4) => {
                perform_switch(from_ptr, to_rsp, to_pml4, core::ptr::null_mut());
            }
            WaitStep::Error(err) => return Err(err),
            WaitStep::Zombie(child_index, status, caller_pml4) => {
                if status_ptr != 0 {
                    uaccess::write_user_u64(caller_pml4, status_ptr, status)?;
                }
                let mut spins = 0u32;
                while TASK_EXIT_SIGNAL[child_index].load(Ordering::Acquire) == 0 {
                    core::hint::spin_loop();
                    spins += 1;
                    if spins >= EXIT_SIGNAL_SPIN_LIMIT {
                        return Err(SysError::WouldBlock);
                    }
                }
                let _guard = SCHED_LOCK.lock();
                let child = read_task(child_index);
                if child.state != ThreadState::Zombie {
                    return Err(SysError::NotFound);
                }
                write_task(child_index, Task::empty());
                TASK_EXIT_SIGNAL[child_index].store(0, Ordering::Release);
                return Ok(0);
            }
        }
    }
}

/// Result of reaping a detached SMP user worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReapedTask {
    pub(crate) status: u64,
    pub(crate) exit_cpu: u8,
}

/// Spawn a detached Ring-3 SMP worker pinned to the specified CPU affinity mask.
pub(crate) fn spawn_detached_worker(affinity: u32) -> Result<u64, SysError> {
    if affinity == 0 {
        return Err(SysError::InvalidArgument);
    }
    let valid_mask = (1u32 << smp::cpu_count()).wrapping_sub(1);
    if affinity & !valid_mask != 0 {
        return Err(SysError::InvalidArgument);
    }
    let (pid, kick_mask) = {
        let _guard = SCHED_LOCK.lock();
        let index = create_task(SMP_WORKER_KIND, None, false, affinity)?;
        let mut task = read_task(index);
        task.anon_next = PORT_HEAP_BASE;
        write_task(index, task);
        (task.pid, affinity & !1u32)
    };
    let mut cpu = 1usize;
    while cpu < smp::cpu_count() {
        if kick_mask & (1u32 << cpu) != 0 {
            smp::kick_cpu(cpu);
        }
        cpu += 1;
    }
    Ok(pid)
}

/// Reap a detached SMP worker after bounded wait for its zombie state and off-CPU signal.
pub(crate) fn reap_detached(pid: u64) -> Result<ReapedTask, &'static str> {
    let mut spins = 0u32;
    loop {
        {
            let _guard = SCHED_LOCK.lock();
            let Some(index) = find_task_by_pid(pid) else {
                return Err("task_not_found");
            };
            let task = read_task(index);
            if task.state == ThreadState::Zombie
                && TASK_EXIT_SIGNAL[index].load(Ordering::Acquire) == 1
            {
                let result = ReapedTask {
                    status: task.status,
                    exit_cpu: task.exit_cpu,
                };
                write_task(index, Task::empty());
                TASK_EXIT_SIGNAL[index].store(0, Ordering::Release);
                return Ok(result);
            }
        }
        core::hint::spin_loop();
        spins += 1;
        if spins >= REAP_SPIN_LIMIT {
            return Err("reap_timeout");
        }
    }
}

/// Validate the completed supervisor run, reclaim process metadata, and check frame reuse.
pub(crate) fn finalize() -> Result<(), FinalizeError> {
    let result = {
        let _guard = SCHED_LOCK.lock();
        finalize_inner()
    };
    flush_events();
    result
}

fn finalize_inner() -> Result<(), FinalizeError> {
    if DEADLOCK_DETECTED.load(Ordering::SeqCst) != 0 {
        return Err(FinalizeError::PendingTasks);
    }
    let mut supervisor_index = None;
    for index in 0..MAX_TASKS {
        let task = read_task(index);
        if task.state == ThreadState::Unused {
            continue;
        }
        if task.parent.is_none() && task.pid == 1 && task.kind == 0 {
            supervisor_index = Some(index);
        } else {
            return Err(FinalizeError::ChildNotReaped);
        }
    }
    let supervisor_index = supervisor_index.ok_or(FinalizeError::NoSupervisor)?;
    let supervisor = read_task(supervisor_index);
    if supervisor.state != ThreadState::Zombie {
        return Err(FinalizeError::SupervisorNotExited);
    }
    if supervisor.status != 0 {
        return Err(FinalizeError::SupervisorNonZeroStatus);
    }
    if FAULT_COUNT.load(Ordering::SeqCst) != 1 {
        return Err(FinalizeError::FaultCountMismatch);
    }
    if SPAWN_DENIED.load(Ordering::SeqCst) != 1 {
        return Err(FinalizeError::SpawnDenialMismatch);
    }
    if PREEMPTIONS.load(Ordering::SeqCst) == 0 {
        return Err(FinalizeError::NoTimerPreemption);
    }
    if RECLAIM_ERRORS.load(Ordering::SeqCst) != 0 {
        return Err(FinalizeError::ReclaimError);
    }
    if PROCESS_ZERO_CHECKS.load(Ordering::SeqCst) < 3 {
        return Err(FinalizeError::ProcessZeroCheckFailed);
    }
    let baseline = FRAME_BASELINE.load(Ordering::SeqCst) as usize;
    if memory::stats().allocated != baseline {
        return Err(FinalizeError::FrameLeak);
    }
    // Explicitly reallocate one frame after all user processes died and verify zeroed reuse.
    let probe = memory::alloc_frame().map_err(|_| FinalizeError::FrameLeak)?;
    let zero = memory::frame_is_zero(probe);
    if memory::free_frame(probe).is_err() {
        return Err(FinalizeError::ReclaimError);
    }
    if !zero {
        return Err(FinalizeError::ReuseNotZero);
    }
    if memory::stats().allocated != baseline {
        return Err(FinalizeError::FrameLeak);
    }
    write_task(supervisor_index, Task::empty());
    TASK_EXIT_SIGNAL[supervisor_index].store(0, Ordering::Release);
    for index in 0..MAX_TASKS {
        if read_task(index).state != ThreadState::Unused {
            return Err(FinalizeError::PendingTasks);
        }
    }
    Ok(())
}

/// Structured failures from the embedded unprivileged PORT runtime run.
#[cfg(feature = "port-runtime")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PortError {
    Space,
    Load(crate::port_user::PortLoadError),
    Stack,
    Limit,
    TaskState,
    Exit,
    Reclaim,
    FrameLeak,
    Probe,
}

#[cfg(feature = "port-runtime")]
impl PortError {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Space => "create_space",
            Self::Load(err) => err.as_str(),
            Self::Stack => "map_stack",
            Self::Limit => "task_limit",
            Self::TaskState => "task_state",
            Self::Exit => "port_exit_nonzero",
            Self::Reclaim => "reclaim_error",
            Self::FrameLeak => "frame_leak",
            Self::Probe => "frame_probe",
        }
    }
}

/// Load and run the embedded PORT ELF as an unprivileged ring-3 task after the VM supervisor run.
#[cfg(feature = "port-runtime")]
pub(crate) fn run_port(elf: &[u8]) -> Result<(), PortError> {
    let baseline = memory::stats().allocated;
    let pml4 = paging::create_user_space().map_err(|_| PortError::Space)?;
    let entry = match crate::port_user::load_into(pml4, elf) {
        Ok(entry) => entry,
        Err(err) => {
            let _ = paging::destroy_user_space(pml4);
            return Err(PortError::Load(err));
        }
    };
    for page_index in 0..PORT_STACK_PAGES {
        let vaddr = PORT_STACK_BASE + page_index * PAGE_SIZE;
        let frame = match memory::alloc_frame() {
            Ok(frame) => frame,
            Err(_) => {
                let _ = paging::destroy_user_space(pml4);
                return Err(PortError::Stack);
            }
        };
        if paging::map_user_page(pml4, vaddr, frame, PagePermissions::USER_DATA).is_err() {
            let _ = memory::free_frame(frame);
            let _ = paging::destroy_user_space(pml4);
            return Err(PortError::Stack);
        }
    }
    let index = {
        let _guard = SCHED_LOCK.lock();
        let Some(index) = find_free_task() else {
            drop(_guard);
            let _ = paging::destroy_user_space(pml4);
            return Err(PortError::Limit);
        };
        let pid = NEXT_PID.fetch_add(1, Ordering::SeqCst);
        let stack_top = kernel_stack_top(index);
        let saved_rsp = initialize_thread_stack(stack_top);
        TASK_EXIT_SIGNAL[index].store(0, Ordering::Release);
        write_task(
            index,
            Task {
                pid,
                parent: None,
                state: ThreadState::Runnable,
                status: 0,
                pml4,
                kernel_stack_top: stack_top,
                saved_rsp,
                user_entry: entry,
                user_rsp: PORT_STACK_TOP,
                quantum_left: QUANTUM_TICKS,
                can_spawn: false,
                kind: PORT_KIND,
                anon_next: PORT_HEAP_BASE,
                affinity: 1,
                exit_cpu: u8::MAX,
                handles: EMPTY_TABLE,
            },
        );
        index
    };
    run_until_no_runnable();
    let (finished, finished_pid) = {
        let _guard = SCHED_LOCK.lock();
        let finished = read_task(index);
        write_task(index, Task::empty());
        TASK_EXIT_SIGNAL[index].store(0, Ordering::Release);
        (finished, finished.pid)
    };
    flush_events();
    if finished.state != ThreadState::Zombie {
        return Err(PortError::TaskState);
    }
    if finished.status != 0 {
        serial_println!(
            "AUXOS_PORT_EXIT pid={} status={}",
            finished_pid,
            finished.status
        );
        return Err(PortError::Exit);
    }
    if RECLAIM_ERRORS.load(Ordering::SeqCst) != 0 {
        return Err(PortError::Reclaim);
    }
    if memory::stats().allocated != baseline {
        return Err(PortError::FrameLeak);
    }
    let probe = memory::alloc_frame().map_err(|_| PortError::Probe)?;
    if !memory::frame_is_zero(probe) {
        let _ = memory::free_frame(probe);
        return Err(PortError::Probe);
    }
    if memory::free_frame(probe).is_err() {
        return Err(PortError::Reclaim);
    }
    if memory::stats().allocated != baseline {
        return Err(PortError::FrameLeak);
    }
    serial_println!(
        "AUXOS_PORT_KERNEL status=pass pid={} entry={:#x} stack_pages={} frame_leak=0",
        finished_pid,
        entry,
        PORT_STACK_PAGES
    );
    Ok(())
}

/// Structured failures from the embedded SURFACE inspector plus unrelated peer run.
#[cfg(feature = "surface-runtime")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SurfaceError {
    Space,
    Load(crate::port_user::PortLoadError),
    Stack,
    Limit,
    TaskState,
    Exit,
    Reclaim,
    FrameLeak,
    Probe,
    NoPreemption,
}

#[cfg(feature = "surface-runtime")]
impl SurfaceError {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Space => "create_space",
            Self::Load(err) => err.as_str(),
            Self::Stack => "map_stack",
            Self::Limit => "task_limit",
            Self::TaskState => "task_state",
            Self::Exit => "surface_exit_nonzero",
            Self::Reclaim => "reclaim_error",
            Self::FrameLeak => "frame_leak",
            Self::Probe => "frame_probe",
            Self::NoPreemption => "no_surface_preemption",
        }
    }
}

/// Load and run the SURFACE inspector alongside an unrelated peer pinned to CPU 0.
#[cfg(feature = "surface-runtime")]
pub(crate) fn run_surface(elf: &[u8]) -> Result<(), SurfaceError> {
    let baseline = memory::stats().allocated;
    let pml4 = paging::create_user_space().map_err(|_| SurfaceError::Space)?;
    let entry = match crate::port_user::load_into(pml4, elf) {
        Ok(entry) => entry,
        Err(err) => {
            let _ = paging::destroy_user_space(pml4);
            return Err(SurfaceError::Load(err));
        }
    };
    for page_index in 0..PORT_STACK_PAGES {
        let vaddr = PORT_STACK_BASE + page_index * PAGE_SIZE;
        let frame = match memory::alloc_frame() {
            Ok(frame) => frame,
            Err(_) => {
                let _ = paging::destroy_user_space(pml4);
                return Err(SurfaceError::Stack);
            }
        };
        if paging::map_user_page(pml4, vaddr, frame, PagePermissions::USER_DATA).is_err() {
            let _ = memory::free_frame(frame);
            let _ = paging::destroy_user_space(pml4);
            return Err(SurfaceError::Stack);
        }
    }
    let (inspector_index, inspector_pid, peer_index, peer_pid) = {
        let _guard = SCHED_LOCK.lock();
        let free_tasks = (0..MAX_TASKS)
            .filter(|&index| read_task(index).state == ThreadState::Unused)
            .count();
        if free_tasks < 2 {
            drop(_guard);
            let _ = paging::destroy_user_space(pml4);
            return Err(SurfaceError::Limit);
        }
        let Some(inspector_index) = find_free_task() else {
            drop(_guard);
            let _ = paging::destroy_user_space(pml4);
            return Err(SurfaceError::Limit);
        };
        let inspector_pid = NEXT_PID.fetch_add(1, Ordering::SeqCst);
        let stack_top = kernel_stack_top(inspector_index);
        let saved_rsp = initialize_thread_stack(stack_top);
        TASK_EXIT_SIGNAL[inspector_index].store(0, Ordering::Release);
        write_task(
            inspector_index,
            Task {
                pid: inspector_pid,
                parent: None,
                state: ThreadState::Runnable,
                status: 0,
                pml4,
                kernel_stack_top: stack_top,
                saved_rsp,
                user_entry: entry,
                user_rsp: PORT_STACK_TOP,
                quantum_left: QUANTUM_TICKS,
                can_spawn: false,
                kind: SURFACE_KIND,
                anon_next: PORT_HEAP_BASE,
                affinity: 1,
                exit_cpu: u8::MAX,
                handles: EMPTY_TABLE,
            },
        );
        let peer_index = match create_task(SURFACE_PEER_KIND, None, false, 1) {
            Ok(index) => index,
            Err(err) => {
                let inspector = read_task(inspector_index);
                if inspector.pml4 != 0 {
                    let _ = paging::destroy_user_space(inspector.pml4);
                }
                write_task(inspector_index, Task::empty());
                TASK_EXIT_SIGNAL[inspector_index].store(0, Ordering::Release);
                return Err(match err {
                    SysError::LimitReached => SurfaceError::Limit,
                    _ => SurfaceError::Stack,
                });
            }
        };
        let peer_pid = read_task(peer_index).pid;
        (inspector_index, inspector_pid, peer_index, peer_pid)
    };
    let preemptions_before = PREEMPTIONS.load(Ordering::SeqCst);
    run_until_no_runnable();
    let preemptions_surface = PREEMPTIONS
        .load(Ordering::SeqCst)
        .saturating_sub(preemptions_before);
    let (inspector, peer) = {
        let _guard = SCHED_LOCK.lock();
        let inspector = read_task(inspector_index);
        let peer = read_task(peer_index);
        write_task(inspector_index, Task::empty());
        write_task(peer_index, Task::empty());
        TASK_EXIT_SIGNAL[inspector_index].store(0, Ordering::Release);
        TASK_EXIT_SIGNAL[peer_index].store(0, Ordering::Release);
        (inspector, peer)
    };
    flush_events();
    if inspector.state != ThreadState::Zombie || peer.state != ThreadState::Zombie {
        return Err(SurfaceError::TaskState);
    }
    if inspector.status != 0 || peer.status != 0 {
        serial_println!(
            "AUXOS_SURFACE_EXIT inspector_pid={} inspector_status={} peer_pid={} peer_status={}",
            inspector.pid,
            inspector.status,
            peer.pid,
            peer.status
        );
        return Err(SurfaceError::Exit);
    }
    if preemptions_surface == 0 {
        return Err(SurfaceError::NoPreemption);
    }
    if RECLAIM_ERRORS.load(Ordering::SeqCst) != 0 {
        return Err(SurfaceError::Reclaim);
    }
    if memory::stats().allocated != baseline {
        return Err(SurfaceError::FrameLeak);
    }
    let probe = memory::alloc_frame().map_err(|_| SurfaceError::Probe)?;
    if !memory::frame_is_zero(probe) {
        let _ = memory::free_frame(probe);
        return Err(SurfaceError::Probe);
    }
    if memory::free_frame(probe).is_err() {
        return Err(SurfaceError::Reclaim);
    }
    if memory::stats().allocated != baseline {
        return Err(SurfaceError::FrameLeak);
    }
    serial_println!(
        "AUXOS_SURFACE_KERNEL status=pass inspector_pid={} peer_pid={} entry={:#x} stack_pages={} peer_exit=0 inspector_exit=0 preemptions=observed frame_leak=0",
        inspector_pid,
        peer_pid,
        entry,
        PORT_STACK_PAGES
    );
    Ok(())
}

/// Load the VM desktop ELF from AuxFS (`desktop.elf`) when present and valid, otherwise
/// fall back to the embedded ELF (ISO/read-only or missing app image).
#[cfg(feature = "vm-preview")]
fn load_preview_image(embedded: &[u8]) -> Result<(u64, u64, &'static str, usize), &'static str> {
    if crate::auxfs_ro::probe() {
        match crate::auxfs_ro::find_file("desktop.elf") {
            Ok(file) => {
                let pml4 = paging::create_user_space().map_err(|_| "vm_preview_space")?;
                match crate::port_user::load_from_source(pml4, &file) {
                    Ok(entry) => return Ok((pml4, entry, "disk", file.size())),
                    Err(err) => {
                        let _ = paging::destroy_user_space(pml4);
                        serial_println!(
                            "AUXOS_VM_APP_LOAD_FAIL source=disk file=desktop.elf reason={} fallback=embedded",
                            err.as_str()
                        );
                    }
                }
            }
            Err(reason) => {
                if reason != "not_found" {
                    serial_println!(
                        "AUXOS_VM_APP_LOAD_FAIL source=disk file=desktop.elf reason={} fallback=embedded",
                        reason
                    );
                }
            }
        }
    }
    let pml4 = paging::create_user_space().map_err(|_| "vm_preview_space")?;
    match crate::port_user::load_into(pml4, embedded) {
        Ok(entry) => Ok((pml4, entry, "embedded", embedded.len())),
        Err(err) => {
            let _ = paging::destroy_user_space(pml4);
            Err(err.as_str())
        }
    }
}

/// Load and run the interactive VM desktop preview ELF as an unprivileged Ring-3 task.
#[cfg(feature = "vm-preview")]
pub(crate) fn run_vm_preview(elf: &[u8]) -> Result<(), &'static str> {
    let baseline = memory::stats().allocated;
    let (pml4, entry, source, app_bytes) = load_preview_image(elf)?;
    serial_println!(
        "AUXOS_VM_APP_LOAD source={} file={} bytes={}",
        source,
        if source == "disk" {
            "desktop.elf"
        } else {
            "embedded"
        },
        app_bytes
    );
    for page_index in 0..PORT_STACK_PAGES {
        let vaddr = PORT_STACK_BASE + page_index * PAGE_SIZE;
        let frame = match memory::alloc_frame() {
            Ok(frame) => frame,
            Err(_) => {
                let _ = paging::destroy_user_space(pml4);
                return Err("vm_preview_stack");
            }
        };
        if paging::map_user_page(pml4, vaddr, frame, PagePermissions::USER_DATA).is_err() {
            let _ = memory::free_frame(frame);
            let _ = paging::destroy_user_space(pml4);
            return Err("vm_preview_stack");
        }
    }
    let index = {
        let _guard = SCHED_LOCK.lock();
        let Some(index) = find_free_task() else {
            drop(_guard);
            let _ = paging::destroy_user_space(pml4);
            return Err("vm_preview_limit");
        };
        let pid = NEXT_PID.fetch_add(1, Ordering::SeqCst);
        let stack_top = kernel_stack_top(index);
        let saved_rsp = initialize_thread_stack(stack_top);
        TASK_EXIT_SIGNAL[index].store(0, Ordering::Release);
        write_task(
            index,
            Task {
                pid,
                parent: None,
                state: ThreadState::Runnable,
                status: 0,
                pml4,
                kernel_stack_top: stack_top,
                saved_rsp,
                user_entry: entry,
                user_rsp: PORT_STACK_TOP,
                quantum_left: QUANTUM_TICKS,
                can_spawn: false,
                kind: VM_PREVIEW_KIND,
                anon_next: PORT_HEAP_BASE,
                affinity: 1,
                exit_cpu: u8::MAX,
                handles: cap_table::for_kind(VM_PREVIEW_KIND),
            },
        );
        index
    };
    serial_println!(
        "AUXOS_VM_PREVIEW_KERNEL status=launched pid={} entry={:#x}",
        read_task_pid(index),
        entry
    );
    run_until_no_runnable();
    let finished = {
        let _guard = SCHED_LOCK.lock();
        let finished = read_task(index);
        write_task(index, Task::empty());
        TASK_EXIT_SIGNAL[index].store(0, Ordering::Release);
        finished
    };
    flush_events();
    serial_println!(
        "AUXOS_VM_PREVIEW_KERNEL status=exited pid={} exit_status={}",
        finished.pid,
        finished.status
    );
    if finished.state != ThreadState::Zombie {
        return Err("vm_preview_task_state");
    }
    if finished.status != 0 {
        return Err("vm_preview_exit_nonzero");
    }
    if RECLAIM_ERRORS.load(Ordering::SeqCst) != 0 {
        return Err("vm_preview_reclaim");
    }
    if memory::stats().allocated != baseline {
        return Err("vm_preview_frame_leak");
    }
    Ok(())
}

#[cfg(feature = "vm-preview")]
fn read_task_pid(index: usize) -> u64 {
    read_task(index).pid
}

fn vm_fail(reason: &'static str) -> ! {
    serial_println!("AUXOS_VM_FAIL reason={}", reason);
    serial::exit_machine(EXIT_VM_FAILED)
}
