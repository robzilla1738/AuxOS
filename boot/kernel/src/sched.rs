//! Preemptive single-core user scheduler, thread state machine, process teardown, and VM
//! supervisor finalization.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use auxos_kernel_memory::{FrameError, PAGE_SIZE, PAGE_SIZE_USIZE, PagePermissions};

use crate::arch::{self, USER_CS, USER_DS};
use crate::memory;
use crate::paging::{self, PagingError};
use crate::process::{
    MAX_USER_MESSAGE, PORT_KIND, STATUS_FAULT, SURFACE_KIND, SURFACE_PEER_KIND, SysError,
    USER_CODE_BASE, USER_DATA_BASE, USER_STACK_BASE, USER_STACK_PAGES, USER_STACK_TOP,
    WORKER_FAULT_KIND, WORKER_OK_KIND,
};
use crate::serial::{self, EXIT_VM_FAILED};
use crate::serial_println;
use crate::uaccess;
use crate::user_blob;

const MAX_TASKS: usize = 8;
const KERNEL_STACK_SIZE: usize = 16 * 1024;
const QUANTUM_TICKS: u32 = 2;
const NO_TASK: u64 = u64::MAX;
const USER_RFLAGS: u64 = 0x202;
const MAX_EVENTS: usize = 128;
const MAX_EVENT_MESSAGE: usize = MAX_USER_MESSAGE;
/// High user stack region reserved for the unprivileged PORT runtime (2 MiB).
#[cfg(any(feature = "port-runtime", feature = "surface-runtime"))]
const PORT_STACK_BASE: u64 = 0x7F00_0000;
#[cfg(any(feature = "port-runtime", feature = "surface-runtime"))]
const PORT_STACK_PAGES: u64 = 512;
#[cfg(any(feature = "port-runtime", feature = "surface-runtime"))]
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
static mut KERNEL_RSP: u64 = 0;
static EVENT_COUNT: AtomicUsize = AtomicUsize::new(0);

static CURRENT_TASK: AtomicU64 = AtomicU64::new(NO_TASK);
static NEXT_PID: AtomicU64 = AtomicU64::new(1);
static TICKS: AtomicU64 = AtomicU64::new(0);
static PREEMPTIONS: AtomicU64 = AtomicU64::new(0);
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

// SAFETY: Runs on the single core with interrupts disabled; switches to a kernel stack that
// was statically embedded in the kernel image and mapped in every address space.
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

// SAFETY: Defined by the `global_asm!` block above with SysV AMD64 argument registers
// `rdi = old_rsp_ptr`, `rsi = new_rsp`, `rdx = new_cr3`.
unsafe extern "C" {
    fn auxos_switch_context(old_rsp: *mut u64, new_rsp: u64, new_cr3: u64);
}

fn task_ptr(index: usize) -> *mut Task {
    let base = core::ptr::addr_of_mut!(TASKS).cast::<Task>();
    base.wrapping_add(index)
}

fn event_ptr(index: usize) -> *mut EventEntry {
    let base = core::ptr::addr_of_mut!(EVENTS).cast::<EventEntry>();
    base.wrapping_add(index)
}

fn read_event(index: usize) -> EventEntry {
    // SAFETY: Caller passes a valid event index below MAX_EVENTS; single-core access while
    // interrupts are disabled.
    unsafe { core::ptr::read_volatile(event_ptr(index)) }
}

fn write_event(index: usize, entry: EventEntry) {
    // SAFETY: Caller passes a valid event index below MAX_EVENTS; single-core access while
    // interrupts are disabled.
    unsafe { core::ptr::write_volatile(event_ptr(index), entry) };
}

fn push_event(entry: EventEntry) -> bool {
    let index = EVENT_COUNT.load(Ordering::SeqCst);
    if index >= MAX_EVENTS {
        return false;
    }
    write_event(index, entry);
    EVENT_COUNT.store(index + 1, Ordering::SeqCst);
    true
}

/// Buffer one Ring-3 log message for deterministic per-process emission at completion.
pub(crate) fn record_user_log(pid: u64, message: &[u8]) -> bool {
    if message.is_empty() || message.len() > MAX_EVENT_MESSAGE {
        return false;
    }
    if message.starts_with(b"AUXOS_PORT_") || message.starts_with(b"AUXOS_SURFACE_") {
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
    push_event(entry)
}

fn record_fault_event(pid: u64, vector: u64, error_code: u64, cr2: u64) -> bool {
    let mut entry = EventEntry::empty();
    entry.pid = pid;
    entry.kind = 1;
    entry.vector = vector;
    entry.error_code = error_code;
    entry.cr2 = cr2;
    push_event(entry)
}

fn flush_events() {
    let mut count = EVENT_COUNT.load(Ordering::SeqCst);
    if count > MAX_EVENTS {
        count = MAX_EVENTS;
    }
    // Stable insertion sort by pid keeps each process's events in program order while making
    // concurrent scheduling interleavings deterministic across cold boots.
    for index in 1..count {
        let key = read_event(index);
        let mut slot = index;
        while slot > 0 {
            let previous = read_event(slot - 1);
            if previous.pid <= key.pid {
                break;
            }
            write_event(slot, previous);
            slot -= 1;
        }
        write_event(slot, key);
    }
    for index in 0..count {
        let entry = read_event(index);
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
            if message.starts_with("AUXOS_PORT_") || message.starts_with("AUXOS_SURFACE_") {
                serial_println!("{}", message);
            } else {
                serial_println!("AUXOS_VM_USER pid={} msg={}", entry.pid, message);
            }
        }
    }
    EVENT_COUNT.store(0, Ordering::SeqCst);
}

fn read_task(index: usize) -> Task {
    // SAFETY: Caller passes a valid task slot index; single-core interrupts-disabled access.
    unsafe { core::ptr::read_volatile(task_ptr(index)) }
}

fn write_task(index: usize, task: Task) {
    // SAFETY: Caller passes a valid task slot index; single-core interrupts-disabled access.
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

fn kernel_stack_top(index: usize) -> u64 {
    // SAFETY: `KERNEL_STACKS` is a static aligned array; index is below MAX_TASKS.
    let base = core::ptr::addr_of_mut!(KERNEL_STACKS).cast::<u8>() as u64;
    base + ((index + 1) * KERNEL_STACK_SIZE) as u64
}

fn current_index() -> Option<usize> {
    let raw = CURRENT_TASK.load(Ordering::SeqCst);
    if raw == NO_TASK {
        None
    } else {
        Some(raw as usize)
    }
}

fn set_current(index: Option<usize>) {
    let raw = match index {
        Some(value) => value as u64,
        None => NO_TASK,
    };
    CURRENT_TASK.store(raw, Ordering::SeqCst);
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

/// Pick the next runnable task in round-robin order after `after`.
fn pick_next_runnable(after: Option<usize>) -> Option<usize> {
    let start = match after {
        Some(index) => (index + 1) % MAX_TASKS,
        None => 0,
    };
    for offset in 0..MAX_TASKS {
        let index = (start + offset) % MAX_TASKS;
        if read_task(index).state == ThreadState::Runnable {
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

fn create_task(kind: u64, parent: Option<u64>, can_spawn: bool) -> Result<usize, SysError> {
    let blob = match kind {
        0 => user_blob::supervisor(),
        WORKER_FAULT_KIND => user_blob::worker_fault(),
        WORKER_OK_KIND => user_blob::worker_ok(),
        SURFACE_PEER_KIND => user_blob::surface_peer(),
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
    };
    write_task(index, task);
    Ok(index)
}

// SAFETY: Called only from the context-switch machinery on the current task's fresh kernel
// stack with the current task's user PML4 already loaded and interrupts disabled.
#[unsafe(no_mangle)]
extern "C" fn auxos_thread_bootstrap() -> ! {
    let Some(index) = current_index() else {
        vm_fail("bootstrap_without_task");
    };
    let task = read_task(index);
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

fn switch_to_task(from: Option<usize>, to: usize) {
    let to_task = read_task(to);
    update_task(to, |task| {
        task.state = ThreadState::Running;
        task.quantum_left = QUANTUM_TICKS;
    });
    set_current(Some(to));
    // SAFETY: TSS lives in static kernel memory and is updated only at interrupt-disabled
    // context-switch boundaries on a single core.
    unsafe {
        arch::set_kernel_stack(to_task.kernel_stack_top);
    }
    let from_ptr = match from {
        Some(index) => saved_rsp_ptr(index),
        None => core::ptr::addr_of_mut!(KERNEL_RSP),
    };
    // SAFETY: `from_ptr` is the current task's saved-rsp field (or kernel context slot) and
    // `to_task.saved_rsp` points to a prepared kernel stack mapped supervisor RW in both
    // address spaces; single-core interrupts disabled; `to_task.pml4` is valid.
    unsafe {
        auxos_switch_context(from_ptr, to_task.saved_rsp, to_task.pml4);
    }
}

fn switch_to_kernel(from: usize) {
    let kernel_pml4 = paging::kernel_pml4();
    // SAFETY: `KERNEL_RSP` stores the kernel context stack pointer saved by
    // `auxos_switch_context` during `run_until_no_runnable`; reads are single-core.
    let kernel_rsp = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(KERNEL_RSP)) };
    set_current(None);
    // SAFETY: Saves the dead task's context (never resumed) and resumes the kernel context
    // on the boot stack with the kernel PML4 loaded.
    unsafe {
        auxos_switch_context(saved_rsp_ptr(from), kernel_rsp, kernel_pml4);
    }
}

/// Initialize scheduler accounting with the post-kernel-setup frame baseline.
pub(crate) fn init(baseline_allocated: usize) {
    FRAME_BASELINE.store(baseline_allocated as u64, Ordering::SeqCst);
    set_current(None);
}

/// Create the Ring-3 supervisor process.
pub(crate) fn start_supervisor() -> Result<(), SysError> {
    let _ = create_task(0, None, true)?;
    Ok(())
}

/// Switch from kernel context into the first runnable user task; returns when all runnable
/// user work has stopped and the scheduler switches back to the kernel context.
pub(crate) fn run_until_no_runnable() {
    if let Some(first) = pick_next_runnable(None) {
        switch_to_task(None, first);
    }
}

/// Local APIC timer interrupt entry (vector 32); performs quantum accounting and preemption.
pub(crate) fn on_timer(from_user: bool) {
    crate::timer::eoi();
    let _ = TICKS.fetch_add(1, Ordering::SeqCst);
    if !from_user {
        return;
    }
    let Some(current) = current_index() else {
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
    if let Some(next) = pick_next_runnable(Some(current)) {
        update_task(current, |t| t.state = ThreadState::Runnable);
        let _ = PREEMPTIONS.fetch_add(1, Ordering::SeqCst);
        switch_to_task(Some(current), next);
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
    let Some(index) = current_index() else {
        vm_fail("exit_without_task");
    };
    let task = read_task(index);
    let legacy_zero_check = task.kind != PORT_KIND && task.kind != SURFACE_KIND;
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
    });
    if let Some(parent) = task.parent {
        wake_parent(parent);
    }
    loop {
        if let Some(next) = pick_next_runnable(Some(index)) {
            switch_to_task(Some(index), next);
        } else {
            switch_to_kernel(index);
        }
    }
}

/// Current Ring-3 task `(pid, pml4)` for syscall handling.
pub(crate) fn current_identity() -> Option<(u64, u64)> {
    let index = current_index()?;
    let task = read_task(index);
    if task.state == ThreadState::Unused || task.state == ThreadState::Zombie {
        None
    } else {
        Some((task.pid, task.pml4))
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

/// Map zeroed anonymous writable pages into the current PORT task's heap window.
pub(crate) fn map_anon_current(pages: u64) -> Result<u64, SysError> {
    if pages == 0 || pages > 4096 {
        return Err(SysError::InvalidArgument);
    }
    let index = current_index().ok_or(SysError::NotFound)?;
    let mut task = read_task(index);
    if task.state != ThreadState::Running
        || (task.kind != PORT_KIND && task.kind != SURFACE_KIND)
        || task.anon_next == 0
    {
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
    let index = current_index().ok_or(SysError::NotFound)?;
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
    let child = create_task(kind, Some(parent.pid), false)?;
    Ok(read_task(child).pid)
}

/// Wait for a child of the current task, blocking the caller until it becomes a zombie.
pub(crate) fn wait_child(pid: u64, status_ptr: u64) -> Result<u64, SysError> {
    loop {
        let current = current_index().ok_or(SysError::NotFound)?;
        let caller = read_task(current);
        if caller.state != ThreadState::Running {
            return Err(SysError::NotFound);
        }
        if status_ptr != 0 {
            uaccess::validate_user_range(caller.pml4, status_ptr, 8, true)?;
        }
        let child_index = find_task_by_pid(pid).ok_or(SysError::NotFound)?;
        let child = read_task(child_index);
        if child.parent != Some(caller.pid) {
            return Err(SysError::NotFound);
        }
        if child.state == ThreadState::Zombie {
            let status = child.status;
            if status_ptr != 0 {
                uaccess::write_user_u64(caller.pml4, status_ptr, status)?;
            }
            write_task(child_index, Task::empty());
            return Ok(0);
        }
        if child.state == ThreadState::Unused {
            return Err(SysError::NotFound);
        }
        update_task(current, |t| t.state = ThreadState::Blocked);
        if let Some(next) = pick_next_runnable(Some(current)) {
            switch_to_task(Some(current), next);
        } else {
            update_task(current, |t| t.state = ThreadState::Running);
            let _ = DEADLOCK_DETECTED.fetch_add(1, Ordering::SeqCst);
            return Err(SysError::WouldBlock);
        }
    }
}

/// Validate the completed supervisor run, reclaim process metadata, and check frame reuse.
pub(crate) fn finalize() -> Result<(), FinalizeError> {
    let result = finalize_inner();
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
    let index = match find_free_task() {
        Some(index) => index,
        None => {
            let _ = paging::destroy_user_space(pml4);
            return Err(PortError::Limit);
        }
    };
    let pid = NEXT_PID.fetch_add(1, Ordering::SeqCst);
    let stack_top = kernel_stack_top(index);
    let saved_rsp = initialize_thread_stack(stack_top);
    let task = Task {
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
    };
    write_task(index, task);
    run_until_no_runnable();
    let finished = read_task(index);
    flush_events();
    write_task(index, Task::empty());
    if finished.state != ThreadState::Zombie {
        return Err(PortError::TaskState);
    }
    if finished.status != 0 {
        serial_println!(
            "AUXOS_PORT_EXIT pid={} status={}",
            finished.pid,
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
        pid,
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

/// Load and run the SURFACE inspector alongside an unrelated peer process.
#[cfg(feature = "surface-runtime")]
pub(crate) fn run_surface(elf: &[u8]) -> Result<(), SurfaceError> {
    let baseline = memory::stats().allocated;
    let free_tasks = (0..MAX_TASKS)
        .filter(|&index| read_task(index).state == ThreadState::Unused)
        .count();
    if free_tasks < 2 {
        return Err(SurfaceError::Limit);
    }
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
    let Some(inspector_index) = find_free_task() else {
        let _ = paging::destroy_user_space(pml4);
        return Err(SurfaceError::Limit);
    };
    let inspector_pid = NEXT_PID.fetch_add(1, Ordering::SeqCst);
    let stack_top = kernel_stack_top(inspector_index);
    let saved_rsp = initialize_thread_stack(stack_top);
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
        },
    );
    let peer_index = match create_task(SURFACE_PEER_KIND, None, false) {
        Ok(index) => index,
        Err(err) => {
            let inspector = read_task(inspector_index);
            if inspector.pml4 != 0 {
                let _ = paging::destroy_user_space(inspector.pml4);
            }
            write_task(inspector_index, Task::empty());
            return Err(match err {
                SysError::LimitReached => SurfaceError::Limit,
                _ => SurfaceError::Stack,
            });
        }
    };
    let peer_pid = read_task(peer_index).pid;
    let preemptions_before = PREEMPTIONS.load(Ordering::SeqCst);
    run_until_no_runnable();
    let preemptions_surface = PREEMPTIONS
        .load(Ordering::SeqCst)
        .saturating_sub(preemptions_before);
    flush_events();
    let inspector = read_task(inspector_index);
    let peer = read_task(peer_index);
    write_task(inspector_index, Task::empty());
    write_task(peer_index, Task::empty());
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

fn vm_fail(reason: &'static str) -> ! {
    serial_println!("AUXOS_VM_FAIL reason={}", reason);
    serial::exit_machine(EXIT_VM_FAILED)
}
