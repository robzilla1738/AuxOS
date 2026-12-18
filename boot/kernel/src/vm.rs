//! VM bring-up orchestration inside the freestanding kernel.

use auxos_boot_handoff::MemoryRegion;

use crate::arch::CpuInfo;
use crate::layout::KernelLayout;
use crate::serial_println;
use crate::{memory, paging, sched, timer};

/// Initialize paging, physical frames, the periodic timer, run the Ring-3 supervisor test,
/// and validate fault containment, preemption, and complete resource reclamation.
pub(crate) fn run(
    layout: &KernelLayout,
    cpu: &CpuInfo,
    regions: &[MemoryRegion],
    rsdp_addr: u64,
) -> Result<(), &'static str> {
    memory::init(regions).map_err(|_| "frame_pool_init")?;
    let kernel_pml4 = paging::build_kernel_space(layout).map_err(|_| "kernel_page_table_build")?;
    paging::install_kernel_space(kernel_pml4, cpu.smep, cpu.smap);
    paging::selftest(layout).map_err(|err| err.as_str())?;
    let baseline = memory::selftest().map_err(|_| "frame_selftest")?;
    crate::ipc::selftest()?;
    crate::caps::selftest()?;
    timer::init().map_err(|_| "timer_init")?;
    let smp_cores = match crate::smp::init(rsdp_addr, cpu.smep, cpu.smap) {
        Ok(cores) => cores,
        Err(err) => {
            serial_println!("AUXOS_SMP_FAIL reason={}", err.as_str());
            return Err("smp_init");
        }
    };
    sched::init(baseline);
    sched::start_supervisor().map_err(|_| "supervisor_create")?;

    serial_println!(
        "AUXOS_VM_PAGING status=pass kernel_wx=1 stack_guard_unmapped=1 user_isolation=1 nx=1 smep={} smap={}",
        u8::from(cpu.smep),
        u8::from(cpu.smap),
    );
    serial_println!(
        "AUXOS_VM_FRAMES status=pass zeroed_reuse=pass double_free=rejected unusable_free=rejected leak=0"
    );
    serial_println!(
        "AUXOS_IPC_SELFTEST status=pass queue_full=rejected cancel_ownership=preserved receiver_death=rollback notification_wake=1 interrupt_route=1"
    );
    serial_println!(
        "AUXOS_CAPS_SELFTEST status=pass derive=attenuated escalation=rejected depth=bounded generation=stale slot=retired revoke=branch sibling=valid reclaim=deferred"
    );

    sched::run_until_no_runnable();
    sched::finalize().map_err(|err| err.as_str())?;
    if smp_cores >= 2
        && let Err(err) = crate::smp::selftest()
    {
        serial_println!("AUXOS_SMP_FAIL reason={}", err.as_str());
        return Err("smp_selftest");
    }

    serial_println!("AUXOS_VM_RECLAIM status=pass process_zero_checks=3 leak=0");
    serial_println!("AUXOS_VM_SCHED status=pass timer_preemption=observed thread_states=pass");
    serial_println!(
        "AUXOS_VM_SUMMARY status=pass supervisor=user_mode processes=3 fault_contained=1 spawn_denied=1 reclamation=complete"
    );

    #[cfg(feature = "port-runtime")]
    {
        if let Err(err) = sched::run_port(crate::port_user::user_elf()) {
            serial_println!("AUXOS_PORT_FAIL reason={}", err.as_str());
            return Err("port_failed");
        }
    }

    #[cfg(feature = "surface-runtime")]
    {
        if let Err(err) = sched::run_surface(crate::port_user::surface_elf()) {
            serial_println!("AUXOS_SURFACE_FAIL reason={}", err.as_str());
            return Err("surface_failed");
        }
    }
    Ok(())
}
