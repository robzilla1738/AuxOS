#![allow(clippy::expect_used)]

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use auxos_accounting_service::{
    Amounts, BudgetError, Ledger, MAX_DONATION_DEPTH, Priority, Resource,
};

#[test]
fn task_tree_reservations_charge_ancestors_and_preserve_recovery() {
    let mut ledger = Ledger::new(
        Amounts::new(100, 1024, 512, 512),
        Amounts::new(10, 64, 32, 32),
    )
    .expect("ledger init");
    let root = ledger.root();
    let parent = ledger
        .create_task(root, Amounts::new(100, 1024, 512, 512), Priority::Normal)
        .expect("parent");
    let child_a = ledger
        .create_task(parent, Amounts::new(90, 900, 400, 400), Priority::Normal)
        .expect("child a");
    let child_b = ledger
        .create_task(parent, Amounts::new(90, 900, 400, 400), Priority::Normal)
        .expect("child b");
    assert!(matches!(
        ledger.create_task(parent, Amounts::new(101, 1, 1, 1), Priority::Normal),
        Err(BudgetError::LimitExceedsParent)
    ));

    ledger
        .reserve(child_a, Resource::Cpu, 50)
        .expect("reserve 50");
    assert_eq!(ledger.available(root, Resource::Cpu).expect("avail"), 40);
    assert_eq!(ledger.available(child_b, Resource::Cpu).expect("avail"), 40);
    assert_eq!(
        ledger.reserve(child_b, Resource::Cpu, 41),
        Err(BudgetError::InsufficientBudget)
    );
    let before = ledger.clone();
    assert_eq!(
        ledger.reserve(child_b, Resource::Cpu, 41),
        Err(BudgetError::InsufficientBudget)
    );
    assert_eq!(ledger, before);
    ledger
        .reserve(child_b, Resource::Cpu, 40)
        .expect("reserve remaining work excluding recovery");
    assert_eq!(ledger.available(root, Resource::Cpu).expect("avail"), 0);
    assert_eq!(
        ledger.reserve(parent, Resource::Cpu, 1),
        Err(BudgetError::InsufficientBudget)
    );
    let view_a = ledger.task_view(child_a).expect("view a");
    let view_parent = ledger.task_view(parent).expect("view parent");
    let view_root = ledger.task_view(root).expect("view root");
    assert_eq!(view_a.reserved_self.cpu, 50);
    assert_eq!(view_parent.reserved_subtree.cpu, 90);
    assert_eq!(view_root.reserved_subtree.cpu, 90);

    ledger
        .consume_reservation(child_a, Resource::Cpu, 20)
        .expect("consume");
    assert_eq!(
        ledger.task_view(child_a).expect("view").reserved_self.cpu,
        30
    );
    assert_eq!(
        ledger.task_view(child_a).expect("view").charged_self.cpu,
        20
    );
    assert_eq!(
        ledger.task_view(parent).expect("view").charged_subtree.cpu,
        20
    );
    assert_eq!(
        ledger.task_view(parent).expect("view").reserved_subtree.cpu,
        70
    );
    ledger
        .release_reservation(child_a, Resource::Cpu, 30)
        .expect("release");
    assert_eq!(
        ledger.task_view(child_a).expect("view").reserved_self.cpu,
        0
    );
    assert_eq!(ledger.reconcile().expect("reconcile").root_reserved.cpu, 40);
    assert_eq!(ledger.reconcile().expect("reconcile").root_charged.cpu, 20);
    assert!(ledger.reconcile().expect("reconcile").recovery_preserved);
}

#[test]
fn concurrent_children_cannot_overspend_parent() {
    let mut ledger = Ledger::new(
        Amounts::new(100, 1024, 512, 512),
        Amounts::new(10, 64, 32, 32),
    )
    .expect("ledger init");
    let root = ledger.root();
    let parent = ledger
        .create_task(root, Amounts::new(100, 1024, 512, 512), Priority::Normal)
        .expect("parent");
    let mut children = Vec::new();
    for _ in 0..8 {
        children.push(
            ledger
                .create_task(parent, Amounts::new(100, 900, 400, 400), Priority::Normal)
                .expect("child"),
        );
    }
    let shared = Arc::new(Mutex::new(ledger));
    let barrier = Arc::new(Barrier::new(children.len()));
    let mut handles = Vec::new();
    for child in children {
        let ledger = Arc::clone(&shared);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let _ = barrier.wait();
            ledger
                .lock()
                .expect("lock")
                .reserve(child, Resource::Cpu, 20)
                .is_ok()
        }));
    }
    let successes = handles
        .into_iter()
        .map(|handle| handle.join().expect("join"))
        .filter(|ok| *ok)
        .count();
    assert_eq!(successes, 4);
    let ledger = shared.lock().expect("lock");
    let parent_view = ledger.task_view(parent).expect("parent");
    assert_eq!(parent_view.reserved_subtree.cpu, 80);
    assert_eq!(
        ledger
            .available(ledger.root(), Resource::Cpu)
            .expect("avail"),
        10
    );
    let reconciled = ledger.reconcile().expect("reconcile");
    assert_eq!(reconciled.root_reserved.cpu, 80);
    assert_eq!(reconciled.recovery.cpu, 10);
    assert!(reconciled.recovery_preserved);
}

#[test]
fn cpu_donations_carry_priority_charge_donor_and_bound_depth() {
    let mut ledger = Ledger::new(
        Amounts::new(300, 1000, 500, 500),
        Amounts::new(20, 50, 20, 20),
    )
    .expect("ledger init");
    let root = ledger.root();
    let donor = ledger
        .create_task(root, Amounts::new(250, 900, 400, 400), Priority::Foreground)
        .expect("donor");
    let service = ledger
        .create_task(root, Amounts::new(200, 900, 400, 400), Priority::Background)
        .expect("service");
    let low = ledger
        .create_task(
            service,
            Amounts::new(150, 900, 400, 400),
            Priority::Background,
        )
        .expect("low");
    let leaf = ledger
        .create_task(low, Amounts::new(100, 800, 300, 300), Priority::Background)
        .expect("leaf");
    let normal = ledger
        .create_task(root, Amounts::new(100, 900, 400, 400), Priority::Normal)
        .expect("normal");

    ledger.set_runnable(service, false).expect("runnable");
    ledger.set_runnable(normal, false).expect("runnable");
    let next = ledger.pick_next_runnable().expect("next");
    assert_eq!(next.task, donor);
    assert_eq!(next.effective_priority, Priority::Foreground);

    ledger.set_runnable(donor, false).expect("runnable");
    ledger.set_runnable(service, true).expect("runnable");
    let donation = ledger.donate_cpu(donor, service, 30).expect("donate 30");
    assert_eq!(
        ledger.effective_priority_of(service).expect("effective"),
        Priority::Foreground
    );
    ledger.set_runnable(normal, true).expect("runnable");
    let next = ledger.pick_next_runnable().expect("next boosted");
    assert_eq!(next.task, service);
    assert_eq!(next.effective_priority, Priority::Foreground);
    assert!(next.boosted_by_donation);
    assert_eq!(
        ledger.task_view(donor).expect("donor").reserved_self.cpu,
        30
    );

    let charge = ledger.charge_cpu(service, 20).expect("charge donated");
    assert_eq!(charge.donated_ticks, 20);
    assert_eq!(charge.direct_ticks, 0);
    assert_eq!(charge.donor_tasks, 1);
    assert_eq!(ledger.task_view(donor).expect("donor").charged_self.cpu, 20);
    assert_eq!(
        ledger.task_view(donor).expect("donor").reserved_self.cpu,
        10
    );
    assert_eq!(
        ledger.task_view(service).expect("service").charged_self.cpu,
        0
    );
    assert_eq!(ledger.finish_call(donor, service).expect("finish"), 10);
    assert_eq!(ledger.task_view(donor).expect("donor").reserved_self.cpu, 0);

    // Donation chain depth is bounded to MAX_DONATION_DEPTH; the failing call leaves state intact.
    let _ = donation;
    let _chain_root = ledger
        .donate_cpu(donor, service, 10)
        .expect("chain depth 1 donation");
    let _second_donation = ledger
        .donate_cpu(service, low, 5)
        .expect("depth 2 donation");
    let before = ledger.clone();
    assert_eq!(
        ledger.donate_cpu(low, leaf, 1),
        Err(BudgetError::DonationDepthExceeded)
    );
    assert_eq!(ledger, before);
    assert_eq!(MAX_DONATION_DEPTH, 2);
    assert_eq!(
        ledger.effective_priority_of(low).expect("effective low"),
        Priority::Foreground
    );

    // A direct charge beyond available budget fails atomically.
    let before = ledger.clone();
    assert_eq!(
        ledger.charge_cpu(service, 5000),
        Err(BudgetError::InsufficientBudget)
    );
    assert_eq!(ledger, before);
    // Direct spending without an active donation charges the recipient.
    let direct = ledger.charge_cpu(normal, 7).expect("direct");
    assert_eq!(direct.donated_ticks, 0);
    assert_eq!(direct.direct_ticks, 7);
    assert_eq!(
        ledger.task_view(normal).expect("normal").charged_self.cpu,
        7
    );
    assert!(ledger.reconcile().expect("reconcile").recovery_preserved);
}

#[test]
fn pinned_cache_pressure_reclaim_and_recovery_preservation() {
    let mut ledger = Ledger::new(
        Amounts::new(100, 1000, 500, 500),
        Amounts::new(10, 100, 50, 100),
    )
    .expect("ledger init");
    let root = ledger.root();
    let fg = ledger
        .create_task(root, Amounts::new(90, 900, 450, 400), Priority::Foreground)
        .expect("fg");
    let bg = ledger
        .create_task(root, Amounts::new(90, 900, 450, 400), Priority::Background)
        .expect("bg");
    let recovery_prio = ledger
        .create_task(root, Amounts::new(90, 900, 450, 400), Priority::Recovery)
        .expect("recovery prio");
    ledger.set_runnable(root, false).expect("root runnable");
    ledger.allocate_pinned(fg, 300).expect("pinned fg");
    ledger.allocate_pinned(bg, 100).expect("pinned bg");
    assert_eq!(
        ledger.allocate_pinned(fg, 100),
        Err(BudgetError::InsufficientBudget)
    );
    let recollection = ledger.reconcile().expect("reconcile");
    assert_eq!(recollection.pinned_bytes, 400);
    assert!(recollection.recovery_preserved);

    let bg_old = ledger.add_cache(bg, 150, 1).expect("cache bg old");
    let bg_new = ledger.add_cache(bg, 100, 5).expect("cache bg new");
    let fg_cache = ledger.add_cache(fg, 80, 2).expect("cache fg");
    let recover_cache = ledger
        .add_cache(recovery_prio, 70, 0)
        .expect("cache recovery");
    ledger.touch_cache(bg, bg_old, 3).expect("touch");
    assert_eq!(ledger.reconcile().expect("reconcile").cache_bytes, 400);
    assert_eq!(ledger.available(root, Resource::Cache).expect("avail"), 0);

    let report = ledger
        .reclaim_under_pressure(Amounts::new(0, 0, 0, 200), 100)
        .expect("reclaim");
    assert_eq!(report.evicted_cache_entries, 2);
    assert_eq!(report.freed_cache_bytes, 250);
    assert_eq!(report.pinned_evicted_bytes, 0);
    assert_eq!(report.paused_background_tasks, 0);
    assert!(!report.pressure_active);
    assert!(report.recovery_preserved);
    assert_eq!(ledger.reconcile().expect("reconcile").cache_bytes, 150);
    // Foreground old entry (80) plus Recovery-priority entry (70) remain.
    assert!(ledger.free_cache(fg, fg_cache).expect("free fg") == 80);
    assert!(
        ledger
            .free_cache(recovery_prio, recover_cache)
            .expect("free r")
            == 70
    );
    assert_eq!(
        ledger
            .reconcile()
            .expect("reconcile after free")
            .active_cache_entries,
        0
    );
    let _ = (bg_new, bg_old);
    assert_eq!(ledger.task_view(fg).expect("fg").charged_self.pinned, 300);
    assert_eq!(ledger.task_view(bg).expect("bg").charged_self.pinned, 100);

    // Unsatisfiable pinned pressure pauses background work but never evicts pinned/recovery.
    ledger.set_runnable(fg, false).expect("runnable");
    ledger.set_runnable(recovery_prio, false).expect("runnable");
    ledger.set_runnable(bg, true).expect("runnable");
    let report = ledger
        .reclaim_under_pressure(Amounts::new(0, 0, 450, 0), 100)
        .expect("pressure");
    assert!(report.pressure_active);
    assert_eq!(report.pinned_evicted_bytes, 0);
    assert_eq!(report.paused_background_tasks, 1);
    assert!(report.recovery_preserved);
    assert_eq!(ledger.pick_next_runnable(), None);
    assert_eq!(ledger.resume_paused_tasks().expect("resume"), 1);
    assert_eq!(ledger.pick_next_runnable().expect("bg").task, bg);
    assert_eq!(ledger.task_view(fg).expect("fg").charged_self.pinned, 300);
    assert_eq!(ledger.reconcile().expect("reconcile").pinned_bytes, 400);
}

#[test]
fn shared_pages_charged_once_survive_owner_failure_and_reconcile() {
    let mut ledger = Ledger::new(
        Amounts::new(500, 1000, 500, 500),
        Amounts::new(20, 100, 20, 20),
    )
    .expect("ledger init");
    let root = ledger.root();
    let shared_limits = Amounts::new(400, 900, 400, 400);
    let branch_a = ledger
        .create_task(root, shared_limits, Priority::Normal)
        .expect("branch a");
    let child_a = ledger
        .create_task(branch_a, shared_limits, Priority::Normal)
        .expect("child a");
    let branch_b = ledger
        .create_task(root, shared_limits, Priority::Normal)
        .expect("branch b");
    let child_b = ledger
        .create_task(branch_b, shared_limits, Priority::Normal)
        .expect("child b");

    let shared = ledger.allocate_shared(child_a, 200).expect("shared");
    ledger.map_shared(child_b, shared).expect("map shared");
    assert_eq!(
        ledger.map_shared(child_b, shared),
        Err(BudgetError::SharedAlreadyHeld)
    );
    ledger
        .allocate_private(child_b, 50)
        .expect("private child b");
    let reconciled = ledger.reconcile().expect("reconcile");
    assert_eq!(reconciled.root_charged.memory, 250);
    assert_eq!(reconciled.shared_unique_bytes, 200);
    assert_eq!(reconciled.private_memory_bytes, 50);
    assert_eq!(reconciled.active_shared_objects, 1);
    assert_eq!(
        ledger
            .task_view(child_b)
            .expect("child b")
            .charged_self
            .memory,
        50
    );
    assert_eq!(
        ledger
            .task_view(child_b)
            .expect("child b")
            .borrowed_shared_bytes,
        200
    );

    let release = ledger.unmap_shared(child_b, shared).expect("unmap once");
    assert_eq!(release.freed_bytes, 0);
    assert_eq!(release.remaining_holders, 1);
    ledger.map_shared(child_b, shared).expect("remap");

    // Fail branch_a (including child_a); child_b survives holding the shared object, so the
    // single shared charge transfers to root and survives reconciliation.
    let failure = ledger.fail_task(branch_a).expect("fail branch a");
    assert_eq!(failure.failed_tasks, 2);
    assert_eq!(failure.transferred_shared_bytes, 200);
    assert_eq!(failure.reclaimed_shared_bytes, 0);
    assert_eq!(
        ledger
            .shared_view(shared)
            .expect("shared view")
            .charge_owner,
        root
    );
    let reconciled = ledger.reconcile().expect("reconcile after failure");
    assert_eq!(reconciled.root_charged.memory, 250);
    assert_eq!(reconciled.shared_unique_bytes, 200);
    assert_eq!(reconciled.private_memory_bytes, 50);
    assert_eq!(reconciled.active_tasks, 3);
    assert_eq!(reconciled.failed_tasks_total, 2);

    let release = ledger.unmap_shared(child_b, shared).expect("unmap last");
    assert_eq!(release.freed_bytes, 200);
    assert_eq!(release.remaining_holders, 0);
    let reconciled = ledger.reconcile().expect("reconcile freed");
    assert_eq!(reconciled.root_charged.memory, 50);
    assert_eq!(reconciled.shared_unique_bytes, 0);
    assert_eq!(reconciled.private_memory_bytes, 50);

    // Shared allocation with no surviving holder is fully reclaimed on process failure.
    let other = ledger
        .create_task(root, shared_limits, Priority::Normal)
        .expect("other");
    let orphan = ledger.allocate_shared(other, 120).expect("orphan shared");
    assert!(ledger.shared_view(orphan).is_some());
    let failure = ledger.fail_task(other).expect("fail other");
    assert_eq!(failure.reclaimed_shared_bytes, 120);
    assert!(ledger.shared_view(orphan).is_none());
    assert_eq!(
        ledger.reconcile().expect("reconcile").root_charged.memory,
        50
    );
}

#[test]
fn process_failure_reconciles_reservations_donations_cache_pinned_and_cpu() {
    let mut ledger = Ledger::new(
        Amounts::new(300, 1000, 300, 300),
        Amounts::new(30, 100, 30, 30),
    )
    .expect("ledger init");
    let root = ledger.root();
    let parent = ledger
        .create_task(root, Amounts::new(250, 900, 250, 250), Priority::Normal)
        .expect("parent");
    let victim = ledger
        .create_task(
            parent,
            Amounts::new(200, 800, 200, 200),
            Priority::Background,
        )
        .expect("victim");
    let grandchild = ledger
        .create_task(
            victim,
            Amounts::new(100, 400, 100, 100),
            Priority::Background,
        )
        .expect("grandchild");
    let survivor = ledger
        .create_task(root, Amounts::new(150, 800, 200, 200), Priority::Normal)
        .expect("survivor");

    ledger.allocate_private(victim, 100).expect("private");
    ledger.allocate_pinned(victim, 50).expect("pinned");
    let _ = ledger.add_cache(victim, 60, 10).expect("cache");
    ledger
        .allocate_private(grandchild, 40)
        .expect("grandchild private");
    let _ = ledger
        .add_cache(grandchild, 30, 11)
        .expect("grandchild cache");
    ledger
        .reserve(victim, Resource::Memory, 70)
        .expect("reserve memory");
    ledger
        .reserve(grandchild, Resource::Pinned, 20)
        .expect("reserve pinned");
    ledger
        .allocate_private(survivor, 25)
        .expect("survivor private");

    // Donation from parent to victim: 20 consumed is charged to parent, a second unused
    // 50-tick donation is returned on victim failure, and victim's own direct CPU charge
    // transfers to the surviving parent.
    let _ = ledger.donate_cpu(parent, victim, 20).expect("donation");
    let charge = ledger.charge_cpu(victim, 20).expect("donation charge");
    assert_eq!(charge.donated_ticks, 20);
    let _ = ledger.charge_cpu(victim, 10).expect("direct cpu");
    let _ = ledger
        .donate_cpu(parent, victim, 50)
        .expect("unused donation");
    let before = ledger.reconcile().expect("before");
    assert_eq!(before.root_charged.cpu, 30);
    assert_eq!(before.root_charged.memory, 165);
    assert_eq!(before.root_charged.pinned, 50);
    assert_eq!(before.root_charged.cache, 90);
    assert_eq!(before.root_reserved.memory, 70);
    assert_eq!(before.root_reserved.pinned, 20);

    assert_eq!(ledger.fail_task(root), Err(BudgetError::CannotFailRoot));
    let failure = ledger.fail_task(victim).expect("fail victim");
    assert_eq!(failure.failed_tasks, 2);
    assert_eq!(failure.canceled_donations, 1);
    assert_eq!(failure.returned_donation_ticks, 50);
    assert_eq!(failure.released_reservations.memory, 70);
    assert_eq!(failure.released_reservations.pinned, 20);
    assert_eq!(failure.reclaimed_private_bytes, 140);
    assert_eq!(failure.reclaimed_pinned_bytes, 50);
    assert_eq!(failure.reclaimed_cache_bytes, 90);
    assert_eq!(failure.preserved_cpu_ticks, 10);

    let reconciled = ledger.reconcile().expect("reconcile after failure");
    assert_eq!(reconciled.root_charged.cpu, 30);
    assert_eq!(reconciled.root_charged.memory, 25);
    assert_eq!(reconciled.root_charged.pinned, 0);
    assert_eq!(reconciled.root_charged.cache, 0);
    assert_eq!(reconciled.root_reserved.memory, 0);
    assert_eq!(reconciled.root_reserved.pinned, 0);
    assert_eq!(reconciled.root_reserved.cpu, 0);
    assert_eq!(reconciled.failed_tasks_total, 2);
    assert!(reconciled.recovery_preserved);
    let parent_view = ledger.task_view(parent).expect("parent live");
    assert_eq!(parent_view.charged_self.cpu, 30);
    assert_eq!(parent_view.reserved_self.cpu, 0);
    assert_eq!(parent_view.reserved_subtree.memory, 0);
    assert_eq!(parent_view.reserved_subtree.pinned, 0);
    assert!(ledger.task_view(victim).is_none());
    assert!(ledger.task_view(grandchild).is_none());
    assert_eq!(
        ledger
            .task_view(survivor)
            .expect("survivor")
            .charged_self
            .memory,
        25
    );
    println!(
        "BUDGET_DRILL status=pass task_tree_charging=1 reservations_atomic=1 concurrent_children_no_overspend=1 cpu_donations=1 priorities=1 pinned_preserved=1 cache_reclaim=1 shared_charged_once=1 process_failure_reconciled=1 recovery_preserved=1"
    );
}
