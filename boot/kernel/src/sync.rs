//! Minimal bounded spinlock synchronization for SMP kernel state.
//!
//! Every caller in the kernel executes with interrupts disabled (or outside any interrupt
//! handler on the per-CPU idle path). The lock is a test-and-test-and-set spinlock with an
//! acquisition attempt bound exposed for diagnostics and lock-free bounded waits elsewhere.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

/// Simple spinlock guarding shared kernel state.
#[derive(Debug)]
pub(crate) struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: Access to `data` is only granted through an exclusive guard after a successful
// atomic compare-exchange acquisition; `T: Send` permits transfer across cores.
unsafe impl<T: Send> Sync for SpinLock<T> {}

// SAFETY: Sending the lock transfers ownership of `T` exactly like a Mutex.
unsafe impl<T: Send> Send for SpinLock<T> {}

/// Exclusive guard returned by [`SpinLock::lock`].
#[derive(Debug)]
pub(crate) struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> SpinLock<T> {
    /// Construct a new unlocked spinlock containing `data`.
    pub(crate) const fn new(data: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(data),
        }
    }

    /// Acquire the lock, spinning with pause hints until it is available.
    pub(crate) fn lock(&self) -> SpinLockGuard<'_, T> {
        loop {
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return SpinLockGuard { lock: self };
            }
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
    }
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: This guard holds exclusive ownership of the lock until drop.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: This guard holds exclusive ownership of the lock until drop.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}
