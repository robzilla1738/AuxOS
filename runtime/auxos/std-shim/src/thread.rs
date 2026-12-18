//! Single-threaded threading facade and `thread_local!` implementation.
//!
//! Release 0 PORT runs one unprivileged UI thread. `Builder::spawn` fails cleanly (so optional
//! background workers are compiled but never started), `scope` runs jobs inline, and
//! `thread_local!` stores values in statically-owned slots because no second thread exists.

use alloc_crate::string::String;
use core::cell::{Cell, RefCell};
use core::fmt;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU8, Ordering};

pub struct Thread {
    id: ThreadId,
    name: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ThreadId(u64);

impl ThreadId {
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Debug for Thread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Thread")
            .field("id", &self.id)
            .field("name", &self.name)
            .finish()
    }
}

pub fn current() -> Thread {
    Thread {
        id: ThreadId(1),
        name: Some(String::from("main")),
    }
}

impl Thread {
    pub fn id(&self) -> ThreadId {
        self.id
    }
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
    pub fn unpark(&self) {}
}

pub fn panicking() -> bool {
    false
}

pub fn yield_now() {
    core::hint::spin_loop();
}

pub fn sleep(dur: crate::time::Duration) {
    let start = crate::time::Instant::now();
    while start.elapsed() < dur {
        core::hint::spin_loop();
    }
}

pub fn available_parallelism() -> crate::io::Result<core::num::NonZeroUsize> {
    match core::num::NonZeroUsize::new(1) {
        Some(value) => Ok(value),
        None => crate::process::abort(),
    }
}

pub struct Builder {
    name: Option<String>,
    stack_size: Option<usize>,
}

impl Builder {
    pub fn new() -> Self {
        Self {
            name: None,
            stack_size: None,
        }
    }
    pub fn name(mut self, name: String) -> Self {
        self.name = Some(name);
        self
    }
    pub fn stack_size(mut self, size: usize) -> Self {
        self.stack_size = Some(size);
        self
    }
    pub fn spawn<F, T>(self, _f: F) -> crate::io::Result<JoinHandle<T>>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let _ = (&self.name, self.stack_size);
        Err(crate::io::Error::new(
            crate::io::ErrorKind::Unsupported,
            "AuxOS Release 0 PORT runtime is single-threaded: worker threads are disabled",
        ))
    }
}

impl Default for Builder {
    fn default() -> Self {
        Self::new()
    }
}

pub struct JoinHandle<T> {
    result: Option<T>,
    _marker: PhantomData<fn() -> T>,
}

impl<T> fmt::Debug for JoinHandle<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinHandle").finish()
    }
}

impl<T> JoinHandle<T> {
    pub fn is_finished(&self) -> bool {
        true
    }
    pub fn thread(&self) -> &Thread {
        static THREAD: Thread = Thread {
            id: ThreadId(1),
            name: None,
        };
        &THREAD
    }
    pub fn join(mut self) -> crate::io::Result<T> {
        match self.result.take() {
            Some(value) => Ok(value),
            None => Err(crate::io::Error::new(
                crate::io::ErrorKind::Other,
                "thread result already taken",
            )),
        }
    }
}

pub fn spawn<F, T>(f: F) -> JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    // Execute inline: there is no second CPU context in the release PORT user process. Every
    // caller in the linked Rune CPU/text path either requests one thread or does not join.
    let result = f();
    JoinHandle {
        result: Some(result),
        _marker: PhantomData,
    }
}

pub struct ScopedJoinHandle<'scope, T> {
    result: Option<T>,
    _marker: PhantomData<&'scope ()>,
}

impl<T> ScopedJoinHandle<'_, T> {
    pub fn join(mut self) -> crate::io::Result<T> {
        match self.result.take() {
            Some(value) => Ok(value),
            None => Err(crate::io::Error::new(
                crate::io::ErrorKind::Other,
                "scoped thread result already taken",
            )),
        }
    }
}

pub struct Scope<'scope, 'env: 'scope> {
    _marker: PhantomData<&'scope mut &'env ()>,
}

impl<'scope, 'env: 'scope> Scope<'scope, 'env> {
    pub fn spawn<F, T>(&'scope self, f: F) -> ScopedJoinHandle<'scope, T>
    where
        F: FnOnce() -> T + Send + 'scope,
        T: Send + 'scope,
    {
        let result = f();
        ScopedJoinHandle {
            result: Some(result),
            _marker: PhantomData,
        }
    }
    pub fn spawn_unchecked<F, T>(&'scope self, f: F) -> ScopedJoinHandle<'scope, T>
    where
        F: FnOnce() -> T + Send + 'scope,
        T: Send + 'scope,
    {
        self.spawn(f)
    }
}

pub fn scope<'env, F, T>(f: F) -> T
where
    F: for<'scope> FnOnce(&'scope Scope<'scope, 'env>) -> T,
{
    let scope = Scope {
        _marker: PhantomData,
    };
    f(&scope)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessError;

pub struct LocalKey<T: 'static> {
    init: fn() -> T,
    state: AtomicU8,
    value: core::cell::UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: The PORT runtime has exactly one thread and `thread::spawn` never creates another,
// so the unsynchronized slot is only ever accessed by the single owner thread; re-entrant
// initialization aborts instead of exposing uninitialized data.
unsafe impl<T: 'static> Sync for LocalKey<T> {}

impl<T: 'static> LocalKey<T> {
    pub const fn new(init: fn() -> T) -> Self {
        Self {
            init,
            state: AtomicU8::new(0),
            value: core::cell::UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    fn ensure(&'static self) -> &'static T {
        let state = self.state.load(Ordering::Acquire);
        if state == 2 {
            // SAFETY: State 2 means `init` completed and the value is permanently initialized.
            return unsafe { &*self.value.get().cast::<T>() };
        }
        if state == 1 {
            crate::process::abort();
        }
        self.state.store(1, Ordering::Release);
        let init = self.init;
        let value = init();
        // SAFETY: We transitioned 0 -> 1 exclusively on the single thread and write before
        // publishing state 2.
        unsafe {
            let _ = (*self.value.get()).write(value);
        }
        self.state.store(2, Ordering::Release);
        // SAFETY: State 2 published above.
        unsafe { &*self.value.get().cast::<T>() }
    }

    pub fn with<F, R>(&'static self, f: F) -> R
    where
        F: FnOnce(&T) -> R,
    {
        f(self.ensure())
    }

    pub fn try_with<F, R>(&'static self, f: F) -> Result<R, AccessError>
    where
        F: FnOnce(&T) -> R,
    {
        Ok(f(self.ensure()))
    }
}

impl<T: 'static> LocalKey<RefCell<T>> {
    pub fn with_borrow<F, R>(&'static self, f: F) -> R
    where
        F: FnOnce(&T) -> R,
    {
        self.with(|cell| f(&cell.borrow()))
    }
    pub fn with_borrow_mut<F, R>(&'static self, f: F) -> R
    where
        F: FnOnce(&mut T) -> R,
    {
        self.with(|cell| f(&mut cell.borrow_mut()))
    }
    pub fn try_with_borrow<F, R>(&'static self, f: F) -> Result<R, AccessError>
    where
        F: FnOnce(&T) -> R,
    {
        self.try_with(|cell| match cell.try_borrow() {
            Ok(value) => Ok(f(&value)),
            Err(_) => Err(AccessError),
        })?
    }
    pub fn try_with_borrow_mut<F, R>(&'static self, f: F) -> Result<R, AccessError>
    where
        F: FnOnce(&mut T) -> R,
    {
        self.try_with(|cell| match cell.try_borrow_mut() {
            Ok(mut value) => Ok(f(&mut value)),
            Err(_) => Err(AccessError),
        })?
    }
}

impl<T: 'static> LocalKey<Cell<T>> {
    pub fn with_borrow<F, R>(&'static self, f: F) -> R
    where
        F: FnOnce(&T) -> R,
        T: Copy,
    {
        self.with(|cell| f(&cell.get()))
    }
    pub fn set(&'static self, value: T) {
        self.with(|cell| cell.set(value));
    }
    pub fn get(&'static self) -> T
    where
        T: Copy,
    {
        self.with(|cell| cell.get())
    }
    pub fn replace(&'static self, value: T) -> T {
        self.with(|cell| cell.replace(value))
    }
    pub fn take(&'static self) -> T
    where
        T: Default,
    {
        self.with(|cell| cell.take())
    }
    pub fn swap(&'static self, other: &Cell<T>) {
        self.with(|cell| cell.swap(other));
    }
}

/// Local thread-local static macro compatible with `std::thread_local!` forms used by Rune.
#[macro_export]
macro_rules! thread_local {
    ($(#[$attr:meta])* $vis:vis static $name:ident: $ty:ty = const { $($init:tt)* }; $($rest:tt)*) => {
        $(#[$attr])*
        $vis static $name: $crate::thread::LocalKey<$ty> =
            $crate::thread::LocalKey::new(|| const { $($init)* });
        $crate::thread_local! { $($rest)* }
    };
    ($(#[$attr:meta])* $vis:vis static $name:ident: $ty:ty = $init:expr; $($rest:tt)*) => {
        $(#[$attr])*
        $vis static $name: $crate::thread::LocalKey<$ty> =
            $crate::thread::LocalKey::new(|| $init);
        $crate::thread_local! { $($rest)* }
    };
    () => {};
}

pub use crate::thread_local;
