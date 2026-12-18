//! Single-threaded `Arc`/`Weak` and spin-based synchronization primitives.
//!
//! Release 0 PORT runs a single thread (no `std::thread::spawn` workers); these primitives
//! preserve the std API and provide real mutual exclusion, one-time initialization and
//! reference-counted ownership without host `pthread_*`.

pub mod atomic {
    pub use core::sync::atomic::*;
}

use alloc_crate::alloc::{alloc as raw_alloc, dealloc as raw_dealloc, handle_alloc_error};
use alloc_crate::boxed::Box;
use alloc_crate::string::String;
use alloc_crate::vec::Vec;
use core::borrow::Borrow;
use core::cell::UnsafeCell;
use core::cmp::Ordering as CmpOrdering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::Unsize;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::ops::{CoerceUnsized, Deref, DerefMut, DispatchFromDyn};
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// Arc / Weak
// ---------------------------------------------------------------------------

#[repr(C)]
struct ArcInner<T: ?Sized> {
    strong: AtomicUsize,
    weak: AtomicUsize,
    data: T,
}

pub struct Arc<T: ?Sized> {
    ptr: NonNull<ArcInner<T>>,
}

// SAFETY: `Arc` owns a shared reference count protected by atomics; sending/sharing it across
// threads is sound exactly when the pointee is `Send + Sync`, matching std's contract. The
// PORT release build is single-threaded, but the impls remain valid for guarded primitives.
unsafe impl<T: ?Sized + Send + Sync> Send for Arc<T> {}
// SAFETY: Same atomic reference-count and pointee bounds as `Send`.
unsafe impl<T: ?Sized + Send + Sync> Sync for Arc<T> {}

pub struct Weak<T: ?Sized> {
    ptr: Option<NonNull<ArcInner<T>>>,
}

// SAFETY: `Weak` only upgrades under atomic reference counting with the same pointee bounds.
unsafe impl<T: ?Sized + Send + Sync> Send for Weak<T> {}
// SAFETY: Same as `Send`.
unsafe impl<T: ?Sized + Send + Sync> Sync for Weak<T> {}

impl<T: ?Sized + Unsize<U>, U: ?Sized> CoerceUnsized<Arc<U>> for Arc<T> {}
impl<T: ?Sized + Unsize<U>, U: ?Sized> DispatchFromDyn<Arc<U>> for Arc<T> {}
impl<T: ?Sized> core::ops::LegacyReceiver for Arc<T> {}
impl<T: ?Sized> core::ops::LegacyReceiver for Weak<T> {}

impl<T: ?Sized> Clone for Arc<T> {
    fn clone(&self) -> Self {
        // SAFETY: `self.ptr` points to a live allocation for this `Arc`.
        let inner = unsafe { self.ptr.as_ref() };
        let old = inner.strong.fetch_add(1, Ordering::Relaxed);
        if old > (isize::MAX as usize) >> 1 {
            crate::process::abort();
        }
        Self { ptr: self.ptr }
    }
}

impl<T: ?Sized> Drop for Arc<T> {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` points to a live allocation for this `Arc`.
        let inner = unsafe { self.ptr.as_ref() };
        if inner.strong.fetch_sub(1, Ordering::Release) != 1 {
            return;
        }
        core::sync::atomic::fence(Ordering::Acquire);
        // SAFETY: Strong count reached zero, so this `Arc` holds the last reference to `data`.
        let data_ref = unsafe { &mut (*self.ptr.as_ptr()).data };
        let layout = arc_inner_layout(data_ref);
        // SAFETY: `data_ref` is uniquely owned now and not accessed again after drop.
        unsafe { ptr::drop_in_place(data_ref) };
        if inner.weak.fetch_sub(1, Ordering::Release) != 1 {
            return;
        }
        core::sync::atomic::fence(Ordering::Acquire);
        // SAFETY: Weak count is zero, so no `Weak` or `Arc` points at the allocation anymore;
        // `layout` matches the allocation made by `Arc` constructors.
        unsafe { raw_dealloc(self.ptr.as_ptr().cast::<u8>(), layout) };
    }
}

impl<T> Arc<T> {
    pub fn new(data: T) -> Self {
        let layout = core::alloc::Layout::new::<ArcInner<T>>();
        // SAFETY: `layout` is non-zero sized because it contains two atomics and `data`.
        let raw = unsafe { raw_alloc(layout) };
        if raw.is_null() {
            handle_alloc_error(layout);
        }
        let inner = raw.cast::<ArcInner<T>>();
        // SAFETY: `raw` is a fresh aligned allocation for `ArcInner<T>`.
        unsafe {
            ptr::addr_of_mut!((*inner).strong).write(AtomicUsize::new(1));
            ptr::addr_of_mut!((*inner).weak).write(AtomicUsize::new(1));
            ptr::addr_of_mut!((*inner).data).write(data);
        }
        // SAFETY: `inner` is non-null.
        let ptr = unsafe { NonNull::new_unchecked(inner) };
        Self { ptr }
    }

    pub fn try_unwrap(this: Self) -> Result<T, Self> {
        if Arc::strong_count(&this) != 1 {
            return Err(this);
        }
        let slot = ManuallyDrop::new(this);
        let inner_ptr = slot.ptr.as_ptr();
        // SAFETY: strong == 1 means no other Arc aliases `data`; compute its layout before moving
        // it out so the allocation can be freed with the exact layout when no Weak remains.
        unsafe {
            let data_ref = &*ptr::addr_of!((*inner_ptr).data);
            let layout = arc_inner_layout(data_ref);
            // SAFETY: `strong == 1` gives exclusive ownership of the initialized data field.
            let data = ptr::read(ptr::addr_of!((*inner_ptr).data));
            (*inner_ptr).strong.store(0, Ordering::Release);
            if (*inner_ptr).weak.fetch_sub(1, Ordering::Release) == 1 {
                raw_dealloc(inner_ptr.cast::<u8>(), layout);
            }
            Ok(data)
        }
    }

    pub fn into_raw(this: Self) -> *const T {
        let this = ManuallyDrop::new(this);
        // SAFETY: `this.ptr` is live.
        unsafe { ptr::addr_of!((*this.ptr.as_ptr()).data) }
    }

    /// Reconstructs an `Arc<T>` from a pointer returned by `Arc::into_raw`.
    ///
    /// # Safety
    /// `ptr` must have come from `Arc::into_raw` and not have been reconstructed already.
    pub unsafe fn from_raw(ptr: *const T) -> Self {
        // The data field follows two usize reference counters in `#[repr(C)] ArcInner<T>`,
        // padded to T's alignment.
        // SAFETY: caller guarantees `ptr` is a valid pointer returned by `Arc::into_raw`.
        // SAFETY: caller guarantees `ptr` is a valid pointer returned by `Arc::into_raw`.
        let align = unsafe { core::mem::align_of_val_raw(ptr) };
        let offset = match align_up_bytes(16, align) {
            Some(value) => value,
            None => crate::process::abort(),
        };
        let thin = ptr as *const u8;
        // SAFETY: caller guarantees ptr came from an Arc allocation; subtract the layout offset.
        let base = unsafe { thin.sub(offset) } as *mut ();
        // SAFETY: T is sized here, so ArcInner<T> metadata is unit and base points to a live
        // allocation derived from a pointer returned by `Arc::into_raw`.
        let inner = ptr::from_raw_parts_mut::<ArcInner<T>>(base, ());
        Self {
            // SAFETY: inner is derived from a live allocation pointer.
            ptr: unsafe { NonNull::new_unchecked(inner) },
        }
    }
}

/// Aligns `value` up to `align` (a power of two).
impl<T> Arc<T> {
    /// Constructs an `Arc<T>` whose initializer can observe a `Weak` back-reference.
    pub fn new_cyclic<F: FnOnce(&Weak<T>) -> T>(data_fn: F) -> Self {
        let layout = core::alloc::Layout::new::<ArcInner<T>>();
        // SAFETY: layout is non-zero because it contains atomics and T.
        let raw = unsafe { raw_alloc(layout) };
        if raw.is_null() {
            handle_alloc_error(layout);
        }
        let inner = raw.cast::<ArcInner<T>>();
        // SAFETY: raw is a fresh aligned allocation for ArcInner<T>.
        unsafe {
            ptr::addr_of_mut!((*inner).strong).write(AtomicUsize::new(0));
            ptr::addr_of_mut!((*inner).weak).write(AtomicUsize::new(1));
        }
        // SAFETY: inner is non-null.
        let ptr = unsafe { NonNull::new_unchecked(inner) };
        let weak = Weak { ptr: Some(ptr) };
        let data = data_fn(&weak);
        // SAFETY: data_fn observed only weak references that could not upgrade while strong was 0.
        unsafe {
            ptr::addr_of_mut!((*inner).data).write(data);
            (*inner).strong.store(1, Ordering::Release);
        }
        // Ownership of the allocation's weak count transfers to the returned strong Arc.
        core::mem::forget(weak);
        Self { ptr }
    }

    /// Returns the inner value if this is the last strong reference.
    pub fn into_inner(this: Self) -> Option<T> {
        Self::try_unwrap(this).ok()
    }
}

fn align_up_bytes(value: usize, align: usize) -> Option<usize> {
    let mask = align.checked_sub(1)?;
    value.checked_add(mask).map(|v| v & !mask)
}

impl<T> Arc<[T]> {
    pub fn from_slice(slice: &[T]) -> Self
    where
        T: Clone,
    {
        Self::from(slice.to_vec())
    }
}

impl<T> From<Vec<T>> for Arc<[T]> {
    fn from(mut vec: Vec<T>) -> Self {
        let len = vec.len();
        let src = vec.as_mut_ptr();
        let vec_layout = match core::alloc::Layout::array::<T>(len) {
            Ok(layout) => layout,
            Err(_) => crate::process::abort(),
        };
        core::mem::forget(vec);
        // SAFETY: `src` came from a Vec allocation with `len` initialized `T`s; copy them into a
        // fresh Arc allocation and free the original Vec buffer.
        unsafe {
            let (layout, data_offset) = unsized_layout_slice::<T>(len);
            let raw = raw_alloc(layout);
            if raw.is_null() {
                handle_alloc_error(layout);
            }
            let base = raw.cast::<u8>();
            ptr::write(base.cast::<AtomicUsize>(), AtomicUsize::new(1));
            ptr::write(base.cast::<AtomicUsize>().add(1), AtomicUsize::new(1));
            let data_ptr = base.add(data_offset).cast::<T>();
            if len > 0 {
                ptr::copy_nonoverlapping(src, data_ptr, len);
                raw_dealloc(src.cast::<u8>(), vec_layout);
            }
            let inner = ptr::from_raw_parts_mut::<ArcInner<[T]>>(base.cast::<()>(), len);
            Self {
                ptr: NonNull::new_unchecked(inner),
            }
        }
    }
}

impl<T, const N: usize> From<[T; N]> for Arc<[T]> {
    fn from(array: [T; N]) -> Self {
        Self::from(Vec::from(array))
    }
}

impl<T> FromIterator<T> for Arc<[T]> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self::from(Vec::from_iter(iter))
    }
}

impl<T: Clone> From<&[T]> for Arc<[T]> {
    fn from(slice: &[T]) -> Self {
        Self::from(slice.to_vec())
    }
}

impl From<&str> for Arc<str> {
    fn from(s: &str) -> Self {
        let bytes = s.as_bytes();
        let (layout, data_offset) = unsized_layout_str(bytes.len());
        // SAFETY: layout is non-zero and aligned.
        let raw = unsafe { raw_alloc(layout) };
        if raw.is_null() {
            handle_alloc_error(layout);
        }
        // SAFETY: raw is a fresh allocation with room for two atomics plus `bytes.len()` bytes.
        unsafe {
            let base = raw.cast::<u8>();
            ptr::write(base.cast::<AtomicUsize>(), AtomicUsize::new(1));
            ptr::write(base.cast::<AtomicUsize>().add(1), AtomicUsize::new(1));
            ptr::copy_nonoverlapping(bytes.as_ptr(), base.add(data_offset), bytes.len());
            let inner = ptr::from_raw_parts_mut::<ArcInner<str>>(base.cast::<()>(), bytes.len());
            Self {
                ptr: NonNull::new_unchecked(inner),
            }
        }
    }
}

impl From<String> for Arc<str> {
    fn from(s: String) -> Self {
        Self::from(s.as_str())
    }
}

impl<T> From<Box<T>> for Arc<T> {
    fn from(value: Box<T>) -> Self {
        Self::new(*value)
    }
}

impl From<alloc_crate::borrow::Cow<'_, str>> for Arc<str> {
    fn from(s: alloc_crate::borrow::Cow<'_, str>) -> Self {
        Self::from(s.as_ref())
    }
}

impl<T: ?Sized> Arc<T> {
    pub fn downgrade(this: &Self) -> Weak<T> {
        // SAFETY: `this.ptr` is live.
        let inner = unsafe { this.ptr.as_ref() };
        let _ = inner.weak.fetch_add(1, Ordering::Relaxed);
        Weak {
            ptr: Some(this.ptr),
        }
    }
    pub fn ptr_eq(this: &Self, other: &Self) -> bool {
        ptr::eq(this.ptr.as_ptr(), other.ptr.as_ptr())
    }
    pub fn as_ptr(this: &Self) -> *const T {
        // SAFETY: projecting the data field of a live `ArcInner`.
        unsafe { ptr::addr_of!((*this.ptr.as_ptr()).data) }
    }
    pub fn strong_count(this: &Self) -> usize {
        // SAFETY: `this.ptr` is live.
        unsafe { this.ptr.as_ref().strong.load(Ordering::Acquire) }
    }
    pub fn weak_count(this: &Self) -> usize {
        // SAFETY: `this.ptr` is live.
        unsafe {
            this.ptr
                .as_ref()
                .weak
                .load(Ordering::Acquire)
                .saturating_sub(1)
        }
    }
    pub fn get_mut(this: &mut Self) -> Option<&mut T> {
        // SAFETY: `this.ptr` is live.
        let inner = unsafe { this.ptr.as_ref() };
        if inner.strong.load(Ordering::Acquire) == 1 {
            // SAFETY: unique strong reference guarantees no other Arc aliases the data. Weak
            // references never hand out shared access without upgrading.
            Some(unsafe { &mut (*this.ptr.as_ptr()).data })
        } else {
            None
        }
    }
}

impl<T: Clone> Arc<T> {
    pub fn make_mut(this: &mut Self) -> &mut T {
        if Arc::strong_count(this) == 1 {
            return Arc::get_mut(this).unwrap_or_else(|| crate::process::abort());
        }
        *this = Arc::new(T::clone(&**this));
        Arc::get_mut(this).unwrap_or_else(|| crate::process::abort())
    }
}

impl<T: ?Sized> Deref for Arc<T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: `self.ptr` points to a live `ArcInner<T>` and the data field is initialized.
        unsafe { &(*self.ptr.as_ptr()).data }
    }
}

impl<T: ?Sized> AsRef<T> for Arc<T> {
    fn as_ref(&self) -> &T {
        self
    }
}

impl<T: ?Sized> Borrow<T> for Arc<T> {
    fn borrow(&self) -> &T {
        self
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for Arc<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<T: ?Sized + fmt::Display> fmt::Display for Arc<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&**self, f)
    }
}

impl<T: ?Sized + PartialEq> PartialEq for Arc<T> {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}
impl<T: ?Sized + Eq> Eq for Arc<T> {}
impl<T: ?Sized + PartialOrd> PartialOrd for Arc<T> {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        (**self).partial_cmp(&**other)
    }
}
impl<T: ?Sized + Ord> Ord for Arc<T> {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        (**self).cmp(&**other)
    }
}
impl<T: ?Sized + Hash> Hash for Arc<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (**self).hash(state);
    }
}

impl<T: ?Sized> Weak<T> {
    pub const fn new() -> Self {
        Self { ptr: None }
    }
    pub fn upgrade(&self) -> Option<Arc<T>> {
        let ptr = self.ptr?;
        // SAFETY: A `Weak` pointer is created from a live Arc allocation; once weak count drops
        // to zero no Weak exists, so incrementing can race safely via CAS loop.
        let inner = unsafe { ptr.as_ref() };
        let mut current = inner.strong.load(Ordering::Relaxed);
        loop {
            if current == 0 {
                return None;
            }
            match inner.strong.compare_exchange_weak(
                current,
                current + 1,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Arc { ptr }),
                Err(next) => current = next,
            }
        }
    }
    pub fn strong_count(&self) -> usize {
        match self.ptr {
            // SAFETY: A non-null Weak pointer refers to a live `ArcInner`.
            Some(ptr) => unsafe { ptr.as_ref().strong.load(Ordering::Acquire) },
            None => 0,
        }
    }
    pub fn weak_count(&self) -> usize {
        match self.ptr {
            // SAFETY: Same non-null liveness invariant as `strong_count`.
            Some(ptr) => unsafe { ptr.as_ref().weak.load(Ordering::Acquire).saturating_sub(1) },
            None => 0,
        }
    }
    pub fn ptr_eq(&self, other: &Self) -> bool {
        match (self.ptr, other.ptr) {
            (Some(x), Some(y)) => ptr::eq(x.as_ptr(), y.as_ptr()),
            (None, None) => true,
            _ => false,
        }
    }
}

impl<T: ?Sized> Clone for Weak<T> {
    fn clone(&self) -> Self {
        if let Some(ptr) = self.ptr {
            // SAFETY: non-null ptr is a live `ArcInner`.
            let inner = unsafe { ptr.as_ref() };
            let _ = inner.weak.fetch_add(1, Ordering::Relaxed);
        }
        Self { ptr: self.ptr }
    }
}

impl<T: ?Sized> Drop for Weak<T> {
    fn drop(&mut self) {
        let Some(ptr) = self.ptr else { return };
        // SAFETY: non-null ptr is a live `ArcInner`.
        let inner = unsafe { ptr.as_ref() };
        if inner.weak.fetch_sub(1, Ordering::Release) != 1 {
            return;
        }
        core::sync::atomic::fence(Ordering::Acquire);
        if inner.strong.load(Ordering::Acquire) != 0 {
            return;
        }
        // SAFETY: Both strong and weak are zero, so no Arc/Weak remains and the allocation can
        // be freed with its exact layout.
        let data_ref = unsafe { &mut (*ptr.as_ptr()).data };
        let layout = arc_inner_layout(data_ref);
        // SAFETY: Allocation was created with this layout and no references remain.
        unsafe { raw_dealloc(ptr.as_ptr().cast::<u8>(), layout) };
    }
}

impl<T: Default> Default for Arc<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T: ?Sized> Default for Weak<T> {
    fn default() -> Self {
        Self::new()
    }
}

fn arc_inner_layout<T: ?Sized>(data: &T) -> core::alloc::Layout {
    let data_layout = core::alloc::Layout::for_value(data);
    let prefix = core::alloc::Layout::new::<ArcInner<()>>();
    match prefix.extend(data_layout) {
        Ok((layout, _)) => layout.pad_to_align(),
        Err(_) => crate::process::abort(),
    }
}

fn unsized_layout_slice<T>(len: usize) -> (core::alloc::Layout, usize) {
    let data = match core::alloc::Layout::array::<T>(len) {
        Ok(layout) => layout,
        Err(_) => crate::process::abort(),
    };
    let prefix = core::alloc::Layout::new::<ArcInner<()>>();
    match prefix.extend(data) {
        Ok((layout, offset)) => (layout.pad_to_align(), offset),
        Err(_) => crate::process::abort(),
    }
}

fn unsized_layout_str(len: usize) -> (core::alloc::Layout, usize) {
    let data = match core::alloc::Layout::from_size_align(len, 1) {
        Ok(layout) => layout,
        Err(_) => crate::process::abort(),
    };
    let prefix = core::alloc::Layout::new::<ArcInner<()>>();
    match prefix.extend(data) {
        Ok((layout, offset)) => (layout.pad_to_align(), offset),
        Err(_) => crate::process::abort(),
    }
}

// ---------------------------------------------------------------------------
// Mutex / RwLock / Condvar / Once / OnceLock / LazyLock
// ---------------------------------------------------------------------------

pub struct PoisonError<T> {
    guard: T,
}

impl<T> PoisonError<T> {
    pub fn into_inner(self) -> T {
        self.guard
    }
    pub fn get_ref(&self) -> &T {
        &self.guard
    }
}

impl<T> fmt::Debug for PoisonError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PoisonError").finish()
    }
}

impl<T> fmt::Display for PoisonError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("poisoned lock: another task failed inside")
    }
}

impl<T> core::error::Error for PoisonError<T> {}

pub type LockResult<Guard> = Result<Guard, PoisonError<Guard>>;
pub type TryLockResult<Guard> = Result<Guard, TryLockError<Guard>>;

#[derive(Debug)]
pub enum TryLockError<T> {
    Poisoned(PoisonError<T>),
    WouldBlock,
}

impl<T> From<PoisonError<T>> for TryLockError<T> {
    fn from(err: PoisonError<T>) -> Self {
        Self::Poisoned(err)
    }
}

impl<T: fmt::Display> fmt::Display for TryLockError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Poisoned(err) => fmt::Display::fmt(err, f),
            Self::WouldBlock => f.write_str("try_lock failed because the operation would block"),
        }
    }
}

struct SpinLock {
    locked: AtomicBool,
}

impl SpinLock {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
        }
    }
    fn acquire(&self) {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
            crate::thread::yield_now();
        }
    }
    fn try_acquire(&self) -> bool {
        self.locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }
    fn release(&self) {
        self.locked.store(false, Ordering::Release);
    }
}

pub struct Mutex<T: ?Sized> {
    lock: SpinLock,
    poisoned: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: The spin lock serializes mutable access to `data`; shared/send bounds match std.
unsafe impl<T: ?Sized + Send> Send for Mutex<T> {}
// SAFETY: Access to `data` is guarded by the spin lock.
unsafe impl<T: ?Sized + Send> Sync for Mutex<T> {}

pub struct MutexGuard<'a, T: ?Sized> {
    mutex: &'a Mutex<T>,
    data: &'a mut T,
}

impl<T: ?Sized> Deref for MutexGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.data
    }
}
impl<T: ?Sized> DerefMut for MutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.data
    }
}
impl<T: ?Sized + fmt::Debug> fmt::Debug for MutexGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}
impl<T: ?Sized + fmt::Display> fmt::Display for MutexGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&**self, f)
    }
}
impl<T: ?Sized> Drop for MutexGuard<'_, T> {
    fn drop(&mut self) {
        self.mutex.lock.release();
    }
}

impl<T> Mutex<T> {
    pub const fn new(data: T) -> Self {
        Self {
            lock: SpinLock::new(),
            poisoned: AtomicBool::new(false),
            data: UnsafeCell::new(data),
        }
    }
}

impl<T: ?Sized> Mutex<T> {
    pub fn lock(&self) -> LockResult<MutexGuard<'_, T>> {
        self.lock.acquire();
        // SAFETY: The spin lock is held, so no other reference to `data` exists.
        let guard = MutexGuard {
            mutex: self,
            // SAFETY: The mutex spin lock is held, granting exclusive access to `data`.
            data: unsafe { &mut *self.data.get() },
        };
        if self.poisoned.load(Ordering::Acquire) {
            Err(PoisonError { guard })
        } else {
            Ok(guard)
        }
    }
    pub fn try_lock(&self) -> TryLockResult<MutexGuard<'_, T>> {
        if self.lock.try_acquire() {
            // SAFETY: The spin lock was acquired, so access is exclusive.
            let guard = MutexGuard {
                mutex: self,
                // SAFETY: `try_acquire` succeeded, granting exclusive access to `data`.
                data: unsafe { &mut *self.data.get() },
            };
            if self.poisoned.load(Ordering::Acquire) {
                Err(TryLockError::Poisoned(PoisonError { guard }))
            } else {
                Ok(guard)
            }
        } else {
            Err(TryLockError::WouldBlock)
        }
    }
    pub fn get_mut(&mut self) -> LockResult<&mut T> {
        // SAFETY: `&mut self` guarantees exclusive access to the mutex and its data.
        let data = unsafe { &mut *self.data.get() };
        if self.poisoned.load(Ordering::Acquire) {
            Err(PoisonError { guard: data })
        } else {
            Ok(data)
        }
    }
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Acquire)
    }
    pub fn clear_poison(&self) {
        self.poisoned.store(false, Ordering::Release);
    }
}

impl<T> Mutex<T> {
    pub fn into_inner(self) -> LockResult<T> {
        let poisoned = self.poisoned.load(Ordering::Acquire);
        let data = self.data.into_inner();
        if poisoned {
            Err(PoisonError { guard: data })
        } else {
            Ok(data)
        }
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for Mutex<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("Mutex");
        match self.try_lock() {
            Ok(guard) => {
                d.field("data", &&*guard);
            }
            Err(_) => {
                d.field("data", &format_args!("<locked>"));
            }
        }
        d.field("poisoned", &self.poisoned.load(Ordering::Relaxed))
            .finish()
    }
}

impl<T: Default> Default for Mutex<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

pub struct RwLock<T: ?Sized> {
    state: AtomicUsize, // bit 31 = writer, lower bits = readers
    poisoned: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: state atomically serializes writer access and admits concurrent readers.
unsafe impl<T: ?Sized + Send> Send for RwLock<T> {}
// SAFETY: Reader/writer state guards shared/exclusive access to `data`.
unsafe impl<T: ?Sized + Send + Sync> Sync for RwLock<T> {}

pub struct RwLockReadGuard<'a, T: ?Sized> {
    lock: &'a RwLock<T>,
    data: &'a T,
}
pub struct RwLockWriteGuard<'a, T: ?Sized> {
    lock: &'a RwLock<T>,
    data: &'a mut T,
}

impl<T: ?Sized> Deref for RwLockReadGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.data
    }
}
impl<T: ?Sized> Drop for RwLockReadGuard<'_, T> {
    fn drop(&mut self) {
        let _ = self.lock.state.fetch_sub(1, Ordering::Release);
    }
}
impl<T: ?Sized> Deref for RwLockWriteGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.data
    }
}
impl<T: ?Sized> DerefMut for RwLockWriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.data
    }
}
impl<T: ?Sized> Drop for RwLockWriteGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.state.store(0, Ordering::Release);
    }
}

impl<T> RwLock<T> {
    pub const fn new(data: T) -> Self {
        Self {
            state: AtomicUsize::new(0),
            poisoned: AtomicBool::new(false),
            data: UnsafeCell::new(data),
        }
    }
    pub fn into_inner(self) -> LockResult<T> {
        let data = self.data.into_inner();
        if self.poisoned.load(Ordering::Acquire) {
            Err(PoisonError { guard: data })
        } else {
            Ok(data)
        }
    }
}

impl<T: ?Sized> RwLock<T> {
    const WRITER: usize = 1usize << (usize::BITS - 1);
    fn acquire_read(&self) {
        loop {
            let current = self.state.load(Ordering::Relaxed);
            if current & Self::WRITER == 0
                && self
                    .state
                    .compare_exchange_weak(
                        current,
                        current + 1,
                        Ordering::Acquire,
                        Ordering::Relaxed,
                    )
                    .is_ok()
            {
                return;
            }
            core::hint::spin_loop();
            crate::thread::yield_now();
        }
    }
    fn acquire_write(&self) {
        while self
            .state
            .compare_exchange_weak(0, Self::WRITER, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
            crate::thread::yield_now();
        }
    }
    pub fn read(&self) -> LockResult<RwLockReadGuard<'_, T>> {
        self.acquire_read();
        // SAFETY: Reader count ensures no writer is active and shared access is valid.
        let guard = RwLockReadGuard {
            lock: self,
            // SAFETY: Reader count guarantees no active writer and shared access is valid.
            data: unsafe { &*self.data.get() },
        };
        if self.poisoned.load(Ordering::Acquire) {
            Err(PoisonError { guard })
        } else {
            Ok(guard)
        }
    }
    pub fn write(&self) -> LockResult<RwLockWriteGuard<'_, T>> {
        self.acquire_write();
        // SAFETY: Exclusive writer state guarantees no reader/writer access.
        let guard = RwLockWriteGuard {
            lock: self,
            // SAFETY: Writer state grants exclusive access to `data`.
            data: unsafe { &mut *self.data.get() },
        };
        if self.poisoned.load(Ordering::Acquire) {
            Err(PoisonError { guard })
        } else {
            Ok(guard)
        }
    }
    pub fn try_read(&self) -> TryLockResult<RwLockReadGuard<'_, T>> {
        let current = self.state.load(Ordering::Relaxed);
        if current & Self::WRITER == 0
            && self
                .state
                .compare_exchange(current, current + 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            // SAFETY: Acquired shared reader access.
            let guard = RwLockReadGuard {
                lock: self,
                // SAFETY: Shared reader access was just acquired.
                data: unsafe { &*self.data.get() },
            };
            Ok(guard)
        } else {
            Err(TryLockError::WouldBlock)
        }
    }
    pub fn try_write(&self) -> TryLockResult<RwLockWriteGuard<'_, T>> {
        if self
            .state
            .compare_exchange(0, Self::WRITER, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            // SAFETY: Acquired exclusive writer access.
            let guard = RwLockWriteGuard {
                lock: self,
                // SAFETY: Exclusive writer access was just acquired.
                data: unsafe { &mut *self.data.get() },
            };
            Ok(guard)
        } else {
            Err(TryLockError::WouldBlock)
        }
    }
    pub fn get_mut(&mut self) -> LockResult<&mut T> {
        // SAFETY: `&mut self` gives exclusive access.
        Ok(unsafe { &mut *self.data.get() })
    }
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Acquire)
    }
    pub fn clear_poison(&self) {
        self.poisoned.store(false, Ordering::Release);
    }
}

impl<T: Default> Default for RwLock<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for RwLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("RwLock");
        match self.try_read() {
            Ok(guard) => {
                d.field("data", &&*guard);
            }
            Err(_) => {
                d.field("data", &format_args!("<locked>"));
            }
        }
        d.finish()
    }
}

#[derive(Debug)]
pub struct WaitTimeoutResult {
    timed_out: bool,
}
impl WaitTimeoutResult {
    pub fn timed_out(&self) -> bool {
        self.timed_out
    }
}

pub struct Condvar {
    waiters: AtomicUsize,
}

impl Condvar {
    pub const fn new() -> Self {
        Self {
            waiters: AtomicUsize::new(0),
        }
    }
    pub fn notify_one(&self) {
        let _ = self.waiters.fetch_sub(
            self.waiters.load(Ordering::Acquire).min(1),
            Ordering::Release,
        );
    }
    pub fn notify_all(&self) {
        self.waiters.store(0, Ordering::Release);
    }
    pub fn wait<'a, T>(&self, guard: MutexGuard<'a, T>) -> LockResult<MutexGuard<'a, T>> {
        let mutex = guard.mutex;
        drop(guard);
        crate::thread::yield_now();
        // Release 0 PORT is single-threaded: no producer can run while the sole thread waits.
        // Re-acquiring immediately preserves the lock/result contract.
        let _ = self.waiters.load(Ordering::Acquire);
        mutex.lock()
    }
    pub fn wait_timeout<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        _dur: crate::time::Duration,
    ) -> LockResult<(MutexGuard<'a, T>, WaitTimeoutResult)> {
        let mutex = guard.mutex;
        drop(guard);
        crate::thread::yield_now();
        let result = WaitTimeoutResult { timed_out: true };
        match mutex.lock() {
            Ok(guard) => Ok((guard, result)),
            Err(err) => Err(PoisonError {
                guard: (err.into_inner(), result),
            }),
        }
    }
}

impl Default for Condvar {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Condvar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Condvar").finish()
    }
}

pub struct Once {
    state: AtomicU8,
}

impl Once {
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
        }
    }
    pub fn call_once<F: FnOnce()>(&self, f: F) {
        if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Acquire)
            .is_ok()
        {
            f();
            self.state.store(2, Ordering::Release);
        } else {
            while self.state.load(Ordering::Acquire) != 2 {
                core::hint::spin_loop();
            }
        }
    }
    pub fn call_once_force<F: FnOnce(&OnceState)>(&self, f: F) {
        self.call_once(|| f(&OnceState));
    }
    pub fn is_completed(&self) -> bool {
        self.state.load(Ordering::Acquire) == 2
    }
}

impl Default for Once {
    fn default() -> Self {
        Self::new()
    }
}
impl fmt::Debug for Once {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Once")
            .field("state", &self.state.load(Ordering::Relaxed))
            .finish()
    }
}

pub struct OnceState;
impl OnceState {
    pub fn is_poisoned(&self) -> bool {
        false
    }
}

pub struct OnceLock<T> {
    state: AtomicU8,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: Initialization transitions 0 -> 1 -> 2 with Release/Acquire, so published references
// are immutable and visible; `OnceLock<T>` is Sync when T is Send+Sync like std.
unsafe impl<T: Send + Sync> Sync for OnceLock<T> {}
// SAFETY: Sending ownership of a `OnceLock<T>` hands over its contained T.
unsafe impl<T: Send> Send for OnceLock<T> {}

impl<T> OnceLock<T> {
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }
    pub fn get(&self) -> Option<&T> {
        if self.state.load(Ordering::Acquire) == 2 {
            // SAFETY: State 2 means the value was initialized and will not move before &self
            // ends (OnceLock only drops/mutates via &mut self).
            Some(unsafe { &*self.value.get().cast::<T>() })
        } else {
            None
        }
    }
    pub fn set(&self, value: T) -> Result<(), T> {
        if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Acquire)
            .is_ok()
        {
            // SAFETY: We won the initialization race and exclusively write the slot.
            unsafe {
                (*self.value.get()).write(value);
            }
            self.state.store(2, Ordering::Release);
            Ok(())
        } else {
            Err(value)
        }
    }
    pub fn wait(&self) -> &T {
        loop {
            if let Some(value) = self.get() {
                return value;
            }
            core::hint::spin_loop();
        }
    }
    pub fn get_or_init<F: FnOnce() -> T>(&self, init: F) -> &T {
        if let Some(value) = self.get() {
            return value;
        }
        if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Acquire)
            .is_ok()
        {
            // SAFETY: Exclusive initialization right; write value before publishing state 2.
            unsafe {
                (*self.value.get()).write(init());
            }
            self.state.store(2, Ordering::Release);
        } else {
            while self.state.load(Ordering::Acquire) != 2 {
                core::hint::spin_loop();
            }
        }
        match self.get() {
            Some(value) => value,
            None => crate::process::abort(),
        }
    }
    pub fn get_or_try_init<E, F: FnOnce() -> Result<T, E>>(&self, init: F) -> Result<&T, E> {
        if let Some(value) = self.get() {
            return Ok(value);
        }
        let value = init()?;
        let _ = self.set(value);
        match self.get() {
            Some(value) => Ok(value),
            None => crate::process::abort(),
        }
    }
    pub fn into_inner(self) -> Option<T> {
        if self.state.load(Ordering::Acquire) == 2 {
            self.state.store(0, Ordering::Release);
            // SAFETY: State 2 means initialized; consume self so no dropped duplicate.
            Some(unsafe { (*self.value.get()).assume_init_read() })
        } else {
            None
        }
    }
    pub fn take(&mut self) -> Option<T> {
        if self.state.load(Ordering::Acquire) == 2 {
            self.state.store(0, Ordering::Release);
            // SAFETY: State 2 means initialized; mark uninitialized before returning.
            Some(unsafe { (*self.value.get()).assume_init_read() })
        } else {
            None
        }
    }
}

impl<T> Drop for OnceLock<T> {
    fn drop(&mut self) {
        if self.state.load(Ordering::Acquire) == 2 {
            // SAFETY: State 2 means the value is initialized and this is the only owner.
            unsafe { (*self.value.get()).assume_init_drop() };
        }
    }
}

impl<T> Default for OnceLock<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: fmt::Debug> fmt::Debug for OnceLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_tuple("OnceLock");
        if let Some(value) = self.get() {
            let _ = d.field(value);
        }
        d.finish()
    }
}

pub struct LazyLock<T, F = fn() -> T> {
    once: OnceLock<T>,
    init: UnsafeCell<Option<F>>,
}

// SAFETY: `LazyLock` synchronizes first access with `OnceLock`; bounds match std.
unsafe impl<T: Send + Sync, F: Send> Sync for LazyLock<T, F> {}
// SAFETY: Owning a LazyLock allows moving the contained T/F across threads.
unsafe impl<T: Send, F: Send> Send for LazyLock<T, F> {}

impl<T, F: FnOnce() -> T> LazyLock<T, F> {
    pub const fn new(f: F) -> Self {
        Self {
            once: OnceLock::new(),
            init: UnsafeCell::new(Some(f)),
        }
    }
    fn force(&self) -> &T {
        self.once.get_or_init(|| {
            // SAFETY: `init` is only taken once by the winning initializer of `OnceLock`.
            let init = unsafe { (*self.init.get()).take() };
            match init {
                Some(f) => f(),
                None => crate::process::abort(),
            }
        })
    }
}

impl<T, F: FnOnce() -> T> Deref for LazyLock<T, F> {
    type Target = T;
    fn deref(&self) -> &T {
        self.force()
    }
}

impl<T: fmt::Debug, F: FnOnce() -> T> fmt::Debug for LazyLock<T, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<T, F: FnOnce() -> T> Default for LazyLock<T, F>
where
    F: Default,
{
    fn default() -> Self {
        Self::new(F::default())
    }
}

pub struct Barrier {
    count: usize,
    arrived: AtomicUsize,
}

impl Barrier {
    pub const fn new(n: usize) -> Self {
        Self {
            count: n,
            arrived: AtomicUsize::new(0),
        }
    }
    pub fn wait(&self) -> BarrierWaitResult {
        let idx = self.arrived.fetch_add(1, Ordering::AcqRel);
        if idx + 1 == self.count {
            self.arrived.store(0, Ordering::Release);
            BarrierWaitResult { is_leader: true }
        } else {
            BarrierWaitResult { is_leader: false }
        }
    }
}

#[derive(Debug)]
pub struct BarrierWaitResult {
    is_leader: bool,
}
impl BarrierWaitResult {
    pub fn is_leader(&self) -> bool {
        self.is_leader
    }
}

// ---------------------------------------------------------------------------
// mpsc
// ---------------------------------------------------------------------------

pub mod mpsc {
    use super::*;
    use alloc_crate::collections::VecDeque;

    pub struct SendError<T>(pub T);
    impl<T: fmt::Debug> fmt::Debug for SendError<T> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_tuple("SendError").field(&self.0).finish()
        }
    }
    impl<T> fmt::Display for SendError<T> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("sending on a closed channel")
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum TrySendError<T> {
        Full(T),
        Disconnected(T),
    }
    impl<T> From<SendError<T>> for TrySendError<T> {
        fn from(err: SendError<T>) -> Self {
            Self::Disconnected(err.0)
        }
    }
    impl<T: fmt::Display> fmt::Display for TrySendError<T> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Full(_) => f.write_str("sending on a full channel"),
                Self::Disconnected(_) => f.write_str("sending on a closed channel"),
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum TryRecvError {
        Empty,
        Disconnected,
    }
    impl fmt::Display for TryRecvError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Empty => f.write_str("receiving on an empty channel"),
                Self::Disconnected => f.write_str("receiving on a closed channel"),
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RecvError;
    impl fmt::Display for RecvError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("receiving on a closed channel")
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum RecvTimeoutError {
        Timeout,
        Disconnected,
    }
    impl fmt::Display for RecvTimeoutError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Timeout => f.write_str("timed out waiting on channel"),
                Self::Disconnected => f.write_str("channel is empty and sending half is closed"),
            }
        }
    }

    struct Shared<T> {
        queue: Mutex<VecDeque<T>>,
        senders: AtomicUsize,
        bound: usize,
    }

    pub struct Sender<T> {
        shared: Arc<Shared<T>>,
    }
    pub struct SyncSender<T> {
        shared: Arc<Shared<T>>,
    }
    pub struct Receiver<T> {
        shared: Arc<Shared<T>>,
    }

    pub fn channel<T>() -> (Sender<T>, Receiver<T>) {
        let shared = Arc::new(Shared {
            queue: Mutex::new(VecDeque::new()),
            senders: AtomicUsize::new(1),
            bound: usize::MAX,
        });
        (
            Sender {
                shared: Arc::clone(&shared),
            },
            Receiver { shared },
        )
    }

    pub fn sync_channel<T>(bound: usize) -> (SyncSender<T>, Receiver<T>) {
        let shared = Arc::new(Shared {
            queue: Mutex::new(VecDeque::new()),
            senders: AtomicUsize::new(1),
            bound: bound.max(1),
        });
        (
            SyncSender {
                shared: Arc::clone(&shared),
            },
            Receiver { shared },
        )
    }

    impl<T> Clone for Sender<T> {
        fn clone(&self) -> Self {
            let _ = self.shared.senders.fetch_add(1, Ordering::Relaxed);
            Self {
                shared: Arc::clone(&self.shared),
            }
        }
    }
    impl<T> Clone for SyncSender<T> {
        fn clone(&self) -> Self {
            let _ = self.shared.senders.fetch_add(1, Ordering::Relaxed);
            Self {
                shared: Arc::clone(&self.shared),
            }
        }
    }
    impl<T> Drop for Sender<T> {
        fn drop(&mut self) {
            let _ = self.shared.senders.fetch_sub(1, Ordering::Release);
        }
    }
    impl<T> Drop for SyncSender<T> {
        fn drop(&mut self) {
            let _ = self.shared.senders.fetch_sub(1, Ordering::Release);
        }
    }

    impl<T> Sender<T> {
        pub fn send(&self, t: T) -> Result<(), SendError<T>> {
            if self.shared.senders.load(Ordering::Acquire) == 0 {
                return Err(SendError(t));
            }
            match self.shared.queue.lock() {
                Ok(mut q) => {
                    q.push_back(t);
                    Ok(())
                }
                Err(err) => {
                    err.into_inner().push_back(t);
                    Ok(())
                }
            }
        }
    }

    impl<T> SyncSender<T> {
        pub fn send(&self, t: T) -> Result<(), SendError<T>> {
            if self.shared.senders.load(Ordering::Acquire) == 0 {
                return Err(SendError(t));
            }
            match self.shared.queue.lock() {
                Ok(mut q) => {
                    if q.len() >= self.shared.bound {
                        return Err(SendError(t));
                    }
                    q.push_back(t);
                    Ok(())
                }
                Err(err) => {
                    let mut q = err.into_inner();
                    if q.len() >= self.shared.bound {
                        return Err(SendError(t));
                    }
                    q.push_back(t);
                    Ok(())
                }
            }
        }
        pub fn try_send(&self, t: T) -> Result<(), TrySendError<T>> {
            if self.shared.senders.load(Ordering::Acquire) == 0 {
                return Err(TrySendError::Disconnected(t));
            }
            match self.shared.queue.lock() {
                Ok(mut q) => {
                    if q.len() >= self.shared.bound {
                        Err(TrySendError::Full(t))
                    } else {
                        q.push_back(t);
                        Ok(())
                    }
                }
                Err(err) => {
                    let mut q = err.into_inner();
                    if q.len() >= self.shared.bound {
                        Err(TrySendError::Full(t))
                    } else {
                        q.push_back(t);
                        Ok(())
                    }
                }
            }
        }
    }

    impl<T> Receiver<T> {
        pub fn try_recv(&self) -> Result<T, TryRecvError> {
            match self.shared.queue.lock() {
                Ok(mut q) => match q.pop_front() {
                    Some(value) => Ok(value),
                    None => {
                        if self.shared.senders.load(Ordering::Acquire) == 0 {
                            Err(TryRecvError::Disconnected)
                        } else {
                            Err(TryRecvError::Empty)
                        }
                    }
                },
                Err(err) => {
                    let mut q = err.into_inner();
                    q.pop_front().ok_or(TryRecvError::Empty)
                }
            }
        }
        pub fn recv(&self) -> Result<T, RecvError> {
            self.try_recv().map_err(|err| match err {
                TryRecvError::Empty => RecvError,
                TryRecvError::Disconnected => RecvError,
            })
        }
        pub fn recv_timeout(&self, _timeout: crate::time::Duration) -> Result<T, RecvTimeoutError> {
            self.try_recv().map_err(|err| match err {
                TryRecvError::Empty => RecvTimeoutError::Timeout,
                TryRecvError::Disconnected => RecvTimeoutError::Disconnected,
            })
        }
        pub fn try_iter(&self) -> TryIter<'_, T> {
            TryIter { receiver: self }
        }
        pub fn iter(&self) -> Iter<'_, T> {
            Iter { receiver: self }
        }
    }

    pub struct TryIter<'a, T> {
        receiver: &'a Receiver<T>,
    }
    impl<T> Iterator for TryIter<'_, T> {
        type Item = T;
        fn next(&mut self) -> Option<T> {
            self.receiver.try_recv().ok()
        }
    }
    pub struct Iter<'a, T> {
        receiver: &'a Receiver<T>,
    }
    impl<T> Iterator for Iter<'_, T> {
        type Item = T;
        fn next(&mut self) -> Option<T> {
            self.receiver.try_recv().ok()
        }
    }
    impl<T> IntoIterator for Receiver<T> {
        type Item = T;
        type IntoIter = IntoIter<T>;
        fn into_iter(self) -> Self::IntoIter {
            IntoIter { receiver: self }
        }
    }
    pub struct IntoIter<T> {
        receiver: Receiver<T>,
    }
    impl<T> Iterator for IntoIter<T> {
        type Item = T;
        fn next(&mut self) -> Option<T> {
            self.receiver.try_recv().ok()
        }
    }
}
