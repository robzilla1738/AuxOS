//! `std::task` compatibility with an AuxOS `Arc`-backed `Wake` implementation.

pub use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use crate::sync::Arc;
use core::marker::PhantomData;
use core::mem::ManuallyDrop;

pub trait Wake {
    fn wake(self: Arc<Self>);
    fn wake_by_ref(self: &Arc<Self>) {
        let this = Arc::clone(self);
        this.wake();
    }
}

#[inline(always)]
unsafe fn clone_waker<W: Wake + Send + Sync + 'static>(waker: *const ()) -> RawWaker {
    // SAFETY: waker points to a live `Arc<W>` data allocation; ManuallyDrop preserves the
    // original reference while clone increments the strong count.
    let arc = ManuallyDrop::new(unsafe { Arc::from_raw(waker as *const W) });
    let cloned = Arc::clone(&arc);
    let ptr = Arc::into_raw(cloned) as *const ();
    RawWaker::new(
        ptr,
        &RawWakerVTable::new(
            clone_waker::<W>,
            wake::<W>,
            wake_by_ref::<W>,
            drop_waker::<W>,
        ),
    )
}

#[inline(always)]
unsafe fn wake<W: Wake + Send + Sync + 'static>(waker: *const ()) {
    // SAFETY: waker is an owned `Arc<W>` raw pointer transferred by the waker runtime.
    let arc = unsafe { Arc::from_raw(waker as *const W) };
    <W as Wake>::wake(arc);
}

#[inline(always)]
unsafe fn wake_by_ref<W: Wake + Send + Sync + 'static>(waker: *const ()) {
    // SAFETY: waker is a borrowed `Arc<W>` raw pointer owned by the waker runtime.
    let arc = ManuallyDrop::new(unsafe { Arc::from_raw(waker as *const W) });
    <W as Wake>::wake_by_ref(&arc);
}

#[inline(always)]
unsafe fn drop_waker<W: Wake + Send + Sync + 'static>(waker: *const ()) {
    // SAFETY: waker is an owned `Arc<W>` raw pointer being released.
    drop(unsafe { Arc::from_raw(waker as *const W) });
}

impl<W: Wake + Send + Sync + 'static> From<Arc<W>> for RawWaker {
    fn from(waker: Arc<W>) -> Self {
        let ptr = Arc::into_raw(waker) as *const ();
        RawWaker::new(
            ptr,
            &RawWakerVTable::new(
                clone_waker::<W>,
                wake::<W>,
                wake_by_ref::<W>,
                drop_waker::<W>,
            ),
        )
    }
}

impl<W: Wake + Send + Sync + 'static> From<Arc<W>> for Waker {
    fn from(waker: Arc<W>) -> Self {
        // SAFETY: the vtable functions uphold the RawWaker contract for Arc<W>.
        unsafe { Waker::from_raw(RawWaker::from(waker)) }
    }
}

pub struct LocalWaker(PhantomData<()>);
