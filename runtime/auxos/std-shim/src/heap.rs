//! Global allocator backed by AuxOS `SYS_MAP_ANON` page mappings.
//!
//! A first-fit free list over mapped zeroed VM chunks supplies every Rust heap allocation in
//! the unprivileged PORT process. Allocation metadata lives inside the mapped heap itself; the
//! only external calls are the kernel's anonymous-page mapping syscall.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::auxos_sys;

const PAGE_SIZE: usize = 4096;
const MIN_BLOCK: usize = 32;
const GROW_BYTES: usize = 4 * 1024 * 1024;

#[repr(C)]
struct Block {
    /// Total bytes in this block including this 16-byte header.
    size: usize,
    next: *mut Block,
}

const _: () = assert!(core::mem::size_of::<Block>() == 16);

pub struct HeapState {
    head: *mut Block,
}

// SAFETY: `HeapState` is only ever accessed while the global spin lock is held on a single
// thread; raw pointers inside are ordinary heap block addresses.
unsafe impl Sync for HeapState {}

pub struct HeapLock {
    locked: AtomicBool,
    state: UnsafeCell<HeapState>,
}

// SAFETY: Access to the interior state is serialized by `locked`.
unsafe impl Sync for HeapLock {}

impl HeapLock {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            state: UnsafeCell::new(HeapState {
                head: ptr::null_mut(),
            }),
        }
    }
    fn acquire(&self) {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }
    fn release(&self) {
        self.locked.store(false, Ordering::Release);
    }
    // SAFETY: Caller holds `locked`, so no other reference to the interior state exists.
    #[allow(clippy::mut_from_ref)]
    unsafe fn state(&self) -> &mut HeapState {
        // SAFETY: Exclusive access is guaranteed by the spin lock held by the caller.
        unsafe { &mut *self.state.get() }
    }
}

static HEAP: HeapLock = HeapLock::new();
static MAPPED_BYTES: AtomicUsize = AtomicUsize::new(0);
static ALLOCATED_BYTES: AtomicUsize = AtomicUsize::new(0);
static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static FREE_CALLS: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeapStats {
    pub mapped_bytes: usize,
    pub allocated_bytes: usize,
    pub alloc_calls: usize,
    pub free_calls: usize,
}

pub fn stats() -> HeapStats {
    HeapStats {
        mapped_bytes: MAPPED_BYTES.load(Ordering::Acquire),
        allocated_bytes: ALLOCATED_BYTES.load(Ordering::Acquire),
        alloc_calls: ALLOC_CALLS.load(Ordering::Acquire),
        free_calls: FREE_CALLS.load(Ordering::Acquire),
    }
}

fn align_up(value: usize, align: usize) -> Option<usize> {
    let mask = align.checked_sub(1)?;
    value.checked_add(mask).map(|v| v & !mask)
}

// SAFETY: Called with `HEAP` acquired and only single-threaded syscall mapping.
unsafe fn grow(need: usize) -> bool {
    let mut bytes = GROW_BYTES.max(need.saturating_add(PAGE_SIZE));
    bytes = match align_up(bytes, PAGE_SIZE) {
        Some(value) => value,
        None => return false,
    };
    if bytes > (usize::MAX / 2) {
        return false;
    }
    let pages = (bytes / PAGE_SIZE) as u64;
    match crate::auxos_sys::map_anon(pages) {
        Ok(base) => {
            let block = base as *mut Block;
            // SAFETY: Lock is held, so reading and updating the free-list head is exclusive.
            // SAFETY: Caller holds the allocator lock and single-threaded state is exclusive.
            let state = unsafe { HEAP.state() };
            // SAFETY: The kernel returned `pages` fresh zeroed writable pages mapped at `base`;
            // the first 16 bytes hold our allocator block header.
            unsafe {
                ptr::write(
                    block,
                    Block {
                        size: bytes,
                        next: state.head,
                    },
                );
            }
            state.head = block;
            let _ = MAPPED_BYTES.fetch_add(bytes, Ordering::Release);
            true
        }
        Err(_) => false,
    }
}

// SAFETY: Allocator method; called while `HEAP` is acquired and all pointer arithmetic stays
// within mapped chunks owned by the allocator.
unsafe fn alloc_locked(size: usize, align: usize) -> *mut u8 {
    let align = align.max(16);
    let size = size.max(1);
    let need_base = match align_up(size, 16) {
        Some(v) => v,
        None => return ptr::null_mut(),
    };
    let need = match need_base.checked_add(16 + align) {
        Some(v) => v,
        None => return ptr::null_mut(),
    };
    // SAFETY: Caller holds the allocator lock; no aliasing reference to HeapState exists.
    let state = unsafe { HEAP.state() };
    let mut prev: *mut Block = ptr::null_mut();
    let mut cur = state.head;
    while !cur.is_null() {
        // SAFETY: `cur` is a block header inserted into the free list and mapped writable.
        let cur_size = unsafe { (*cur).size };
        if cur_size >= need {
            // Remove from free list.
            // SAFETY: `prev` and `cur` are valid free-list links.
            unsafe {
                let next = (*cur).next;
                if prev.is_null() {
                    state.head = next;
                } else {
                    (*prev).next = next;
                }
            }
            let block_start = cur as usize;
            let block_end = block_start + cur_size;
            let user_unaligned = block_start + 16;
            let user_addr = match align_up(user_unaligned, align) {
                Some(v) => v,
                None => return ptr::null_mut(),
            };
            if user_addr + need_base > block_end {
                // Cannot happen for blocks sized by `need`, but restore defensively.
                // SAFETY: `cur` is still writable; reinsert at head.
                unsafe {
                    (*cur).next = state.head;
                }
                state.head = cur;
                prev = cur;
                // SAFETY: advance to next pointer only if we reinserted; to avoid loop, use next.
                cur = unsafe { (*cur).next };
                continue;
            }
            // Prefix before the allocated header becomes its own free block when large enough.
            let header_addr = user_addr - 16;
            let prefix = header_addr - block_start;
            if prefix >= MIN_BLOCK {
                // SAFETY: prefix region lies within the removed free block.
                unsafe {
                    let prefix_block = cur;
                    ptr::write(
                        prefix_block,
                        Block {
                            size: prefix,
                            next: state.head,
                        },
                    );
                    state.head = prefix_block;
                }
            }
            let header = header_addr as *mut Block;
            let alloc_size = block_end - header_addr;
            // SAFETY: `header` lies inside the mapped block with 16 bytes available.
            unsafe {
                ptr::write(
                    header,
                    Block {
                        size: alloc_size,
                        next: ptr::null_mut(),
                    },
                );
            }
            // Remaining tail becomes a free block when large enough.
            let tail_start = header_addr + 16 + need_base;
            let tail = block_end - tail_start;
            if tail >= MIN_BLOCK {
                // SAFETY: tail region is disjoint from the allocated payload and within block.
                unsafe {
                    let tail_block = tail_start as *mut Block;
                    ptr::write(
                        tail_block,
                        Block {
                            size: tail,
                            next: state.head,
                        },
                    );
                    state.head = tail_block;
                    (*header).size = tail_start - header_addr;
                }
            }
            let _ = ALLOCATED_BYTES.fetch_add(need_base, Ordering::Release);
            let _ = ALLOC_CALLS.fetch_add(1, Ordering::Release);
            return user_addr as *mut u8;
        }
        prev = cur;
        // SAFETY: `next` field of a live free-list block.
        cur = unsafe { (*cur).next };
    }
    // SAFETY: Lock is held and `need` is the same bounded request computed above.
    if !unsafe { grow(need) } {
        return ptr::null_mut();
    }
    // SAFETY: Retry under the held lock; a grown free block satisfies `need` unless mapping failed.
    unsafe { alloc_locked(size, align) }
}

// SAFETY: Block header is always exactly 16 bytes before the returned pointer.
unsafe fn dealloc_locked(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: Every pointer returned by `alloc_locked` has a 16-byte block header before it.
    let header = unsafe { ptr.sub(16) }.cast::<Block>();
    // SAFETY: `header` was written by `alloc_locked` before returning `ptr`.
    unsafe {
        let _size = (*header).size;
        let state = HEAP.state();
        let _ = ALLOCATED_BYTES.fetch_sub(
            (*header).size.min(ALLOCATED_BYTES.load(Ordering::Acquire)),
            Ordering::Release,
        );
        let _ = FREE_CALLS.fetch_add(1, Ordering::Release);
        // Insert into free list. Adjacent-block coalescing is intentionally omitted: freed
        // blocks are reusable by first-fit, and the kernel maps additional chunks on demand.
        (*header).next = state.head;
        state.head = header;
    }
}

pub struct System;

// SAFETY: `AuxOsAllocator` satisfies GlobalAlloc invariants: returned pointers are aligned to
// the requested layout alignment and point to at least `layout.size()` writable bytes; dealloc
// receives only pointers from this allocator with their original layout.
unsafe impl GlobalAlloc for System {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        HEAP.acquire();
        // SAFETY: Lock held; single-threaded allocator state accessed exclusively.
        let ptr = unsafe { alloc_locked(layout.size(), layout.align()) };
        HEAP.release();
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forwarding to `alloc` with the caller's valid layout.
        let ptr = unsafe { self.alloc(layout) };
        if !ptr.is_null() {
            // SAFETY: `ptr` points to `layout.size()` freshly allocated writable bytes.
            unsafe { ptr::write_bytes(ptr, 0, layout.size()) };
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        HEAP.acquire();
        // SAFETY: Caller supplies a pointer previously returned by this allocator.
        unsafe { dealloc_locked(ptr) };
        HEAP.release();
    }
}

/// Alias matching the allocator type name used by the runtime.
pub type AuxOsAllocator = System;

/// Raw kernel mapping helper exposed for allocator self-tests.
pub fn map_test_pages(pages: u64) -> Result<u64, i64> {
    auxos_sys::map_anon(pages)
}
