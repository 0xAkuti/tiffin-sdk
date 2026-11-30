//! The Xous heap: `IncreaseHeap` to grow it, `DecreaseHeap` to give its end back.

use core::alloc::{GlobalAlloc, Layout};
use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::{Allocator, Dlmalloc};

const PAGE: usize = 4096;
/// xous-rs `SysCallNumber`.
const SYS_YIELD: usize = 3;
const SYS_INCREASE_HEAP: usize = 10;
const SYS_DECREASE_HEAP: usize = 11;
/// xous-rs `Result::MemoryRange`.
const RESULT_MEMORY_RANGE: usize = 3;
/// `MemoryFlags::R | MemoryFlags::W`.
const FLAGS_RW: usize = 2 | 4;

/// (result, a1, a2) of a syscall with two arguments.
fn syscall(nr: usize, a1: usize, a2: usize) -> (usize, usize, usize) {
    let (mut a0, mut a1, mut a2) = (nr, a1, a2);
    unsafe {
        asm!(
            "ecall",
            inlateout("a0") a0,
            inlateout("a1") a1,
            inlateout("a2") a2,
            out("a3") _,
            out("a4") _,
            out("a5") _,
            out("a6") _,
            out("a7") _,
        )
    };
    (a0, a1, a2)
}

/// The heap's (start, length) now.
fn heap_now() -> Option<(usize, usize)> {
    match syscall(SYS_INCREASE_HEAP, 0, FLAGS_RW) {
        (RESULT_MEMORY_RANGE, start, len) if start != 0 => Some((start, len)),
        _ => None,
    }
}

/// The system side of the allocator: one region that grows and shrinks at its end.
pub struct XousHeap;

unsafe impl Allocator for XousHeap {
    fn alloc(&self, size: usize) -> (*mut u8, usize, u32) {
        let size = (size.max(1) + PAGE - 1) & !(PAGE - 1);
        match syscall(SYS_INCREASE_HEAP, size, FLAGS_RW) {
            (RESULT_MEMORY_RANGE, start, _) if start != 0 => (start as *mut u8, size, 0),
            _ => (ptr::null_mut(), 0, 0),
        }
    }

    fn remap(&self, _ptr: *mut u8, _oldsize: usize, _newsize: usize, _can_move: bool) -> *mut u8 { ptr::null_mut() }

    /// Only the end of the heap can go back (anything else, such as memory the standard
    /// library's own allocator took above this one, stays).
    fn free_part(&self, ptr: *mut u8, oldsize: usize, newsize: usize) -> bool {
        let delta = oldsize - newsize;
        if newsize == 0 || delta % PAGE != 0 {
            return false;
        }
        match heap_now() {
            Some((start, len)) if ptr as usize + oldsize == start + len && delta < len => {
                syscall(SYS_DECREASE_HEAP, delta, 0).0 == RESULT_MEMORY_RANGE
            }
            _ => false,
        }
    }

    fn free(&self, _ptr: *mut u8, _size: usize) -> bool { false }

    fn can_release_part(&self, _flags: u32) -> bool { true }

    /// Heap pages are zeroed by the kernel when first touched.
    fn allocates_zeros(&self) -> bool { true }

    fn page_size(&self) -> usize { PAGE }
}

/// The global allocator for Tiffin apps (`#[global_allocator] static A: Heap = Heap::new();`,
/// done by `tiffin-app`). Threads take turns with a spin lock that yields.
pub struct Heap {
    lock: AtomicBool,
    inner: UnsafeCell<Dlmalloc<XousHeap>>,
}

unsafe impl Sync for Heap {}

impl Heap {
    pub const fn new() -> Heap {
        Heap { lock: AtomicBool::new(false), inner: UnsafeCell::new(Dlmalloc::new_with_allocator(XousHeap)) }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Dlmalloc<XousHeap>) -> R) -> R {
        while self.lock.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            syscall(SYS_YIELD, 0, 0);
        }
        let r = f(unsafe { &mut *self.inner.get() });
        self.lock.store(false, Ordering::Release);
        r
    }

    /// Gives the free space at the top of the heap back now, all but `pad` bytes. True if any
    /// went back. (It also happens by itself when more than 64 KiB is free there.)
    pub fn trim(&self, pad: usize) -> bool { self.with(|d| unsafe { d.trim(pad) }) }
}

impl Default for Heap {
    fn default() -> Self { Self::new() }
}

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { self.with(|d| unsafe { d.malloc(l.size(), l.align()) }) }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 { self.with(|d| unsafe { d.calloc(l.size(), l.align()) }) }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { self.with(|d| unsafe { d.free(p, l.size(), l.align()) }) }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        self.with(|d| unsafe { d.realloc(p, l.size(), l.align(), new_size) })
    }
}
