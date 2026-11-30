//! The memory allocator of Tiffin apps: dlmalloc (as in Rust's standard library), on a Xous
//! heap that also shrinks.
//!
//! The standard library's allocator on Xous only grows the heap, so an app keeps the RAM of its
//! busiest moment for as long as it runs. Here the free space at the top of the heap goes back
//! to the kernel once it passes 64 KiB, in 4 KiB pages, and other apps can use it. `tiffin-app`
//! makes this the global allocator of every app (feature `heap`, on by default).
//!
//! `dlmalloc.rs` is dlmalloc 0.2.10 (MIT OR Apache-2.0, `LICENSE-MIT`, `LICENSE-APACHE`) with
//! two constants changed; this file is its `lib.rs`, cut down, and the Xous backend.

#![no_std]
#![allow(dead_code)]

#[cfg(test)]
extern crate std;

use core::cmp;
use core::ptr;

mod dlmalloc;

#[cfg(target_os = "xous")]
mod xous_heap;
#[cfg(target_os = "xous")]
pub use xous_heap::Heap;

/// How dlmalloc gets memory from the system (as in dlmalloc 0.2.10).
///
/// # Safety
/// `alloc` must return memory no one else uses, and `free_part`/`free` may only give back what
/// it returned.
pub unsafe trait Allocator: Send {
    /// At least `size` bytes: (base, size, flags), or a null base.
    fn alloc(&self, size: usize) -> (*mut u8, usize, u32);
    /// Moves or resizes a region; null if it can't.
    fn remap(&self, ptr: *mut u8, oldsize: usize, newsize: usize, can_move: bool) -> *mut u8;
    /// Shrinks the region at `ptr` from `oldsize` to `newsize` bytes. True if it did.
    fn free_part(&self, ptr: *mut u8, oldsize: usize, newsize: usize) -> bool;
    /// Gives back a whole region. True if it did.
    fn free(&self, ptr: *mut u8, size: usize) -> bool;
    /// Whether regions with these flags can shrink.
    fn can_release_part(&self, flags: u32) -> bool;
    /// Whether new regions are zeroed.
    fn allocates_zeros(&self) -> bool;
    /// A power of two.
    fn page_size(&self) -> usize;
}

/// A dlmalloc instance over a system allocator `A`.
pub struct Dlmalloc<A>(dlmalloc::Dlmalloc<A>);

impl<A> Dlmalloc<A> {
    pub const fn new_with_allocator(sys_allocator: A) -> Dlmalloc<A> { Dlmalloc(dlmalloc::Dlmalloc::new(sys_allocator)) }
}

impl<A: Allocator> Dlmalloc<A> {
    /// `size` bytes aligned to `align`, or null (`GlobalAlloc::alloc`).
    ///
    /// # Safety
    /// As `GlobalAlloc::alloc`.
    #[inline]
    pub unsafe fn malloc(&mut self, size: usize, align: usize) -> *mut u8 {
        if align <= self.0.malloc_alignment() { self.0.malloc(size) } else { self.0.memalign(align, size) }
    }

    /// As `malloc`, zeroed.
    ///
    /// # Safety
    /// As `GlobalAlloc::alloc_zeroed`.
    #[inline]
    pub unsafe fn calloc(&mut self, size: usize, align: usize) -> *mut u8 {
        let ptr = self.malloc(size, align);
        if !ptr.is_null() && self.0.calloc_must_clear(ptr) {
            ptr::write_bytes(ptr, 0, size);
        }
        ptr
    }

    /// # Safety
    /// As `GlobalAlloc::dealloc`.
    #[inline]
    pub unsafe fn free(&mut self, ptr: *mut u8, size: usize, _align: usize) {
        self.0.validate_size(ptr, size);
        self.0.free(ptr)
    }

    /// # Safety
    /// As `GlobalAlloc::realloc`.
    #[inline]
    pub unsafe fn realloc(&mut self, ptr: *mut u8, old_size: usize, old_align: usize, new_size: usize) -> *mut u8 {
        self.0.validate_size(ptr, old_size);
        if old_align <= self.0.malloc_alignment() {
            self.0.realloc(ptr, new_size)
        } else {
            let res = self.malloc(new_size, old_align);
            if !res.is_null() {
                ptr::copy_nonoverlapping(ptr, res, cmp::min(old_size, new_size));
                self.free(ptr, old_size, old_align);
            }
            res
        }
    }

    /// Gives free space above `pad` bytes at the top back to the system. True if it did.
    ///
    /// # Safety
    /// No other use of this instance at the same time.
    pub unsafe fn trim(&mut self, pad: usize) -> bool { self.0.trim(pad) }

    pub fn allocator(&self) -> &A { self.0.allocator() }
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;
    use std::boxed::Box;
    use std::vec::Vec;

    use super::*;

    const PAGE: usize = 4096;
    const ARENA: usize = 1 << 20;

    /// A heap like Xous's: one region that grows and shrinks at its end.
    struct Arena {
        base: *mut u8,
        len: Cell<usize>,
        peak: Cell<usize>,
    }
    unsafe impl Send for Arena {}

    impl Arena {
        fn new() -> Arena {
            let mem = Box::leak(std::vec![0u8; ARENA + PAGE].into_boxed_slice());
            let base = ((mem.as_mut_ptr() as usize + PAGE - 1) & !(PAGE - 1)) as *mut u8;
            Arena { base, len: Cell::new(0), peak: Cell::new(0) }
        }
    }

    unsafe impl Allocator for Arena {
        fn alloc(&self, size: usize) -> (*mut u8, usize, u32) {
            let size = (size + PAGE - 1) & !(PAGE - 1);
            if self.len.get() + size > ARENA {
                return (ptr::null_mut(), 0, 0);
            }
            let p = unsafe { self.base.add(self.len.get()) };
            self.len.set(self.len.get() + size);
            self.peak.set(self.peak.get().max(self.len.get()));
            (p, size, 0)
        }
        fn remap(&self, _: *mut u8, _: usize, _: usize, _: bool) -> *mut u8 { ptr::null_mut() }
        fn free_part(&self, ptr: *mut u8, oldsize: usize, newsize: usize) -> bool {
            let end = unsafe { self.base.add(self.len.get()) };
            if unsafe { ptr.add(oldsize) } != end || newsize == 0 {
                return false;
            }
            self.len.set(self.len.get() - (oldsize - newsize));
            true
        }
        fn free(&self, _: *mut u8, _: usize) -> bool { false }
        fn can_release_part(&self, _: u32) -> bool { true }
        fn allocates_zeros(&self) -> bool { false }
        fn page_size(&self) -> usize { PAGE }
    }

    #[test]
    fn a_peak_goes_back() {
        let mut d = Dlmalloc::new_with_allocator(Arena::new());
        unsafe {
            let keep = d.malloc(1000, 8);
            let big: Vec<*mut u8> = (0..60).map(|_| d.malloc(4000, 8)).collect();
            assert!(big.iter().all(|p| !p.is_null()));
            let peak = d.allocator().len.get();
            assert!(peak >= 240_000);
            for p in big.iter().rev() {
                d.free(*p, 4000, 8);
            }
            // freed without any call: the top went back once past the threshold
            let after = d.allocator().len.get();
            assert!(after <= 64 * 1024 + 2 * PAGE, "kept {} of {}", after, peak);
            // and the heap grows again, reusing the same addresses
            let again = d.malloc(100_000, 8);
            assert!(!again.is_null());
            ptr::write_bytes(again, 0xab, 100_000);
            d.free(again, 100_000, 8);
            d.free(keep, 1000, 8);
            d.trim(0);
            assert!(d.allocator().len.get() <= 2 * PAGE);
        }
    }

    #[test]
    fn a_used_block_at_the_top_stays() {
        let mut d = Dlmalloc::new_with_allocator(Arena::new());
        unsafe {
            let low = d.malloc(200_000, 8);
            let high = d.malloc(1000, 8);
            d.free(low, 200_000, 8);
            // the free space is below a used block: nothing can go back
            assert!(d.allocator().len.get() >= 200_000);
            d.free(high, 1000, 8);
            assert!(d.allocator().len.get() <= 64 * 1024 + 2 * PAGE);
        }
    }
}
