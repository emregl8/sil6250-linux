// SPDX-License-Identifier: GPL-2.0
//! Page-isolated secret storage with `MADV_DONTDUMP`, best-effort `mlock`,
//! and unwind-safe volatile zeroization on drop.

use std::io;
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::ops::{Deref, DerefMut};
use std::ptr::{self, NonNull};
use std::sync::atomic::{fence, Ordering};

#[cfg(test)]
thread_local! {
    static TEST_PAGES_RELEASED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn page_size() -> usize {
    let raw = unsafe { nix::libc::sysconf(nix::libc::_SC_PAGESIZE) };
    if raw > 0 && (raw as usize).is_power_of_two() {
        raw as usize
    } else {
        4096
    }
}

fn alloc_secret_pages(size: usize, align: usize) -> io::Result<(*mut u8, usize, bool)> {
    let page = page_size();
    if align > page {
        return Err(io::Error::from_raw_os_error(nix::libc::EINVAL));
    }
    let min_size = size.max(1);
    let map_len = min_size
        .checked_add(page - 1)
        .map(|n| n & !(page - 1))
        .filter(|&n| n <= isize::MAX as usize)
        .ok_or_else(|| io::Error::from_raw_os_error(nix::libc::ENOMEM))?;

    // SAFETY: Anonymous private read-write page allocation with no aliasing.
    let raw = unsafe {
        nix::libc::mmap(
            ptr::null_mut(),
            map_len,
            nix::libc::PROT_READ | nix::libc::PROT_WRITE,
            nix::libc::MAP_PRIVATE | nix::libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if raw == nix::libc::MAP_FAILED || raw.is_null() {
        return Err(io::Error::last_os_error());
    }

    #[cfg(target_os = "linux")]
    unsafe {
        let _ = nix::libc::madvise(raw, map_len, nix::libc::MADV_DONTDUMP);
    }
    let locked = unsafe { nix::libc::mlock(raw, map_len) == 0 };
    Ok((raw as *mut u8, map_len, locked))
}

unsafe fn wipe_bytes(ptr: *mut u8, len: usize) {
    for i in 0..len {
        ptr.add(i).write_volatile(0);
    }
    fence(Ordering::SeqCst);
}

struct PageReleaseGuard {
    ptr: *mut u8,
    map_len: usize,
    locked: bool,
}

impl Drop for PageReleaseGuard {
    fn drop(&mut self) {
        unsafe {
            wipe_bytes(self.ptr, self.map_len);
            if self.locked {
                let _ = nix::libc::munlock(self.ptr as *const _, self.map_len);
            }
            let rc = nix::libc::munmap(self.ptr as *mut _, self.map_len);
            #[cfg(test)]
            {
                assert_eq!(rc, 0, "munmap failed in PageReleaseGuard");
                TEST_PAGES_RELEASED.with(|c| c.set(c.get() + 1));
            }
            #[cfg(not(test))]
            let _ = rc;
        }
    }
}

/// Heap-isolated secret container backed by dedicated `mmap` pages.
///
/// Pages are excluded from core dumps (`MADV_DONTDUMP` on Linux), locked
/// against swapping when `RLIMIT_MEMLOCK` permits, and volatile-wiped across
/// the full page span before unmapping on drop (including during unwinding).
pub struct SecretBox<T> {
    ptr: NonNull<T>,
    map_len: usize,
    locked: bool,
    _marker: PhantomData<T>,
}

// SAFETY: `SecretBox<T>` owns the sole allocation for `T`.
unsafe impl<T: Send> Send for SecretBox<T> {}
unsafe impl<T: Sync> Sync for SecretBox<T> {}

impl<T> SecretBox<T> {
    /// Allocate isolated secret pages, move `value` into them, and wipe the
    /// caller-side stack slot before returning.
    pub fn new(value: T) -> io::Result<Self> {
        let mut value = MaybeUninit::new(value);
        let (raw, map_len, locked) = match alloc_secret_pages(
            std::mem::size_of::<T>(),
            std::mem::align_of::<T>(),
        ) {
            Ok(alloc) => alloc,
            Err(e) => {
                // SAFETY: `value` was initialized above and not moved out yet.
                unsafe {
                    value.assume_init_drop();
                }
                return Err(e);
            }
        };
        let dst = raw as *mut T;
        // SAFETY: `raw` is page-aligned (`align <= page`), uniquely owned, and
        // has at least `size_of::<T>()` writable bytes; `value` is treated as
        // uninitialized after copying, so volatile-zeroing its `MaybeUninit<T>`
        // stack bytes preserves validity for all `T` (including `NonNull`/`bool`).
        unsafe {
            ptr::copy_nonoverlapping(value.as_ptr(), dst, 1);
            wipe_bytes(value.as_mut_ptr() as *mut u8, std::mem::size_of::<T>());
        }
        Ok(Self {
            ptr: NonNull::new(dst).expect("mmap returned null"),
            map_len,
            locked,
            _marker: PhantomData,
        })
    }

    /// Return the underlying raw pointer without creating a Rust reference.
    pub fn as_non_null(&self) -> NonNull<T> {
        self.ptr
    }
}

impl<const N: usize> SecretBox<[u8; N]> {
    /// Allocate kernel-zeroed isolated secret pages for a byte array without
    /// staging an intermediate array on the stack.
    pub fn zeroed_bytes() -> io::Result<Self> {
        let (raw, map_len, locked) = alloc_secret_pages(N, 1)?;
        // SAFETY: `MAP_ANONYMOUS` pages are guaranteed zero-initialized by the OS,
        // which is a valid representation of `[u8; N]`.
        let ptr = NonNull::new(raw as *mut [u8; N]).expect("mmap returned null");
        Ok(Self {
            ptr,
            map_len,
            locked,
            _marker: PhantomData,
        })
    }
}

impl<T> Deref for SecretBox<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: Allocation is valid for the lifetime of `SecretBox<T>`.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T> DerefMut for SecretBox<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: `&mut self` guarantees exclusive access.
        unsafe { self.ptr.as_mut() }
    }
}

impl<T> Drop for SecretBox<T> {
    fn drop(&mut self) {
        let _release = PageReleaseGuard {
            ptr: self.ptr.as_ptr() as *mut u8,
            map_len: self.map_len,
            locked: self.locked,
        };
        // SAFETY: `self.ptr` holds an initialized `T`; `_release` guarantees
        // volatile wipe, munlock, and munmap even if `T::drop` panics.
        unsafe {
            ptr::drop_in_place(self.ptr.as_ptr());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_box_stores_reads_and_drops_cleanly() {
        let mut s = SecretBox::new([0x5au8; 64]).unwrap();
        assert_eq!(s[0], 0x5a);
        assert_eq!(s[63], 0x5a);
        s[17] = 0xa5;
        assert_eq!(s[17], 0xa5);
        assert_eq!(s.as_non_null().as_ptr() as usize % page_size(), 0);
        drop(s);
    }

    #[test]
    fn secret_zeroed_bytes_allocates_clean_zero_pages() {
        let mut buf = SecretBox::<[u8; 5124]>::zeroed_bytes().unwrap();
        assert!(buf.iter().all(|&b| b == 0));
        buf[5123] = 0x7f;
        assert_eq!(buf[5123], 0x7f);
    }

    #[test]
    fn secret_box_unmaps_pages_even_if_inner_drop_panics() {
        struct PanicOnDrop([u8; 64]);
        impl Drop for PanicOnDrop {
            fn drop(&mut self) {
                assert_eq!(self.0[0], 0x5a);
                panic!("simulated drop failure");
            }
        }

        let before = TEST_PAGES_RELEASED.with(|c| c.get());
        let s = SecretBox::new(PanicOnDrop([0x5au8; 64])).unwrap();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            drop(s);
        }));
        assert!(res.is_err());
        let after = TEST_PAGES_RELEASED.with(|c| c.get());
        assert_eq!(after, before + 1, "PageReleaseGuard did not wipe/unmap on panic");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn secret_box_sets_dontdump_vma_flag() {
        let s = SecretBox::<[u8; 4096]>::zeroed_bytes().unwrap();
        let addr = s.as_non_null().as_ptr() as usize;
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut in_vma = false;
        let mut saw_dd = false;
        for line in smaps.lines() {
            if let Some((range, _)) = line.split_once(' ') {
                if let Some((lo_hex, hi_hex)) = range.split_once('-') {
                    if let (Ok(lo), Ok(hi)) = (
                        usize::from_str_radix(lo_hex, 16),
                        usize::from_str_radix(hi_hex, 16),
                    ) {
                        in_vma = addr >= lo && addr < hi;
                    }
                }
            }
            if in_vma && line.starts_with("VmFlags:") {
                saw_dd = line.split_whitespace().any(|f| f == "dd");
                break;
            }
        }
        assert!(saw_dd, "SecretBox VMA missing MADV_DONTDUMP ('dd') VmFlag");
    }
}
