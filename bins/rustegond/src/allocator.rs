// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The node's memory allocator (database-engine.md §5, PD-010).
//!
//! Windows: mimalloc. The process heap kept the memory the node freed: in the R1 soak the
//! working set stood 170–250 MiB above the live heap and did not follow it down when a memtable
//! was dropped (PD-233). Elsewhere the system allocator. With glibc it is limited to three
//! arenas at the start ([`limit_arenas`], PD-815, DEC-072, DEC-078): glibc gives the threads up to 8 arenas per
//! core and each keeps what it freed, so a node under sorts and scans grew to several times its
//! configured bounds and was killed for memory (TC-CHAOS-019).
//! Three is the largest count that test passes with; with two, concurrent reads queued for the
//! arenas' locks (PD-822).

#[cfg(windows)]
pub(crate) use mimalloc::MiMalloc as NodeAlloc;
#[cfg(not(windows))]
pub(crate) use std::alloc::System as NodeAlloc;

// With `heap-stats` the counting allocator of `heap_stats` is the global one and forwards here.
#[cfg(not(feature = "heap-stats"))]
#[global_allocator]
static GLOBAL: NodeAlloc = NodeAlloc;

/// Limits glibc to three arenas (module docs). Call it before the first thread is started: an
/// arena that exists stays. `false`: glibc refused, the node runs as before.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub(crate) fn limit_arenas() -> bool {
    /// `M_ARENA_MAX` of `<malloc.h>`.
    const M_ARENA_MAX: std::ffi::c_int = -8;
    unsafe extern "C" {
        fn mallopt(param: std::ffi::c_int, value: std::ffi::c_int) -> std::ffi::c_int;
    }
    // SAFETY: `mallopt` only sets a tunable of the allocator; it is thread safe.
    unsafe { mallopt(M_ARENA_MAX, 3) == 1 }
}

/// Nothing to limit: mimalloc on Windows, other C libraries elsewhere.
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub(crate) fn limit_arenas() -> bool {
    true
}

#[cfg(test)]
mod arena_tests {
    /// PD-815: the C library takes the limit (on glibc; trivially elsewhere).
    #[test]
    fn pd_815_the_arena_limit_is_accepted() {
        assert!(super::limit_arenas());
    }
}

#[cfg(all(test, windows))]
mod tests {
    /// PD-010, PD-233: on Windows the node's allocations come from mimalloc.
    #[test]
    fn pd_010_windows_node_allocates_from_mimalloc() {
        let boxed = Box::new([0_u8; 4096]);
        // SAFETY: the call only looks the address up in mimalloc's own page map.
        assert!(unsafe { libmimalloc_sys::mi_is_in_heap_region((&raw const *boxed).cast()) });
    }
}
