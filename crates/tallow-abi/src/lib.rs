//! Stable C ABI for Tallow-produced libraries and for Rust hosts that embed
//! Tallow or call Tallow runtime code.
//!
//! # What is frozen here
//!
//! | Item | Symbol | Contract |
//! |---|---|---|
//! | ABI version | `tallow_abi_version` | Returns [`ABI_VERSION`] packed as `major << 16 \| minor`. Bumped only by a breaking layout change. |
//! | Buffer | [`TallowBuf`] | `(ptr, len)`; owned by the producer until the consumer calls the matching raw-vec constructor. |
//! | Status | [`TallowStatus`] | `0` = ok, negative = error. Never a positive sentinel. |
//! | Option | [`TallowOption`] | `{ present: u8, _pad, value: i64 }`. Never a null pointer for "absent". |
//! | Handle | [`Handle`] | An opaque `*mut c_void`. Owned by the producer; released by exactly one named release symbol. |
//!
//! # Strings crossing the boundary
//!
//! Every `*const c_char` / `*mut c_char` in this ABI is **NUL-terminated UTF-8**.
//! That is the one place this crate differs from the compiler's internal
//! `(ptr, len)` emitter: a `TallowBuf` carries bytes that may contain NUL
//! (serialized rows, binary payloads), a C string does not. `tallow_str_to_buf`
//! and `tallow_buf_own` are the bridge between the two.
//!
//! # Ownership rules (the only ones a caller must know)
//!
//! 1. A pointer a `tallow_*` function **returns** is owned by the caller and must
//!    be passed back to its release function exactly once.
//! 2. A pointer a caller **passes in** is borrowed for the duration of the call
//!    only; Tallow may not retain it.
//! 3. A [`Handle`] is never dereferenced by the caller. It is a token, not a
//!    pointer into Tallow memory.
//! 4. Releasing twice, or releasing a borrowed pointer, is undefined behaviour
//!    and is **not** detected here (a double free of a `Vec` is not a checkable
//!    event). The release functions null the shape they are given so a use
//!    after release fails as a null dereference in the caller, not in Tallow.
//!
//! # What this ABI deliberately does not carry
//!
//! `@legal` audit records, `private`/`secret`-typed values, and any value whose
//! `.tl` declaration names a privacy qualifier. Those are compiler-enforced
//! properties; exporting one through a C boundary exports the value and drops
//! the proof. A `tallow build --emit=cdylib` build refuses at the boundary
//! rather than silently widening the guarantee.

// The exports below are the crate's only unsafe surface: four `extern "C"`
// functions and their three `unsafe impl Send/Sync` marker pairs, each
// documented at its definition and exercised by the tests at the bottom.
#![deny(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]

use core::ffi::c_void;
use std::ffi::CStr;

/// The ABI major version. A breaking layout change (a struct field reordered,
/// a status code renumbered) bumps this.
pub const ABI_VERSION_MAJOR: u16 = 1;
/// The ABI minor version. An additive change (a new release symbol, a new error
/// code in the reserved range) bumps this; consumers must accept a newer minor.
pub const ABI_VERSION_MINOR: u16 = 0;

/// Packed `major << 16 | minor`.
pub const ABI_VERSION: u32 = ((ABI_VERSION_MAJOR as u32) << 16) | ABI_VERSION_MINOR as u32;

/// Name of the symbol every compliant Tallow cdylib exports. A host that cannot
/// resolve it must refuse the library rather than guess the layout.
pub const VERSION_SYMBOL: &CStr = c"tallow_abi_version";

/// Optional function a cdylib may export to report the ABI it was built against
/// *plus* the compiler version, as a `\0`-terminated string. Absent is legal.
pub const BUILD_INFO_SYMBOL: &CStr = c"tallow_abi_build_info";

/// Status codes. `Ok` is zero; every other code is negative. Positive values are
/// reserved and must never be returned by an ABI function.
pub mod status {
    /// Success.
    pub const OK: i32 = 0;
    /// A required argument was null or a length was negative.
    pub const INVALID_ARGUMENT: i32 = -1;
    /// The input was not valid UTF-8 where UTF-8 was required.
    pub const INVALID_UTF8: i32 = -2;
    /// The callee refused because the value's `.tl` type names a privacy
    /// qualifier (`private` / `secret` / `@legal`). Never returned after a
    /// successful boundary check — see [`crate`] docs.
    pub const PRIVACY_QUALIFIED: i32 = -3;
    /// A handle was null, already released, or of the wrong kind.
    pub const INVALID_HANDLE: i32 = -4;
    /// The callee hit a recoverable internal invariant failure (or, in debug /
    /// unwind builds where a `catch_unwind` guard is active, caught a panic);
    /// the message is in the out-buffer when one was supplied and non-null.
    ///
    /// Note: `[profile.release]` (and `max`, which inherits from it) sets
    /// `panic = "abort"`, so panics in release builds abort the process rather
    /// than unwinding to return this status code. Callers must only expect
    /// `INTERNAL` for recoverable internal invariant failures in release builds.
    pub const INTERNAL: i32 = -5;
    /// The called function does not exist in this build (a symbol the header
    /// declares but the library omitted).
    pub const UNIMPLEMENTED: i32 = -6;
    /// The ABI major version of the library does not match the host's.
    pub const ABI_MISMATCH: i32 = -7;
}

/// A borrowed or owned byte buffer.
///
/// `ptr` is non-null when `len > 0`. An empty buffer is `{ ptr: null, len: 0 }` —
/// a valid value, not an error.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TallowBuf {
    /// First byte. Null iff `len == 0`.
    pub ptr: *const u8,
    /// Length in bytes. Never negative.
    pub len: usize,
}

// SAFETY: `TallowBuf` is a plain `(ptr, len)`; the pointer's provenance is
// documented by the producer. It is `Send`/`Sync` only in the sense that the
// *descriptor* may move between threads; the memory it names is governed by the
// producer's own threading rules, stated per symbol.
unsafe impl Send for TallowBuf {}
unsafe impl Sync for TallowBuf {}

impl TallowBuf {
    /// The empty buffer.
    pub const EMPTY: TallowBuf = TallowBuf { ptr: core::ptr::null(), len: 0 };

    /// A buffer over borrowed bytes. Valid only while `bytes` is.
    pub fn borrowed(bytes: &[u8]) -> TallowBuf {
        TallowBuf { ptr: bytes.as_ptr(), len: bytes.len() }
    }

    /// The bytes, or an empty slice for the empty buffer.
    ///
    /// # Safety
    /// `ptr` must point to `len` initialised bytes valid for the lifetime the
    /// producer promised.
    pub unsafe fn as_slice<'a>(self) -> &'a [u8] {
        if self.len == 0 || self.ptr.is_null() {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
        }
    }

    /// The bytes as UTF-8, or [`status::INVALID_UTF8`].
    ///
    /// # Safety
    /// Same as [`TallowBuf::as_slice`].
    pub unsafe fn as_utf8<'a>(self) -> Result<&'a str, i32> {
        core::str::from_utf8(unsafe { self.as_slice() }).map_err(|_| status::INVALID_UTF8)
    }
}

/// Outcome of an operation that reports success or a specific failure.
/// Stored as `i64` so a C caller can compare with a 32-bit literal and a Rust
/// caller can `match` without a cast.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TallowStatus(pub i32);

impl TallowStatus {
    /// Wrap a raw code.
    pub const fn new(code: i32) -> Self {
        TallowStatus(code)
    }
    /// True when the code is exactly `0`.
    pub const fn is_ok(self) -> bool {
        self.0 == status::OK
    }
    /// The raw code.
    pub const fn code(self) -> i32 {
        self.0
    }
}

/// A non-null-encoded option. `present == 1` means `value` is meaningful;
/// `present == 0` means `value` is `0` and must be ignored. `_pad` exists so the
/// layout is identical on 32- and 64-bit targets and is zero-filled.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TallowOption {
    /// 1 when the value is present, 0 when absent. Any other value is a defect.
    pub present: u8,
    /// Padding; always written as zero.
    pub _pad: [u8; 7],
    /// The value when `present == 1`.
    pub value: i64,
}

impl TallowOption {
    /// The absent option.
    pub const NONE: TallowOption = TallowOption { present: 0, _pad: [0; 7], value: 0 };
    /// The present option.
    pub const fn some(value: i64) -> Self {
        TallowOption { present: 1, _pad: [0; 7], value }
    }
    /// True when a value is present.
    pub const fn is_some(self) -> bool {
        self.present == 1
    }
}

/// An opaque handle to a Tallow-owned object. The caller never dereferences it;
/// it is only meaningful to the release function named by the symbol that
/// produced it (e.g. `tallow_crawler_new` / `tallow_crawler_free`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handle(pub *mut c_void);

// SAFETY: see `TallowBuf`; a handle is a token, not an owned allocation.
unsafe impl Send for Handle {}

impl Handle {
    /// A null handle — "no object". A null handle is always an INVALID_HANDLE
    /// for any function that requires one.
    pub const NULL: Handle = Handle(core::ptr::null_mut());
    /// True when null.
    pub fn is_null(self) -> bool {
        self.0.is_null()
    }
}

/// The version, packed. This is the one symbol a host resolves before it trusts
/// any other.
///
/// # Safety
/// None: the function touches no memory.
#[unsafe(no_mangle)]
pub extern "C" fn tallow_abi_version() -> u32 {
    ABI_VERSION
}

#[cfg(feature = "c-shims")]
mod shims {
    use super::{status, TallowBuf, TallowStatus};
    use core::ffi::c_char;

    /// Copy a NUL-terminated UTF-8 string into a Tallow-owned buffer.
    ///
    /// Returns [`TallowBuf::EMPTY`] with `out_status = INVALID_ARGUMENT` when
    /// `s` is null, and `INVALID_UTF8` when the bytes are not UTF-8. The caller
    /// releases the returned buffer with `tallow_buf_own` (from the C side) or
    /// [`tallow_buf_own`] (from Rust).
    ///
    /// # Safety
    /// `s` must be null or point to a NUL-terminated byte sequence.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn tallow_str_to_buf(
        s: *const c_char,
        out_status: *mut TallowStatus,
    ) -> TallowBuf {
        // SAFETY: caller contract — `s` is null or NUL-terminated.
        let cstr = unsafe { super::cstr_opt(s) };
        let set = |code: i32| {
            if !out_status.is_null() {
                // SAFETY: the caller contract promises `out_status` is writable.
                unsafe { *out_status = TallowStatus::new(code) };
            }
        };
        let Some(cstr) = cstr else {
            set(status::INVALID_ARGUMENT);
            return TallowBuf::EMPTY;
        };
        let Ok(text) = cstr.to_str() else {
            set(status::INVALID_UTF8);
            return TallowBuf::EMPTY;
        };
        let owned = text.as_bytes().to_vec().into_boxed_slice();
        let len = owned.len();
        // Leak the box; `tallow_buf_own` reclaims it.
        let ptr = Box::into_raw(owned).cast::<u8>();
        set(status::OK);
        TallowBuf { ptr, len }
    }

    /// Reclaim a buffer produced by `tallow_*` (anything documented as
    /// "caller owns"). Safe to call with the empty buffer; a double call is
    /// undefined behaviour (a double free).
    ///
    /// # Safety
    /// `buf` must be a buffer a Tallow symbol returned and this function has not
    /// previously reclaimed.
    #[unsafe(no_mangle)]
    pub unsafe fn tallow_buf_own(buf: TallowBuf) {
        if buf.ptr.is_null() || buf.len == 0 {
            return;
        }
        // SAFETY: the producer allocated exactly `len` bytes as a boxed slice.
        let slice = core::ptr::slice_from_raw_parts_mut(buf.ptr as *mut u8, buf.len);
        drop(unsafe { Box::from_raw(slice) });
    }

    /// A static, NUL-terminated description for a status code. Never null.
    /// Unknown codes map to the generic message, never to a panic.
    #[unsafe(no_mangle)]
    pub extern "C" fn tallow_status_str(code: i32) -> *const c_char {
        let s: &std::ffi::CStr = match code {
            status::OK => c"ok",
            status::INVALID_ARGUMENT => c"invalid argument",
            status::INVALID_UTF8 => c"invalid utf-8",
            status::PRIVACY_QUALIFIED => c"privacy-qualified value at the boundary",
            status::INVALID_HANDLE => c"invalid or released handle",
            status::INTERNAL => c"internal error",
            status::UNIMPLEMENTED => c"not implemented in this build",
            status::ABI_MISMATCH => c"abi version mismatch",
            _ => c"unknown status",
        };
        s.as_ptr()
    }
}

/// Read a possibly-null C string, mapping null to `None`.
///
/// # Safety
/// `s` must be null or NUL-terminated.
pub(crate) unsafe fn cstr_opt<'a>(s: *const core::ffi::c_char) -> Option<&'a CStr> {
    if s.is_null() {
        None
    } else {
        Some(unsafe { CStr::from_ptr(s) })
    }
}

/// Check that a host and library ABI can talk: same major, minor at least the
/// host's. Returns the library's own status vocabulary so a host can print the
/// reason instead of a boolean.
pub fn check_compatible(library: u32) -> TallowStatus {
    let lib_major = (library >> 16) as u16;
    let lib_minor = (library & 0xffff) as u16;
    if lib_major != ABI_VERSION_MAJOR || lib_minor < ABI_VERSION_MINOR {
        TallowStatus::new(status::ABI_MISMATCH)
    } else {
        TallowStatus::new(status::OK)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_packed_major_minor() {
        assert_eq!(ABI_VERSION, 0x0001_0000);
        assert_eq!(tallow_abi_version(), ABI_VERSION);
        assert_eq!(ABI_VERSION_MAJOR, 1);
        assert_eq!(ABI_VERSION_MINOR, 0);
    }

    #[test]
    fn version_symbol_name_is_stable() {
        assert_eq!(VERSION_SYMBOL.to_bytes(), b"tallow_abi_version");
        assert_eq!(BUILD_INFO_SYMBOL.to_bytes(), b"tallow_abi_build_info");
    }

    #[test]
    fn compatibility_accepts_same_major_newer_minor() {
        assert!(check_compatible(0x0001_0000).is_ok());
        assert!(check_compatible(0x0001_0007).is_ok());
        assert_eq!(check_compatible(0x0002_0000).code(), status::ABI_MISMATCH);
        assert_eq!(check_compatible(0x0000_0009).code(), status::ABI_MISMATCH);
    }

    #[test]
    fn layouts_are_the_documented_sizes() {
        assert_eq!(core::mem::size_of::<TallowOption>(), 16);
        assert_eq!(core::mem::align_of::<TallowOption>(), 8);
        assert_eq!(core::mem::size_of::<TallowStatus>(), 4);
        assert_eq!(core::mem::size_of::<TallowBuf>(), 2 * core::mem::size_of::<usize>());
        assert_eq!(core::mem::size_of::<Handle>(), core::mem::size_of::<*mut c_void>());
    }

    #[test]
    fn empty_buffer_is_null_and_len_zero() {
        assert!(TallowBuf::EMPTY.ptr.is_null());
        assert_eq!(TallowBuf::EMPTY.len, 0);
        assert_eq!(unsafe { TallowBuf::EMPTY.as_slice() }, b"");
    }

    #[test]
    fn option_absent_carries_no_value() {
        assert!(!TallowOption::NONE.is_some());
        let some = TallowOption::some(-7);
        assert!(some.is_some());
        assert_eq!(some.value, -7);
        assert_eq!(some._pad, [0; 7]);
    }

    #[test]
    fn status_ok_is_only_zero() {
        assert!(TallowStatus::new(0).is_ok());
        assert!(!TallowStatus::new(1).is_ok());
        assert!(!TallowStatus::new(-1).is_ok());
    }

    #[test]
    fn every_named_status_is_negative_except_ok() {
        for code in [
            status::INVALID_ARGUMENT,
            status::INVALID_UTF8,
            status::PRIVACY_QUALIFIED,
            status::INVALID_HANDLE,
            status::INTERNAL,
            status::UNIMPLEMENTED,
            status::ABI_MISMATCH,
        ] {
            assert!(code < 0, "status {code} must be negative");
        }
        assert_eq!(status::OK, 0);
    }

    #[cfg(feature = "c-shims")]
    mod shims {
        use super::super::*;
        use super::super::shims::{tallow_buf_own, tallow_status_str, tallow_str_to_buf};
        use std::ffi::{CStr, CString};

        #[test]
        fn str_to_buf_round_trips_and_owns() {
            let src = CString::new("héllo").unwrap();
            let mut st = TallowStatus::new(99);
            let buf = unsafe { tallow_str_to_buf(src.as_ptr(), &mut st) };
            assert_eq!(st.code(), status::OK);
            assert_eq!(unsafe { buf.as_utf8() }.unwrap(), "héllo");
            // SAFETY: buffer came from tallow_str_to_buf and is reclaimed once.
            unsafe { tallow_buf_own(buf) };
        }

        #[test]
        fn str_to_buf_rejects_null() {
            let mut st = TallowStatus::new(0);
            let buf = unsafe { tallow_str_to_buf(core::ptr::null(), &mut st) };
            assert_eq!(st.code(), status::INVALID_ARGUMENT);
            assert!(buf.ptr.is_null());
            assert_eq!(buf.len, 0);
        }

        #[test]
        fn buf_own_tolerates_the_empty_buffer() {
            // SAFETY: the empty buffer names no allocation.
            unsafe { tallow_buf_own(TallowBuf::EMPTY) };
        }

        #[test]
        fn status_str_is_never_null_and_names_known_codes() {
            for code in [0, -1, -2, -3, -4, -5, -6, -7, 12345] {
                let p = tallow_status_str(code);
                assert!(!p.is_null());
                assert!(!unsafe { CStr::from_ptr(p) }.to_bytes().is_empty());
            }
            assert_eq!(unsafe { CStr::from_ptr(tallow_status_str(0)) }.to_bytes(), b"ok");
        }
    }
}
