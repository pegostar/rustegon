// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `dpapi`: the Windows Data Protection API (PD-014, DEC-045 (3); security.md §6.1).
//!
//! The wrapped file's ciphertext is the base64 of a `CryptProtectData` blob made with
//! `CRYPTPROTECT_LOCAL_MACHINE` (any account on this machine may unprotect it: the service runs
//! as a virtual or system account, and an administrator restoring the node must be able to
//! start it) and the entropy `rustegon.kek.dpapi.v1` (binds the blob to this purpose). The blob
//! is tied to the machine: copy the plain KEK file, not the wrapped file, to move a store.
//! No network, no settings beyond `encryption_key_wrapped_file`.
//!
//! The FFI is isolated in `ffi`, the only `unsafe` code of the KMS providers
//! (coding-standards.md exception list). Elsewhere than Windows the provider refuses with
//! `RGN-4006`.

use base64::Engine as _;
use rustegon_common::Error;
use zeroize::Zeroizing;

use super::{KmsClient, unavailable};

/// `storage.encryption_key_provider` value.
pub const PROVIDER: &str = "dpapi";
/// Optional entropy of every blob (purpose binding, not a secret).
const ENTROPY: &[u8] = b"rustegon.kek.dpapi.v1";

/// The DPAPI client (stateless).
#[derive(Debug, Default)]
pub struct Dpapi;

impl Dpapi {
    /// The client.
    ///
    /// # Errors
    /// `RGN-4006` elsewhere than Windows.
    pub fn new() -> Result<Self, Error> {
        if cfg!(windows) {
            Ok(Self)
        } else {
            Err(unavailable(format!(
                "the {PROVIDER} key provider exists on Windows only"
            )))
        }
    }
}

impl KmsClient for Dpapi {
    fn encrypt(&self, plaintext: &[u8]) -> Result<String, Error> {
        let blob = ffi::protect(plaintext, ENTROPY)
            .map_err(|e| unavailable(format!("{PROVIDER}: CryptProtectData failed: {e}")))?;
        Ok(base64::engine::general_purpose::STANDARD.encode(blob))
    }

    fn decrypt(&self, ciphertext: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        let blob = base64::engine::general_purpose::STANDARD
            .decode(ciphertext)
            .map_err(|_| unavailable(format!("{PROVIDER}: the ciphertext is not base64")))?;
        ffi::unprotect(&blob, ENTROPY).map_err(|e| {
            unavailable(format!(
                "{PROVIDER}: CryptUnprotectData failed (a blob from another machine, or \
                 damaged): {e}"
            ))
        })
    }
}

#[cfg(windows)]
mod ffi {
    //! `CryptProtectData` / `CryptUnprotectData` (crypt32) with `LocalFree` of the output.

    use std::{io, ptr};

    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
            CryptProtectData, CryptUnprotectData,
        },
    };
    use zeroize::Zeroizing;

    /// An input blob borrowing `data` (DPAPI never writes through `pbData` of an input).
    fn blob_in(data: &[u8]) -> io::Result<CRYPT_INTEGER_BLOB> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(data.len()).map_err(|_| io::Error::other("blob too large"))?,
            pbData: data.as_ptr().cast_mut(),
        })
    }

    /// Copies the output blob and frees it (zeroing it first when `secret`).
    fn take(out: CRYPT_INTEGER_BLOB, secret: bool) -> Vec<u8> {
        if out.pbData.is_null() {
            return Vec::new();
        }
        let len = out.cbData as usize;
        // SAFETY: on success DPAPI sets `pbData` to a `LocalAlloc` buffer of `cbData` bytes that
        // this function owns until `LocalFree`; nothing else references it.
        let copy = unsafe { std::slice::from_raw_parts(out.pbData, len) }.to_vec();
        if secret {
            // SAFETY: same buffer, still owned and `len` bytes long; zeroing it before freeing
            // keeps the plaintext out of freed heap memory.
            unsafe { ptr::write_bytes(out.pbData, 0, len) };
        }
        // SAFETY: the buffer was allocated by DPAPI with `LocalAlloc` and is freed once.
        unsafe { LocalFree(out.pbData.cast()) };
        copy
    }

    pub(super) fn protect(data: &[u8], entropy: &[u8]) -> io::Result<Vec<u8>> {
        let input = blob_in(data)?;
        let extra = blob_in(entropy)?;
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: every pointer is valid for the call: `input` and `extra` borrow live slices,
        // the description, reserved and prompt pointers may be null, `out` is a local the call
        // fills; the flags forbid any UI.
        let ok = unsafe {
            CryptProtectData(
                &raw const input,
                ptr::null(),
                &raw const extra,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(take(out, false))
    }

    pub(super) fn unprotect(blob: &[u8], entropy: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        let input = blob_in(blob)?;
        let extra = blob_in(entropy)?;
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: as in `protect`; the description out-pointer is null (not requested).
        let ok = unsafe {
            CryptUnprotectData(
                &raw const input,
                ptr::null_mut(),
                &raw const extra,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Zeroizing::new(take(out, true)))
    }
}

#[cfg(not(windows))]
mod ffi {
    //! Not Windows: `Dpapi::new` refuses first; these are never reached.

    use std::io;

    use zeroize::Zeroizing;

    pub(super) fn protect(_: &[u8], _: &[u8]) -> io::Result<Vec<u8>> {
        Err(io::Error::other("DPAPI is Windows only"))
    }

    pub(super) fn unprotect(_: &[u8], _: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        Err(io::Error::other("DPAPI is Windows only"))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn pd_014_dpapi_round_trip_and_entropy_binding() {
        let kms = Dpapi::new().unwrap();
        let secret = [0x5au8; 32];
        let c = kms.encrypt(&secret).unwrap();
        assert!(!c.contains("WlpaWlpa"), "not the base64 of the plaintext");
        assert_eq!(kms.decrypt(&c).unwrap().as_slice(), &secret);
        // Another entropy (another purpose) cannot unprotect the blob.
        let blob = base64::engine::general_purpose::STANDARD
            .decode(&c)
            .unwrap();
        assert!(ffi::unprotect(&blob, b"other").is_err());
        // Damage is refused.
        let mut bad = blob;
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let bad = base64::engine::general_purpose::STANDARD.encode(bad);
        assert_eq!(
            kms.decrypt(&bad).unwrap_err().code(),
            rustegon_common::ErrorCode::KeyUnavailable
        );
    }
}
