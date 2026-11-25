// Copyright 2016 Pierre-Étienne Meunier
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

//! RFC 4253 section 7.2 session-key derivation through OpenSSL's
//! `EVP_KDF-SSHKDF`.
//!
//! FIPS requires keying material to come out of the crypto module's own KDF
//! rather than an open-coded hash loop, and OpenSSL ships exactly this one:
//! `EVP_KDF-SSHKDF` implements RFC 4253 section 7.2 verbatim (same
//! `HASH(K || H || char || session_id)` construction, same iterative
//! extension for outputs longer than the digest) and is available in the
//! default and FIPS providers -- it exists because OpenSSH needs it in FIPS
//! mode on RHEL. Its output is therefore bit-identical to the hash loop the
//! aws-lc-rs/ring backends still use in `compute_keys`; the tests below pin
//! that equivalence.
//!
//! The EVP_KDF provider API this goes through requires OpenSSL 3.x.

use std::ffi::c_char;

use digest::Digest;
use openssl_sys as ffi;

use crate::Error;

// openssl-sys binds the EVP_KDF entry points and the octet-string
// OSSL_PARAM constructors, but not `OSSL_PARAM_construct_utf8_string`; the
// "digest" and "type" SSHKDF parameters are UTF-8 strings, so bind that one
// constructor here. It is exported by the same libcrypto the `openssl`
// crate already links against (OpenSSL 3.x, see the module doc above).
unsafe extern "C" {
    fn OSSL_PARAM_construct_utf8_string(
        key: *const c_char,
        buf: *mut c_char,
        bsize: usize,
    ) -> ffi::OSSL_PARAM;
}

/// Map the KEX digest to the OpenSSL name the provider fetches. The set of
/// digests used for key exchange is closed (SHA-256/384/512; SHA-1 KEX was
/// dropped along with the legacy KEX list), and on this backend those
/// digests are the OpenSSL adapters from `openssl_digest`, so dispatching on
/// the output size keeps the generic `compute_keys<D>` signature unchanged
/// across backends.
fn digest_name<D: Digest>() -> Result<&'static str, Error> {
    match <D as Digest>::output_size() {
        32 => Ok("SHA256"),
        48 => Ok("SHA384"),
        64 => Ok("SHA512"),
        _ => Err(Error::UnknownAlgo),
    }
}

/// Derive `out.len()` bytes of keying material per RFC 4253 section 7.2,
/// inside the OpenSSL module. `key` is the shared secret K in the same
/// mpint/string wire encoding the hash loop feeds the digest (an absent
/// shared secret is the empty K), `xcghash` is H, `session_id` is the
/// exchange hash from the first key exchange, and `c` is the direction
/// character `'A'..='F'`.
pub(crate) fn sshkdf<D: Digest>(
    key: &[u8],
    xcghash: &[u8],
    session_id: &[u8],
    c: u8,
    out: &mut [u8],
) -> Result<(), Error> {
    let digest = digest_name::<D>()?;
    if digest.len() >= 64 {
        return Err(Error::UnknownAlgo);
    }
    // NUL-terminated copies for the UTF-8 string params; the size handed to
    // the constructor excludes the NUL byte, matching what
    // OSSL_PARAM_BLD_push_utf8_string produces.
    let mut digest_buf = [0u8; 64];
    #[allow(clippy::indexing_slicing)] // length checked above
    digest_buf[..digest.len()].copy_from_slice(digest.as_bytes());
    let mut type_buf = [c, 0];

    unsafe {
        let method = ffi::EVP_KDF_fetch(std::ptr::null_mut(), c"SSHKDF".as_ptr(), std::ptr::null());
        if method.is_null() {
            return Err(Error::Kex);
        }
        let ctx = ffi::EVP_KDF_CTX_new(method);
        if ctx.is_null() {
            ffi::EVP_KDF_free(method);
            return Err(Error::Kex);
        }

        let params = [
            OSSL_PARAM_construct_utf8_string(
                c"digest".as_ptr(),
                digest_buf.as_mut_ptr().cast(),
                digest.len(),
            ),
            ffi::OSSL_PARAM_construct_octet_string(
                c"key".as_ptr(),
                key.as_ptr().cast_mut().cast(),
                key.len(),
            ),
            ffi::OSSL_PARAM_construct_octet_string(
                c"xcghash".as_ptr(),
                xcghash.as_ptr().cast_mut().cast(),
                xcghash.len(),
            ),
            ffi::OSSL_PARAM_construct_octet_string(
                c"session_id".as_ptr(),
                session_id.as_ptr().cast_mut().cast(),
                session_id.len(),
            ),
            OSSL_PARAM_construct_utf8_string(c"type".as_ptr(), type_buf.as_mut_ptr().cast(), 1),
            ffi::OSSL_PARAM_construct_end(),
        ];

        let ok = ffi::EVP_KDF_derive(ctx, out.as_mut_ptr(), out.len(), params.as_ptr());
        ffi::EVP_KDF_CTX_free(ctx);
        ffi::EVP_KDF_free(method);
        if ok != 1 {
            return Err(Error::Kex);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kex::openssl_digest::{OpenSslSha256, OpenSslSha384, OpenSslSha512};
    use openssl::hash::{hash, MessageDigest};

    // Arbitrary but fixed inputs; K carries a 4-byte mpint length prefix,
    // exactly what `SharedSecret::as_bytes()` hands the KDF.
    const K: &[u8] = &[
        0x00, 0x00, 0x00, 0x20, 0x9a, 0x3f, 0x1c, 0x55, 0xd0, 0x77, 0x22, 0xe4, 0x08, 0x0a,
        0x6b, 0x7c, 0x2e, 0x11, 0xd8, 0x3c, 0x59, 0x92, 0x87, 0x44, 0x06, 0x2f, 0x31, 0x9d,
        0x7a, 0x5e, 0x48, 0xb6, 0xc0, 0xfd,
    ];
    const H: &[u8] = &[
        0x8e, 0x2a, 0x5f, 0x93, 0x17, 0x5c, 0x0e, 0x94, 0xd2, 0x66, 0xf0, 0x23, 0x41, 0xb0,
        0x87, 0x7d, 0xaa, 0x3b, 0x99, 0x10, 0x44, 0x5c, 0x1f, 0xa2, 0x0b, 0xc6, 0x2e, 0x94,
        0x76, 0x57, 0x2d, 0x67,
    ];
    const SID: &[u8] = &[
        0x31, 0xd4, 0x0f, 0xf8, 0xc6, 0x11, 0x8a, 0xba, 0x52, 0x99, 0x3d, 0x6f, 0x27, 0x8e,
        0x1c, 0x04,
    ];

    /// The RFC 4253 section 7.2 hash loop this KDF replaced -- same code
    /// that still serves the aws-lc-rs/ring backends in
    /// `kex::compute_keys`, kept here as an independent reference (computed
    /// directly through `openssl::hash`, not the crate's Digest plumbing).
    fn reference_kdf(md: MessageDigest, k: &[u8], h: &[u8], sid: &[u8], c: u8, out: &mut [u8]) {
        let mut block: Vec<u8> = Vec::new();
        block.extend_from_slice(k);
        block.extend_from_slice(h);
        block.push(c);
        block.extend_from_slice(sid);
        let mut derived = hash(md, &block).expect("openssl digest").as_ref().to_vec();
        while derived.len() < out.len() {
            let mut next: Vec<u8> = Vec::new();
            next.extend_from_slice(k);
            next.extend_from_slice(h);
            next.extend_from_slice(&derived);
            let d = hash(md, &next).expect("openssl digest");
            derived.extend_from_slice(d.as_ref());
        }
        out.copy_from_slice(&derived[..out.len()]);
    }

    fn assert_matches_reference<D: Digest>(md: MessageDigest, name: &str) {
        for &c in b"ABCDEF" {
            // A short output (single digest pass), a digest-sized one, and
            // one longer than the digest (exercises the iterative
            // extension), for every direction character.
            for len in [
                16usize,
                <D as Digest>::output_size(),
                <D as Digest>::output_size() + 13,
            ] {
                let mut module_out = vec![0u8; len];
                sshkdf::<D>(K, H, SID, c, &mut module_out).expect("SSHKDF derive");
                let mut reference = vec![0u8; len];
                reference_kdf(md, K, H, SID, c, &mut reference);
                assert_eq!(
                    module_out, reference,
                    "SSHKDF diverged from the RFC 4253 reference for {name}, char {}, len {len}",
                    c as char
                );
            }
        }
        // An absent shared secret (the `none` KEX) is the empty K.
        let mut module_out = vec![0u8; 32];
        sshkdf::<D>(&[], H, SID, b'A', &mut module_out).expect("SSHKDF derive, empty K");
        let mut reference = vec![0u8; 32];
        reference_kdf(md, &[], H, SID, b'A', &mut reference);
        assert_eq!(module_out, reference, "empty-K case diverged for {name}");
    }

    #[test]
    fn sshkdf_matches_rfc4253_reference_sha256() {
        assert_matches_reference::<OpenSslSha256>(MessageDigest::sha256(), "SHA256");
    }

    #[test]
    fn sshkdf_matches_rfc4253_reference_sha384() {
        assert_matches_reference::<OpenSslSha384>(MessageDigest::sha384(), "SHA384");
    }

    #[test]
    fn sshkdf_matches_rfc4253_reference_sha512() {
        assert_matches_reference::<OpenSslSha512>(MessageDigest::sha512(), "SHA512");
    }
}
