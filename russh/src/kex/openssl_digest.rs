//! `digest::Digest` adapters backed by OpenSSL, used in place of `sha2::{Sha256,
//! Sha384, Sha512}` for the `openssl` feature.
//!
//! The KEX exchange-hash and key-derivation code (`compute_exchange_hash`,
//! `compute_keys`, `DhGroupKex<D>`, `EcdhNistPKex<C, D>`) is written once,
//! generic over `D: Digest`. Rather than duplicating all of that per backend,
//! these adapters let the *type* plugged in for `D` pick the backend: the
//! RustCrypto `sha2` types for `aws-lc-rs`/`ring`, these OpenSSL-backed ones
//! for `openssl`. `digest::Digest` is a blanket impl over `Default + Update +
//! FixedOutput + HashMarker`, so only those four need implementing.

use digest::{FixedOutput, HashMarker, OutputSizeUser, Output, Update};
use digest::typenum::consts::{U32, U48, U64};
use openssl::hash::{Hasher, MessageDigest};

macro_rules! openssl_digest {
    ($name:ident, $size:ty, $digest:expr) => {
        pub(crate) struct $name(Hasher);

        impl Default for $name {
            fn default() -> Self {
                $name(
                    Hasher::new($digest)
                        .expect("digest init is infallible with a correctly installed OpenSSL backend"),
                )
            }
        }

        impl HashMarker for $name {}

        impl OutputSizeUser for $name {
            type OutputSize = $size;
        }

        impl Update for $name {
            fn update(&mut self, data: &[u8]) {
                self.0
                    .update(data)
                    .expect("digest update is infallible with a correctly installed OpenSSL backend");
            }
        }

        impl FixedOutput for $name {
            fn finalize_into(mut self, out: &mut Output<Self>) {
                let digest = self
                    .0
                    .finish()
                    .expect("digest finish is infallible with a correctly installed OpenSSL backend");
                out.copy_from_slice(&digest);
            }
        }
    };
}

openssl_digest!(OpenSslSha256, U32, MessageDigest::sha256());
openssl_digest!(OpenSslSha384, U48, MessageDigest::sha384());
openssl_digest!(OpenSslSha512, U64, MessageDigest::sha512());

#[cfg(test)]
mod tests {
    use digest::{Digest, FixedOutput};

    use super::{OpenSslSha256, OpenSslSha384, OpenSslSha512};

    #[test]
    fn matches_rustcrypto_sha256() {
        let data = b"the quick brown fox jumps over the lazy dog";
        let mut ours = OpenSslSha256::default();
        ours.update(data);
        assert_eq!(
            ours.finalize_fixed().as_slice(),
            sha2::Sha256::digest(data).as_slice(),
        );
    }

    #[test]
    fn matches_rustcrypto_sha384() {
        let data = b"the quick brown fox jumps over the lazy dog";
        let mut ours = OpenSslSha384::default();
        ours.update(data);
        assert_eq!(
            ours.finalize_fixed().as_slice(),
            sha2::Sha384::digest(data).as_slice(),
        );
    }

    #[test]
    fn matches_rustcrypto_sha512() {
        let data = b"the quick brown fox jumps over the lazy dog";
        let mut ours = OpenSslSha512::default();
        ours.update(data);
        assert_eq!(
            ours.finalize_fixed().as_slice(),
            sha2::Sha512::digest(data).as_slice(),
        );
    }

    #[test]
    fn incremental_update_matches_one_shot() {
        let mut incremental = OpenSslSha256::default();
        incremental.update(b"the quick brown fox ");
        incremental.update(b"jumps over the lazy dog");
        let mut one_shot = OpenSslSha256::default();
        one_shot.update(b"the quick brown fox jumps over the lazy dog");
        assert_eq!(
            incremental.finalize_fixed().as_slice(),
            one_shot.finalize_fixed().as_slice(),
        );
    }
}
