//! Cryptographic utilities for SGX quote verification.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{EcheckError, Result};

/// Compute SHA-256 hash of data
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Compute SHA-256 hash of multiple data slices
pub fn sha256_multi(data: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for d in data {
        hasher.update(d);
    }
    hasher.finalize().into()
}

fn parse_key(public_key_xy: &[u8; 64]) -> Result<VerifyingKey> {
    // Prepend 0x04 for uncompressed SEC1 point format
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..].copy_from_slice(public_key_xy);

    VerifyingKey::from_sec1_bytes(&sec1)
        .map_err(|_| EcheckError::CryptoError("Invalid ECDSA P-256 public key".into()))
}

fn verify(key: &VerifyingKey, message: &[u8], sig: &Signature) -> Result<()> {
    key.verify(message, sig).map_err(|_| {
        EcheckError::SignatureVerificationFailed("ECDSA P-256 verification failed".into())
    })
}

/// Verify a DER-encoded ECDSA P-256 / SHA-256 signature (as used in X.509) over `message`.
pub fn verify_ecdsa_p256_der(
    public_key_xy: &[u8; 64],
    message: &[u8],
    signature_der: &[u8],
) -> Result<()> {
    let sig = Signature::from_der(signature_der).map_err(|_| {
        EcheckError::SignatureVerificationFailed("Invalid DER ECDSA signature".into())
    })?;
    verify(&parse_key(public_key_xy)?, message, &sig)
}

/// Verify ECDSA P-256 signature over raw message data (hashed with SHA-256 internally)
///
/// # Arguments
/// * `public_key_xy` - 64 bytes: X coordinate (32 bytes) || Y coordinate (32 bytes)
/// * `message` - The original message
/// * `signature_rs` - 64 bytes: R component (32 bytes) || S component (32 bytes)
pub fn verify_ecdsa_p256(
    public_key_xy: &[u8; 64],
    message: &[u8],
    signature_rs: &[u8; 64],
) -> Result<()> {
    let sig = Signature::from_slice(signature_rs).map_err(|_| {
        EcheckError::SignatureVerificationFailed("Invalid ECDSA P-256 signature".into())
    })?;
    verify(&parse_key(public_key_xy)?, message, &sig)
}

/// Constant-time comparison of two 32-byte arrays
///
/// Returns true if the arrays are equal, false otherwise.
/// Uses constant-time comparison to prevent timing attacks.
pub fn constant_time_compare_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}

/// Constant-time comparison of two byte slices; `false` if the lengths differ.
pub fn constant_time_compare(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256() {
        let data = b"hello world";
        let hash = sha256(data);
        let expected =
            hex::decode("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9")
                .unwrap();
        assert_eq!(hash.as_slice(), expected.as_slice());
    }

    #[test]
    fn test_sha256_multi() {
        let data1 = b"hello ";
        let data2 = b"world";
        let hash = sha256_multi(&[data1, data2]);
        let expected =
            hex::decode("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9")
                .unwrap();
        assert_eq!(hash.as_slice(), expected.as_slice());
    }

    #[test]
    fn test_constant_time_compare_32_equal() {
        let a = [0x42u8; 32];
        let b = [0x42u8; 32];
        assert!(constant_time_compare_32(&a, &b));
    }

    #[test]
    fn test_constant_time_compare_32_not_equal() {
        let a = [0x42u8; 32];
        let mut b = [0x42u8; 32];
        b[15] = 0x43;
        assert!(!constant_time_compare_32(&a, &b));
    }
}
