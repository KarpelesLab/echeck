//! Intel SGX Quote Verification Library for Rust
//!
//! This library provides functions for extracting and validating
//! Intel SGX quotes embedded in X.509 certificates.
//!
//! # Example
//!
//! ```rust,no_run
//! use echeck::{extract_quote, verify_quote};
//!
//! fn main() -> echeck::Result<()> {
//!     // Load certificate PEM data
//!     let cert_pem = std::fs::read("certificate.pem")?;
//!
//!     // Extract the SGX quote
//!     let quote = extract_quote(&cert_pem)?;
//!
//!     // Get quote information
//!     let info = quote.get_info();
//!     println!("MRENCLAVE: {}", info.mr_enclave);
//!     println!("MRSIGNER: {}", info.mr_signer);
//!
//!     // Perform full verification
//!     verify_quote(&cert_pem, &quote)?;
//!
//!     println!("Quote verification successful!");
//!     Ok(())
//! }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod cert;
mod crypto;
mod error;
mod quote;
mod types;

pub use cert::{get_intel_sgx_root_ca_der, get_intel_sgx_root_ca_pem, PckCertChain};
pub use error::{EcheckError, Result};
pub use quote::{extract_quote_from_der, extract_quote_from_pem, Quote};
pub use types::{DetailedQuoteInfo, QuoteInfo, SgxReportBody, SGX_QUOTE_OID};

/// Extract an SGX quote from a PEM-encoded X.509 certificate.
///
/// Equivalent to [`extract_quote_from_pem`]. Extraction only parses the quote;
/// use [`verify_quote`] to check it.
///
/// # Example
/// ```rust,no_run
/// let cert_pem = std::fs::read("certificate.pem").unwrap();
/// let quote = echeck::extract_quote(&cert_pem).unwrap();
/// println!("Quote version: {}", quote.version);
/// ```
pub fn extract_quote(cert_pem: &[u8]) -> Result<Quote> {
    extract_quote_from_pem(cert_pem)
}

/// Verify an SGX quote against its certificate, using the current system time.
///
/// See [`verify_quote_at`] for the checks performed. Not available on
/// `wasm32-unknown-unknown`, which has no system clock; call
/// [`verify_quote_at`] with a time from the host there.
///
/// # Example
/// ```rust,no_run
/// use echeck::{extract_quote, verify_quote};
///
/// let cert_pem = std::fs::read("certificate.pem").unwrap();
/// let quote = extract_quote(&cert_pem).unwrap();
///
/// match verify_quote(&cert_pem, &quote) {
///     Ok(()) => println!("Verification successful!"),
///     Err(e) => println!("Verification failed: {}", e),
/// }
/// ```
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub fn verify_quote(cert_pem: &[u8], quote: &Quote) -> Result<()> {
    verify_quote_at(cert_pem, quote, unix_time_now()?)
}

/// Verify an SGX quote against its certificate at the given time
/// (seconds since the Unix epoch).
///
/// Checks, in order:
/// 1. The quote's report data is the SHA-256 hash of the certificate's
///    public key, followed by 32 zero bytes.
/// 2. The quote is a version 3 (ECDSA) quote; any other version returns
///    [`EcheckError::UnsupportedQuoteVersion`].
/// 3. The quote's ECDSA signature is valid for its attestation key.
/// 4. The PCK certificate chain in the quote chains to the Intel SGX Root CA,
///    with valid signatures, CA constraints and validity periods at `unix_time`.
/// 5. The attestation key is certified by the PCK certificate (QE report
///    signature and report data binding).
///
/// This does not check MRENCLAVE / MRSIGNER; use [`verify_measurements`] for
/// that, nor TCB status or certificate revocation.
pub fn verify_quote_at(cert_pem: &[u8], quote: &Quote, unix_time: i64) -> Result<()> {
    let pems = pem::parse_many(cert_pem)
        .map_err(|e| EcheckError::PemParseError(format!("Failed to parse PEM: {}", e)))?;

    let p = pems
        .into_iter()
        .next()
        .ok_or_else(|| EcheckError::PemParseError("No PEM data found".into()))?;

    if p.tag() != "CERTIFICATE" {
        return Err(EcheckError::PemParseError(format!(
            "Expected CERTIFICATE, got {}",
            p.tag()
        )));
    }

    // Step 1: Verify report data matches certificate public key hash
    quote::verify_report_data(p.contents(), quote)?;

    // Step 2: Only version 3 (ECDSA) quotes are supported
    if quote.version != 3 {
        return Err(EcheckError::UnsupportedQuoteVersion(quote.version));
    }

    // Step 3: ECDSA signature verification
    quote.verify_ecdsa_signature()?;

    // Step 4: PCK certificate chain validation
    let pck_chain = quote.extract_pck_cert_chain()?;
    pck_chain.verify_with_intel_ca_at(unix_time)?;

    // Step 5: Verify attestation key certification
    let pck_public_key = pck_chain.pck_public_key()?;
    quote.verify_attestation_key_certification(&pck_public_key)
}

/// Current system time in seconds since the Unix epoch.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(crate) fn unix_time_now() -> Result<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .ok_or_else(|| EcheckError::CertChainVerificationFailed("System time is invalid".into()))
}

/// Check the quote's MRENCLAVE and/or MRSIGNER against expected values.
///
/// `None` skips that check. Comparisons are constant-time. Only meaningful
/// after [`verify_quote`] has succeeded.
pub fn verify_measurements(
    quote: &Quote,
    expected_mr_enclave: Option<&[u8; 32]>,
    expected_mr_signer: Option<&[u8; 32]>,
) -> Result<()> {
    quote.verify_measurements(expected_mr_enclave, expected_mr_signer)
}

/// Compute the SHA-256 hash of a DER-encoded SubjectPublicKeyInfo.
///
/// This is the value expected in the first 32 bytes of the quote's report data.
pub fn compute_public_key_hash(pub_key_der: &[u8]) -> [u8; 32] {
    crypto::sha256(pub_key_der)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sgx_quote_oid() {
        assert_eq!(SGX_QUOTE_OID, "1.3.6.1.4.1.311.105.1");
    }
}
