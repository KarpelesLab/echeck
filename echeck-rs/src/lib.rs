//! Verify Intel DCAP attestation quotes (SGX and TDX).
//!
//! Supports quote versions 3, 4 and 5 with an ECDSA P-256 attestation key, from
//! SGX enclaves or TDX trust domains. Quotes can come from an X.509 certificate
//! (RA-TLS, see [`extract_quote`] and [`verify_quote`]) or be verified on their
//! own ([`Quote::from_bytes`] and [`Quote::verify`]).
//!
//! Verification checks the quote signature, the PCK certificate chain up to the
//! Intel SGX Root CA, and the certification of the attestation key by the PCK
//! certificate. It does not check measurements, which the caller compares, nor
//! QE identity, TCB status or revocation, which need Intel PCS collateral.
//!
//! # Example: RA-TLS certificate
//!
//! ```rust,no_run
//! fn main() -> echeck::Result<()> {
//!     let cert_pem = std::fs::read("certificate.pem")?;
//!     let quote = echeck::extract_quote(&cert_pem)?;
//!     echeck::verify_quote(&cert_pem, &quote)?;
//!
//!     let expected_mr_enclave = [0u8; 32]; // the enclave you expect
//!     echeck::verify_measurements(&quote, Some(&expected_mr_enclave), None)?;
//!     Ok(())
//! }
//! ```
//!
//! # Example: raw TDX quote
//!
//! ```rust,no_run
//! fn main() -> echeck::Result<()> {
//!     let quote = echeck::Quote::from_bytes(&std::fs::read("quote.dat")?)?;
//!     quote.verify()?;
//!
//!     let td = quote.td_report().expect("not a TDX quote");
//!     println!("MRTD: {}", hex::encode(td.mr_td));
//!     // The caller checks td.report_data, td.mr_td and td.rtmr against its policy.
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
pub use types::{
    BodyType, DetailedQuoteInfo, QuoteBody, QuoteInfo, SgxReportBody, TdReport, TeeType,
    SGX_QUOTE_OID,
};

/// Extract an SGX quote from a PEM-encoded X.509 certificate.
///
/// Equivalent to [`extract_quote_from_pem`]. Extraction only parses the quote;
/// use [`verify_quote`] to check it.
///
/// # Example
/// ```rust,no_run
/// let cert_pem = std::fs::read("certificate.pem").unwrap();
/// let quote = echeck::extract_quote(&cert_pem).unwrap();
/// println!("Quote version: {}", quote.version());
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

/// Verify a quote against the certificate it was extracted from, at the given
/// time (seconds since the Unix epoch).
///
/// Checks that the quote's report data is the SHA-256 hash of the certificate's
/// public key followed by 32 zero bytes, then everything [`Quote::verify_at`]
/// checks: the quote signature, the PCK certificate chain up to the Intel SGX
/// Root CA (signatures, CA constraints and validity periods at `unix_time`), and
/// the certification of the attestation key by the PCK certificate.
///
/// Works for SGX and TDX quotes of versions 3, 4 and 5. This does not check
/// measurements (use [`verify_measurements`] or [`verify_td_measurements`]),
/// QE identity, TCB status or certificate revocation.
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

    quote::verify_report_data(p.contents(), quote)?;
    quote.verify_at(unix_time)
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

/// Check an SGX quote's MRENCLAVE and/or MRSIGNER against expected values.
///
/// `None` skips that check. Comparisons are constant-time. Only meaningful
/// after the quote has been verified. Returns [`EcheckError::WrongTeeType`]
/// for a TDX quote.
pub fn verify_measurements(
    quote: &Quote,
    expected_mr_enclave: Option<&[u8; 32]>,
    expected_mr_signer: Option<&[u8; 32]>,
) -> Result<()> {
    quote.verify_measurements(expected_mr_enclave, expected_mr_signer)
}

/// Check a TDX quote's MRTD against an expected value (constant-time).
///
/// Only meaningful after the quote has been verified. Returns
/// [`EcheckError::WrongTeeType`] for an SGX quote. Other TD measurements
/// (RTMRs, MRCONFIGID, ...) are available from [`Quote::td_report`].
pub fn verify_td_measurements(quote: &Quote, expected_mr_td: &[u8; 48]) -> Result<()> {
    quote.verify_td_measurements(expected_mr_td)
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
