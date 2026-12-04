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

pub mod cert;
pub mod crypto;
pub mod error;
pub mod quote;
pub mod types;

// Re-exports for convenience
pub use cert::{get_intel_sgx_root_ca_der, get_intel_sgx_root_ca_pem, PCKCertChain};
pub use error::{EcheckError, Result};
pub use quote::{extract_quote_from_der, extract_quote_from_pem, Quote};
pub use types::{DetailedQuoteInfo, QuoteInfo, SGXReportBody, SGX_QUOTE_OID};

/// Extract an SGX quote from a PEM-encoded X.509 certificate
///
/// This is the main entry point for extracting quotes from certificates.
///
/// # Arguments
/// * `cert_pem` - PEM-encoded X.509 certificate bytes
///
/// # Returns
/// * `Ok(Quote)` - The extracted and parsed SGX quote
/// * `Err(EcheckError)` - If extraction fails
///
/// # Example
/// ```rust,no_run
/// use echeck::extract_quote;
///
/// let cert_pem = std::fs::read("certificate.pem").unwrap();
/// let quote = extract_quote(&cert_pem).unwrap();
/// println!("Quote version: {}", quote.version);
/// ```
pub fn extract_quote(cert_pem: &[u8]) -> Result<Quote> {
    extract_quote_from_pem(cert_pem)
}

/// Verify an SGX quote against its certificate
///
/// Performs comprehensive verification including:
/// - Report data matches certificate public key hash
/// - ECDSA signature verification
/// - Certificate chain verification against Intel Root CA
/// - Attestation key certification verification
///
/// # Arguments
/// * `cert_pem` - PEM-encoded X.509 certificate bytes
/// * `quote` - The extracted SGX quote
///
/// # Returns
/// * `Ok(())` - If all verification passes
/// * `Err(EcheckError)` - If any verification fails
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
pub fn verify_quote(cert_pem: &[u8], quote: &Quote) -> Result<()> {
    // Parse the certificate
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

    let cert_der = p.contents();

    // Step 1: Verify report data matches certificate public key hash
    quote::verify_report_data(cert_der, quote)?;

    // Step 2: Basic quote validation
    if quote.version < 3 || quote.raw_data.len() <= 432 {
        return Err(EcheckError::InvalidQuoteFormat {
            version: quote.version,
            size: quote.raw_data.len(),
        });
    }

    // Step 3: ECDSA signature verification
    if quote.version == 3 {
        quote.verify_ecdsa_signature()?;
    }

    // Step 4: PCK certificate chain validation
    let pck_chain = quote.extract_pck_cert_chain().map_err(|e| {
        EcheckError::CertChainVerificationFailed(format!(
            "Failed to extract PCK certificate chain: {}",
            e
        ))
    })?;

    pck_chain.verify_with_intel_ca()?;

    // Step 5: Verify attestation key certification
    if quote.version == 3 {
        let pck_public_key = pck_chain.pck_public_key()?;
        quote.verify_attestation_key_certification(&pck_public_key)?;
    }

    Ok(())
}

/// Verify measurements against expected values
///
/// Uses constant-time comparison to prevent timing attacks.
///
/// # Arguments
/// * `quote` - The SGX quote to verify
/// * `expected_mr_enclave` - Optional expected MRENCLAVE value (32 bytes)
/// * `expected_mr_signer` - Optional expected MRSIGNER value (32 bytes)
///
/// # Returns
/// * `Ok(())` - If measurements match
/// * `Err(EcheckError)` - If measurements don't match
pub fn verify_measurements(
    quote: &Quote,
    expected_mr_enclave: Option<&[u8; 32]>,
    expected_mr_signer: Option<&[u8; 32]>,
) -> Result<()> {
    quote.verify_measurements(expected_mr_enclave, expected_mr_signer)
}

/// Compute SHA-256 hash of a public key (for report data comparison)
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
