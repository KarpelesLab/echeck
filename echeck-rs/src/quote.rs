//! SGX Quote parsing and verification.

use x509_parser::prelude::*;

use crate::cert::PckCertChain;
use crate::crypto::{constant_time_compare_32, sha256, sha256_multi, verify_ecdsa_p256};
use crate::error::{EcheckError, Result};
use crate::types::{
    DetailedQuoteInfo, QuoteInfo, SgxAuthData, SgxQuoteHeader, SgxReportBody, SGX_QUOTE_OID,
};

// Use the external pem crate (not x509_parser's pem module)
use ::pem as pem_crate;

/// Minimum size for the fixed part of the quote (up to signature_len field)
const QUOTE_FIXED_SIZE: usize = 2 + 2 + 4 + 2 + 2 + 4 + 32 + 384 + 4; // 436 bytes

/// Size of quote data used for signature verification (up to but not including signature_len)
const QUOTE_HASH_SIZE: usize = 432;

/// Minimum signature data size for ECDSA format
const MIN_ECDSA_SIG_SIZE: usize = 64 + 64 + 384 + 64; // 576 bytes

/// Offset to auth data within signature data
const AUTH_DATA_OFFSET: usize = 576;

/// Represents an extracted and parsed SGX quote
#[derive(Debug, Clone)]
pub struct Quote {
    /// Raw quote data (after header)
    pub raw_data: Vec<u8>,
    /// Quote version
    pub version: u16,
    /// Signature type
    pub sign_type: u16,
    /// EPID Group ID (4 bytes)
    pub epid_group_id: [u8; 4],
    /// QE SVN (for v3 quotes)
    pub qe_svn: u16,
    /// PCE SVN (for v3 quotes)
    pub pce_svn: u16,
    /// Extended Enclave ID
    pub xeid: u32,
    /// Basename (32 bytes)
    pub basename: [u8; 32],
    /// Report body containing measurements
    pub report_body: SgxReportBody,
    /// Length of signature data
    pub signature_len: u32,
    /// Signature data (variable length)
    pub signature_data: Vec<u8>,
}

impl Quote {
    /// Parse quote from raw bytes (after header extraction)
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < QUOTE_FIXED_SIZE {
            return Err(EcheckError::QuoteDataTooShort {
                actual: data.len(),
                expected: QUOTE_FIXED_SIZE,
            });
        }

        let mut offset = 0;

        // Parse version
        let version = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;

        // Parse sign_type
        let sign_type = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;

        // Parse EPID group ID
        let mut epid_group_id = [0u8; 4];
        epid_group_id.copy_from_slice(&data[offset..offset + 4]);
        offset += 4;

        // Parse QE SVN
        let qe_svn = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;

        // Parse PCE SVN
        let pce_svn = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;

        // Parse XEID
        let xeid = u32::from_le_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
        offset += 4;

        // Parse basename
        let mut basename = [0u8; 32];
        basename.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;

        // Parse report body (384 bytes)
        let report_body =
            SgxReportBody::from_bytes(&data[offset..offset + 384]).ok_or_else(|| {
                EcheckError::QuoteDataTooShort {
                    actual: data.len() - offset,
                    expected: 384,
                }
            })?;
        offset += 384;

        // Parse signature length
        let signature_len = u32::from_le_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
        offset += 4;

        // Validate signature length
        let remaining = data.len() - offset;
        if (signature_len as usize) > remaining {
            return Err(EcheckError::QuoteDataTooShort {
                actual: remaining,
                expected: signature_len as usize,
            });
        }

        // Extract signature data
        let signature_data = data[offset..offset + signature_len as usize].to_vec();

        Ok(Self {
            raw_data: data.to_vec(),
            version,
            sign_type,
            epid_group_id,
            qe_svn,
            pce_svn,
            xeid,
            basename,
            report_body,
            signature_len,
            signature_data,
        })
    }

    /// Get essential quote information
    pub fn get_info(&self) -> QuoteInfo {
        QuoteInfo::new(
            &self.report_body.mr_enclave,
            &self.report_body.mr_signer,
            self.report_body.isv_prod_id,
            self.report_body.isv_svn,
            Some(&self.report_body.report_data),
        )
    }

    /// Get detailed quote information
    pub fn get_detailed_info(&self) -> DetailedQuoteInfo {
        DetailedQuoteInfo {
            version: self.version,
            sign_type: self.sign_type,
            qe_svn: if self.version == 3 {
                Some(self.qe_svn)
            } else {
                None
            },
            pce_svn: if self.version == 3 {
                Some(self.pce_svn)
            } else {
                None
            },
            raw_data_size: self.raw_data.len(),
        }
    }

    /// Verify ECDSA signature of the quote
    ///
    /// Only supported for quote version 3
    pub fn verify_ecdsa_signature(&self) -> Result<()> {
        if self.version != 3 {
            return Err(EcheckError::UnsupportedQuoteVersion(self.version));
        }

        if self.signature_data.len() < MIN_ECDSA_SIG_SIZE {
            return Err(EcheckError::QuoteDataTooShort {
                actual: self.signature_data.len(),
                expected: MIN_ECDSA_SIG_SIZE,
            });
        }

        // Extract signature components (r, s) - 64 bytes at offset 0
        let signature_rs: [u8; 64] = self.signature_data[0..64]
            .try_into()
            .map_err(|_| EcheckError::CryptoError("Failed to extract signature".into()))?;

        // Extract attestation public key (x, y) - 64 bytes at offset 64
        let public_key_xy: [u8; 64] = self.signature_data[64..128]
            .try_into()
            .map_err(|_| EcheckError::CryptoError("Failed to extract public key".into()))?;

        // The message to verify is the first 432 bytes of the quote
        // (everything up to but not including signature_len)
        if self.raw_data.len() < QUOTE_HASH_SIZE {
            return Err(EcheckError::QuoteDataTooShort {
                actual: self.raw_data.len(),
                expected: QUOTE_HASH_SIZE,
            });
        }

        let message = &self.raw_data[0..QUOTE_HASH_SIZE];

        // Verify the ECDSA signature
        verify_ecdsa_p256(&public_key_xy, message, &signature_rs)
    }

    /// Verify measurements against expected values
    ///
    /// Uses constant-time comparison to prevent timing attacks.
    pub fn verify_measurements(
        &self,
        expected_mr_enclave: Option<&[u8; 32]>,
        expected_mr_signer: Option<&[u8; 32]>,
    ) -> Result<()> {
        if let Some(expected) = expected_mr_enclave {
            if !constant_time_compare_32(&self.report_body.mr_enclave, expected) {
                return Err(EcheckError::MrEnclaveMismatch {
                    expected: *expected,
                    actual: self.report_body.mr_enclave,
                });
            }
        }

        if let Some(expected) = expected_mr_signer {
            if !constant_time_compare_32(&self.report_body.mr_signer, expected) {
                return Err(EcheckError::MrSignerMismatch {
                    expected: *expected,
                    actual: self.report_body.mr_signer,
                });
            }
        }

        Ok(())
    }

    /// Extract PCK certificate chain from signature data
    pub fn extract_pck_cert_chain(&self) -> Result<PckCertChain> {
        if self.version != 3 {
            return Err(EcheckError::UnsupportedQuoteVersion(self.version));
        }

        if self.signature_data.len() < AUTH_DATA_OFFSET + SgxAuthData::HEADER_SIZE {
            return Err(EcheckError::InvalidAuthData(
                "Signature data too short for auth data".into(),
            ));
        }

        // Parse auth data starting at offset 576
        let auth_data = SgxAuthData::from_bytes(&self.signature_data[AUTH_DATA_OFFSET..])
            .ok_or_else(|| EcheckError::InvalidAuthData("Failed to parse auth data".into()))?;

        // Parse certificates from the PEM data
        PckCertChain::from_pem(&auth_data.cert_data)
    }

    /// Verify QE Report signature using PCK certificate's public key
    ///
    /// This proves the QE Report was generated by Intel SGX hardware certified by Intel.
    pub fn verify_qe_report_signature(&self, pck_public_key: &[u8; 64]) -> Result<()> {
        if self.signature_data.len() < MIN_ECDSA_SIG_SIZE {
            return Err(EcheckError::QuoteDataTooShort {
                actual: self.signature_data.len(),
                expected: MIN_ECDSA_SIG_SIZE,
            });
        }

        // QE Report is at offset 128 (after 64 bytes sig + 64 bytes attest_pub_key)
        // QE Report is 384 bytes
        let qe_report = &self.signature_data[128..128 + 384];

        // QE Report signature is at offset 512 (after 128 + 384)
        let qe_report_sig: [u8; 64] = self.signature_data[512..576].try_into().map_err(|_| {
            EcheckError::CryptoError("Failed to extract QE report signature".into())
        })?;

        // Verify the ECDSA signature over the QE Report
        verify_ecdsa_p256(pck_public_key, qe_report, &qe_report_sig)
            .map_err(|_| EcheckError::AttestationKeyVerificationFailed(
                "QE Report signature verification failed - attestation key is NOT certified by Intel".into()
            ))
    }

    /// Verify that the attestation key is bound to the QE Report
    ///
    /// Verifies that QE Report's report_data contains SHA256(attestation_key || auth_data).
    pub fn verify_qe_report_data(&self) -> Result<()> {
        if self.signature_data.len() < AUTH_DATA_OFFSET + 34 {
            return Err(EcheckError::QuoteDataTooShort {
                actual: self.signature_data.len(),
                expected: AUTH_DATA_OFFSET + 34,
            });
        }

        // Extract attestation public key (64 bytes at offset 64)
        let attest_pub_key = &self.signature_data[64..128];

        // Extract QE Report's report_data (first 32 bytes at offset 128+320)
        // Report data is at offset 320 within the report body
        let qe_report_data = &self.signature_data[128 + 320..128 + 320 + 32];

        // Parse auth data size
        let auth_data_size = u16::from_le_bytes([
            self.signature_data[AUTH_DATA_OFFSET],
            self.signature_data[AUTH_DATA_OFFSET + 1],
        ]);

        if auth_data_size != 0x0020 {
            return Err(EcheckError::InvalidAuthData(format!(
                "Unexpected auth data size: 0x{:04x} (expected 0x0020)",
                auth_data_size
            )));
        }

        // Extract auth data (32 bytes after the size field)
        let auth_data = &self.signature_data[AUTH_DATA_OFFSET + 2..AUTH_DATA_OFFSET + 2 + 32];

        // Compute SHA-256 hash of (attestation_public_key || auth_data)
        let expected_hash = sha256_multi(&[attest_pub_key, auth_data]);

        // Compare with QE Report's report_data (first 32 bytes)
        if !constant_time_compare_32(qe_report_data.try_into().unwrap(), &expected_hash) {
            return Err(EcheckError::AttestationKeyVerificationFailed(
                "QE Report report_data does not match expected hash of attestation key".into(),
            ));
        }

        Ok(())
    }

    /// Verify attestation key certification
    ///
    /// This performs the critical cryptographic verification that links
    /// the attestation key to Intel's chain of trust.
    pub fn verify_attestation_key_certification(&self, pck_public_key: &[u8; 64]) -> Result<()> {
        // Step 1: Verify the QE Report signature
        self.verify_qe_report_signature(pck_public_key)?;

        // Step 2: Verify the attestation key binding
        self.verify_qe_report_data()?;

        Ok(())
    }
}

/// Extract an SGX quote from an X.509 certificate (DER encoded)
pub fn extract_quote_from_der(cert_der: &[u8]) -> Result<Quote> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| {
        EcheckError::X509ParseError(format!("Failed to parse certificate: {:?}", e))
    })?;

    extract_quote_from_x509(&cert)
}

/// Extract an SGX quote from an X.509 certificate (PEM encoded)
pub fn extract_quote_from_pem(cert_pem: &[u8]) -> Result<Quote> {
    let pems = pem_crate::parse_many(cert_pem)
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

    extract_quote_from_der(p.contents())
}

/// Extract an SGX quote from a parsed X.509 certificate
fn extract_quote_from_x509(cert: &X509Certificate) -> Result<Quote> {
    // Look for the SGX quote extension
    let mut quote_data = None;

    for ext in cert.extensions() {
        if ext.oid.to_string() == SGX_QUOTE_OID {
            quote_data = Some(ext.value);
            break;
        }
    }

    let quote_data =
        quote_data.ok_or_else(|| EcheckError::QuoteExtensionNotFound(SGX_QUOTE_OID.to_string()))?;

    // The quote extension data may be wrapped in ASN.1 OCTET STRING
    // Try to parse as ASN.1 first, then use raw data if that fails
    let raw_quote_data = match der_parser::parse_der(quote_data) {
        Ok((_, obj)) => {
            if let Ok(data) = obj.as_slice() {
                data.to_vec()
            } else {
                quote_data.to_vec()
            }
        }
        Err(_) => quote_data.to_vec(),
    };

    // Check minimum size for header
    if raw_quote_data.len() < SgxQuoteHeader::SIZE {
        return Err(EcheckError::QuoteDataTooShort {
            actual: raw_quote_data.len(),
            expected: SgxQuoteHeader::SIZE,
        });
    }

    // Parse the header
    let header =
        SgxQuoteHeader::from_bytes(&raw_quote_data).ok_or(EcheckError::QuoteDataTooShort {
            actual: raw_quote_data.len(),
            expected: SgxQuoteHeader::SIZE,
        })?;

    // Verify size makes sense
    let data_start = SgxQuoteHeader::SIZE;
    let data_end = data_start + header.size as usize;

    if data_end > raw_quote_data.len() {
        return Err(EcheckError::QuoteDataTooShort {
            actual: raw_quote_data.len() - data_start,
            expected: header.size as usize,
        });
    }

    // Extract the actual quote data (after the header)
    let actual_quote_data = &raw_quote_data[data_start..data_end];

    // Parse the quote
    Quote::from_bytes(actual_quote_data)
}

/// Verify report data matches certificate public key hash
pub(crate) fn verify_report_data(cert_der: &[u8], quote: &Quote) -> Result<()> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| {
        EcheckError::X509ParseError(format!("Failed to parse certificate: {:?}", e))
    })?;

    // Get the public key in DER format
    let pub_key_der = cert.public_key().raw;

    // Compute SHA-256 hash of the public key
    let pub_key_hash = sha256(pub_key_der);

    // Check if the first 32 bytes of report data match the public key hash
    let report_data_hash: [u8; 32] = quote.report_body.report_data[0..32].try_into().unwrap();

    if !constant_time_compare_32(&report_data_hash, &pub_key_hash) {
        return Err(EcheckError::ReportDataMismatch {
            expected: pub_key_hash,
            actual: report_data_hash,
        });
    }

    // Verify the remaining bytes (32-63) are zero (padding)
    for (i, &value) in quote.report_body.report_data.iter().enumerate().skip(32) {
        if value != 0 {
            return Err(EcheckError::NonZeroPadding { position: i, value });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quote_fixed_size() {
        // version(2) + sign_type(2) + epid_group_id(4) + qe_svn(2) + pce_svn(2) +
        // xeid(4) + basename(32) + report_body(384) + signature_len(4) = 436
        assert_eq!(QUOTE_FIXED_SIZE, 436);
    }

    #[test]
    fn test_quote_hash_size() {
        // Everything up to but not including signature_len
        assert_eq!(QUOTE_HASH_SIZE, 432);
    }
}
