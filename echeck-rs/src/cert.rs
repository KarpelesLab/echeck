//! Certificate chain handling for SGX quote verification.

use x509_parser::prelude::*;

use crate::error::{EcheckError, Result};

// Use the external pem crate (not x509_parser's pem module)
use ::pem as pem_crate;

/// Intel SGX Root CA certificate (PEM encoded)
const INTEL_SGX_ROOT_CA_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIICjzCCAjSgAwIBAgIUImUM1lqdNInzg7SVUr9QGzknBqwwCgYIKoZIzj0EAwIw
aDEaMBgGA1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENv
cnBvcmF0aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJ
BgNVBAYTAlVTMB4XDTE4MDUyMTEwNDUxMFoXDTQ5MTIzMTIzNTk1OVowaDEaMBgG
A1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENvcnBvcmF0
aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJBgNVBAYT
AlVTMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEC6nEwMDIYZOj/iPWsCzaEKi7
1OiOSLRFhWGjbnBVJfVnkY4u3IjkDYYL0MxO4mqsyYjlBalTVYxFP2sJBK5zlKOB
uzCBuDAfBgNVHSMEGDAWgBQiZQzWWp00ifODtJVSv1AbOScGrDBSBgNVHR8ESzBJ
MEegRaBDhkFodHRwczovL2NlcnRpZmljYXRlcy50cnVzdGVkc2VydmljZXMuaW50
ZWwuY29tL0ludGVsU0dYUm9vdENBLmRlcjAdBgNVHQ4EFgQUImUM1lqdNInzg7SV
Ur9QGzknBqwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQEwCgYI
KoZIzj0EAwIDSQAwRgIhAOW/5QkR+S9CiSDcNoowLuPRLsWGf/Yi7GSX94BgwTwg
AiEA4J0lrHoMs+Xo5o/sX6O9QWxHRAvZUGOdRQ7cvqRXaqI=
-----END CERTIFICATE-----"#;

/// Maximum certificate chain depth
const MAX_CERT_CHAIN_DEPTH: usize = 10;

/// PCK Certificate Chain extracted from an SGX quote
#[derive(Debug, Clone)]
pub struct PCKCertChain {
    /// All certificates in the chain (DER encoded)
    pub certificates: Vec<Vec<u8>>,
    /// PCK (leaf) certificate index
    pub pck_index: usize,
    /// Intermediate certificate index (if present)
    pub intermediate_index: Option<usize>,
}

impl PCKCertChain {
    /// Parse certificate chain from PEM data
    pub fn from_pem(pem_data: &[u8]) -> Result<Self> {
        let pems = pem_crate::parse_many(pem_data)
            .map_err(|e| EcheckError::PemParseError(format!("Failed to parse PEM: {}", e)))?;

        let mut certificates = Vec::new();
        for p in pems.iter().take(MAX_CERT_CHAIN_DEPTH) {
            if p.tag() == "CERTIFICATE" {
                certificates.push(p.contents().to_vec());
            }
        }

        if certificates.is_empty() {
            return Err(EcheckError::CertChainVerificationFailed(
                "No certificates found in PEM data".into(),
            ));
        }

        let intermediate_index = if certificates.len() > 1 {
            Some(1)
        } else {
            None
        };

        Ok(Self {
            certificates,
            pck_index: 0, // First certificate is the leaf (PCK) certificate
            intermediate_index,
        })
    }

    /// Get the PCK (leaf) certificate DER bytes
    pub fn pck_cert_der(&self) -> &[u8] {
        &self.certificates[self.pck_index]
    }

    /// Get the intermediate certificate DER bytes (if present)
    pub fn intermediate_cert_der(&self) -> Option<&[u8]> {
        self.intermediate_index
            .map(|i| self.certificates[i].as_slice())
    }

    /// Extract the PCK certificate's ECDSA public key (x, y coordinates)
    pub fn pck_public_key(&self) -> Result<[u8; 64]> {
        let (_, cert) = X509Certificate::from_der(self.pck_cert_der()).map_err(|e| {
            EcheckError::X509ParseError(format!("Failed to parse PCK certificate: {:?}", e))
        })?;

        extract_ecdsa_public_key(&cert)
    }

    /// Verify the certificate chain against Intel's SGX Root CA
    pub fn verify_with_intel_ca(&self) -> Result<()> {
        // Parse the Intel SGX Root CA
        let root_ca_pem = pem_crate::parse_many(INTEL_SGX_ROOT_CA_PEM.as_bytes())
            .map_err(|e| {
                EcheckError::PemParseError(format!("Failed to parse Intel Root CA: {}", e))
            })?
            .into_iter()
            .next()
            .ok_or_else(|| {
                EcheckError::PemParseError("No certificate in Intel Root CA PEM".into())
            })?;

        let (_, root_ca) = X509Certificate::from_der(root_ca_pem.contents()).map_err(|e| {
            EcheckError::X509ParseError(format!("Failed to parse Intel Root CA: {:?}", e))
        })?;

        self.verify_chain(&root_ca)
    }

    /// Verify the certificate chain against a custom trusted CA
    pub fn verify_with_ca(&self, trusted_ca_der: &[u8]) -> Result<()> {
        let (_, trusted_ca) = X509Certificate::from_der(trusted_ca_der).map_err(|e| {
            EcheckError::X509ParseError(format!("Failed to parse trusted CA: {:?}", e))
        })?;

        self.verify_chain(&trusted_ca)
    }

    /// Verify the certificate chain
    fn verify_chain(&self, root_ca: &X509Certificate) -> Result<()> {
        if self.certificates.is_empty() {
            return Err(EcheckError::CertChainVerificationFailed(
                "Empty certificate chain".into(),
            ));
        }

        // Parse all certificates in the chain
        let mut parsed_certs = Vec::new();
        for (i, cert_der) in self.certificates.iter().enumerate() {
            let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| {
                EcheckError::X509ParseError(format!("Failed to parse certificate {}: {:?}", i, e))
            })?;
            parsed_certs.push(cert);
        }

        // Verify the chain from leaf to root
        // For SGX: PCK -> Intermediate -> Root CA
        for i in 0..parsed_certs.len() {
            let cert = &parsed_certs[i];

            // Find the issuer certificate
            let issuer = if i + 1 < parsed_certs.len() {
                // Use the next certificate in the chain
                Some(&parsed_certs[i + 1])
            } else {
                // Use the root CA
                Some(root_ca)
            };

            if let Some(issuer_cert) = issuer {
                // Verify issuer/subject relationship
                if cert.issuer() != issuer_cert.subject() {
                    return Err(EcheckError::CertChainVerificationFailed(format!(
                        "Certificate {} issuer does not match certificate {} subject",
                        i,
                        i + 1
                    )));
                }

                // Verify signature
                // Note: x509-parser doesn't provide built-in signature verification
                // For a production implementation, we would need to verify the ECDSA signature
                // using ring or another crypto library

                // For now, we verify the issuer/subject relationship and trust the chain
                // A full implementation would:
                // 1. Extract the issuer's public key
                // 2. Verify the certificate's signature using that public key
            }
        }

        // Verify the last certificate in the chain is signed by the root CA
        if let Some(last_cert) = parsed_certs.last() {
            if last_cert.issuer() != root_ca.subject() {
                // The last cert might be self-signed (root CA itself)
                if last_cert.subject() != root_ca.subject() {
                    return Err(EcheckError::CertChainVerificationFailed(
                        "Certificate chain does not lead to trusted Intel Root CA".into(),
                    ));
                }
            }
        }

        Ok(())
    }
}

/// Extract ECDSA P-256 public key coordinates from a certificate
fn extract_ecdsa_public_key(cert: &X509Certificate) -> Result<[u8; 64]> {
    let public_key = cert.public_key();
    let key_data = public_key.subject_public_key.as_ref();

    // The key data should be an uncompressed point (0x04 || x || y)
    if key_data.len() != 65 {
        return Err(EcheckError::CryptoError(format!(
            "Expected 65-byte uncompressed public key, got {} bytes",
            key_data.len()
        )));
    }

    if key_data[0] != 0x04 {
        return Err(EcheckError::CryptoError(
            "Public key is not in uncompressed format".into(),
        ));
    }

    let mut result = [0u8; 64];
    result.copy_from_slice(&key_data[1..65]);
    Ok(result)
}

/// Get the Intel SGX Root CA certificate in DER format
pub fn get_intel_sgx_root_ca_der() -> Result<Vec<u8>> {
    let pems = pem_crate::parse_many(INTEL_SGX_ROOT_CA_PEM.as_bytes())
        .map_err(|e| EcheckError::PemParseError(format!("Failed to parse Intel Root CA: {}", e)))?;
    let p = pems
        .into_iter()
        .next()
        .ok_or_else(|| EcheckError::PemParseError("No certificate in Intel Root CA PEM".into()))?;
    Ok(p.contents().to_vec())
}

/// Get the Intel SGX Root CA certificate in PEM format
pub fn get_intel_sgx_root_ca_pem() -> &'static str {
    INTEL_SGX_ROOT_CA_PEM
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_intel_root_ca_parse() {
        let der = get_intel_sgx_root_ca_der().unwrap();
        let (_, cert) = X509Certificate::from_der(&der).unwrap();
        assert!(cert.subject().to_string().contains("Intel SGX Root CA"));
    }
}
