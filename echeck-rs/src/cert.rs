//! Certificate chain handling for SGX quote verification.

use x509_parser::oid_registry::{
    OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_SIG_ECDSA_WITH_SHA256,
};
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

/// PCK certificate chain extracted from an SGX quote.
///
/// The first certificate is the PCK (leaf) certificate, followed by the
/// intermediate CA(s) and, usually, a copy of the Intel SGX Root CA.
#[derive(Debug, Clone)]
pub struct PckCertChain {
    certificates: Vec<Vec<u8>>,
}

impl PckCertChain {
    /// Parse a certificate chain from concatenated PEM certificates.
    ///
    /// At most 10 PEM blocks are read; blocks that are not `CERTIFICATE`s are ignored.
    pub fn from_pem(pem_data: &[u8]) -> Result<Self> {
        let pems = pem_crate::parse_many(pem_data)
            .map_err(|e| EcheckError::PemParseError(format!("Failed to parse PEM: {}", e)))?;

        let certificates: Vec<Vec<u8>> = pems
            .iter()
            .take(MAX_CERT_CHAIN_DEPTH)
            .filter(|p| p.tag() == "CERTIFICATE")
            .map(|p| p.contents().to_vec())
            .collect();

        if certificates.is_empty() {
            return Err(EcheckError::CertChainVerificationFailed(
                "No certificates found in PEM data".into(),
            ));
        }

        Ok(Self { certificates })
    }

    /// All certificates in the chain (DER encoded), leaf first.
    pub fn certificates(&self) -> &[Vec<u8>] {
        &self.certificates
    }

    /// The PCK (leaf) certificate, DER encoded.
    pub fn pck_cert_der(&self) -> &[u8] {
        &self.certificates[0]
    }

    /// The first intermediate certificate (DER encoded), if present.
    pub fn intermediate_cert_der(&self) -> Option<&[u8]> {
        self.certificates.get(1).map(Vec::as_slice)
    }

    /// Extract the PCK certificate's ECDSA P-256 public key as `x || y` (64 bytes).
    pub fn pck_public_key(&self) -> Result<[u8; 64]> {
        let (_, cert) = X509Certificate::from_der(self.pck_cert_der()).map_err(|e| {
            EcheckError::X509ParseError(format!("Failed to parse PCK certificate: {:?}", e))
        })?;

        extract_ecdsa_public_key(&cert)
    }

    /// Verify the chain against the embedded Intel SGX Root CA, using the current system time.
    ///
    /// Not available on `wasm32-unknown-unknown`, which has no system clock;
    /// use [`verify_with_intel_ca_at`](Self::verify_with_intel_ca_at) there.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn verify_with_intel_ca(&self) -> Result<()> {
        self.verify_with_intel_ca_at(crate::unix_time_now()?)
    }

    /// Verify the chain against the embedded Intel SGX Root CA at the given time
    /// (seconds since the Unix epoch).
    pub fn verify_with_intel_ca_at(&self, unix_time: i64) -> Result<()> {
        self.verify_with_ca_at(&get_intel_sgx_root_ca_der()?, unix_time)
    }

    /// Verify the chain against a custom trusted root CA (DER encoded) at the given
    /// time (seconds since the Unix epoch).
    ///
    /// Every certificate must be signed (ECDSA P-256 with SHA-256) by the next one,
    /// the last by `trusted_ca_der`; every issuer must be a CA allowed to sign
    /// certificates within its path length constraint; and every certificate,
    /// including the root, must be valid at `unix_time`.
    pub fn verify_with_ca_at(&self, trusted_ca_der: &[u8], unix_time: i64) -> Result<()> {
        let fail = |msg: String| EcheckError::CertChainVerificationFailed(msg);

        let time = ASN1Time::from_timestamp(unix_time)
            .map_err(|_| fail(format!("Invalid verification time: {}", unix_time)))?;

        let (_, root) = X509Certificate::from_der(trusted_ca_der).map_err(|e| {
            EcheckError::X509ParseError(format!("Failed to parse trusted CA: {:?}", e))
        })?;

        // The quote usually carries a copy of the root; the trusted copy is used instead.
        let mut ders: &[Vec<u8>] = &self.certificates;
        if ders.len() > 1 && ders[ders.len() - 1].as_slice() == trusted_ca_der {
            ders = &ders[..ders.len() - 1];
        }

        let mut chain = Vec::with_capacity(ders.len() + 1);
        for (i, der) in ders.iter().enumerate() {
            let (_, cert) = X509Certificate::from_der(der).map_err(|e| {
                EcheckError::X509ParseError(format!("Failed to parse certificate {}: {:?}", i, e))
            })?;
            chain.push(cert);
        }
        chain.push(root);

        for (i, cert) in chain.iter().enumerate() {
            if !cert.validity().is_valid_at(time) {
                return Err(fail(format!(
                    "Certificate {} ({}) is not valid at the verification time",
                    i,
                    cert.subject()
                )));
            }
        }

        for i in 0..chain.len() - 1 {
            let (cert, issuer) = (&chain[i], &chain[i + 1]);

            if cert.issuer() != issuer.subject() {
                return Err(fail(format!(
                    "Certificate {} issuer does not match certificate {} subject",
                    i,
                    i + 1
                )));
            }

            check_issuer_is_ca(issuer, i).map_err(fail)?;
            verify_cert_signature(cert, issuer)
                .map_err(|e| fail(format!("Certificate {} signature is invalid: {}", i, e)))?;
        }

        Ok(())
    }
}

/// Check that `issuer` may sign certificates, with `ca_below` CA certificates
/// between it and the leaf (excluding the leaf itself).
fn check_issuer_is_ca(
    issuer: &X509Certificate,
    ca_below: usize,
) -> std::result::Result<(), String> {
    let bc = issuer
        .basic_constraints()
        .map_err(|e| format!("Invalid basic constraints in {}: {:?}", issuer.subject(), e))?
        .map(|ext| ext.value);
    match bc {
        Some(bc) if bc.ca => {
            if let Some(max) = bc.path_len_constraint {
                if ca_below > max as usize {
                    return Err(format!(
                        "Path length constraint of {} exceeded",
                        issuer.subject()
                    ));
                }
            }
        }
        _ => return Err(format!("Issuer {} is not a CA", issuer.subject())),
    }

    let ku = issuer
        .key_usage()
        .map_err(|e| format!("Invalid key usage in {}: {:?}", issuer.subject(), e))?;
    if let Some(ku) = ku {
        if !ku.value.key_cert_sign() {
            return Err(format!(
                "Issuer {} may not sign certificates",
                issuer.subject()
            ));
        }
    }
    Ok(())
}

/// Verify `cert`'s ECDSA P-256 / SHA-256 signature with `issuer`'s public key.
fn verify_cert_signature(
    cert: &X509Certificate,
    issuer: &X509Certificate,
) -> std::result::Result<(), String> {
    if cert.signature_algorithm.algorithm != OID_SIG_ECDSA_WITH_SHA256 {
        return Err(format!(
            "unsupported signature algorithm {}",
            cert.signature_algorithm.algorithm
        ));
    }
    let issuer_key = extract_ecdsa_public_key(issuer).map_err(|e| e.to_string())?;
    crate::crypto::verify_ecdsa_p256_der(
        &issuer_key,
        cert.tbs_certificate.as_ref(),
        &cert.signature_value.data,
    )
    .map_err(|e| e.to_string())
}

/// Extract ECDSA P-256 public key coordinates from a certificate
fn extract_ecdsa_public_key(cert: &X509Certificate) -> Result<[u8; 64]> {
    let public_key = cert.public_key();
    let curve = public_key
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok());
    if public_key.algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY || curve != Some(OID_EC_P256) {
        return Err(EcheckError::CryptoError(
            "Public key is not an ECDSA P-256 key".into(),
        ));
    }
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
