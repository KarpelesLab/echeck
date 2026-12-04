//! DCAP quote parsing and verification (versions 3, 4 and 5; SGX and TDX).
//!
//! Layout reference: `docs/QUOTE_FORMATS.md` in the echeck repository.

use x509_parser::prelude::*;

use crate::cert::PckCertChain;
use crate::crypto::{constant_time_compare_32, sha256, sha256_multi, verify_ecdsa_p256};
use crate::error::{EcheckError, Result};
use crate::types::{
    BodyType, DetailedQuoteInfo, QeCertData, QuoteBody, QuoteInfo, Reader, SgxQuoteHeader,
    SgxReportBody, TdReport, TeeType, SGX_QUOTE_OID,
};

// Use the external pem crate (not x509_parser's pem module)
use ::pem as pem_crate;

/// Size of the quote header
const HEADER_SIZE: usize = 48;

/// Attestation key type for ECDSA-256 with P-256
const ATTESTATION_KEY_TYPE_ECDSA_P256: u16 = 2;

/// Certification data type "QE report certification data" (v4/v5 signature data)
const CERT_TYPE_QE_REPORT: u16 = 6;

/// A parsed DCAP quote (version 3, 4 or 5; SGX or TDX; ECDSA P-256 attestation key).
///
/// Parsing checks the structure only; use [`Quote::verify_at`] (or
/// [`verify_quote_at`](crate::verify_quote_at) for a quote from a certificate)
/// to check its signatures.
#[derive(Debug, Clone)]
pub struct Quote {
    raw_data: Vec<u8>,
    version: u16,
    attestation_key_type: u16,
    tee_type: TeeType,
    body_type: BodyType,
    qe_svn: u16,
    pce_svn: u16,
    qe_vendor_id: [u8; 16],
    user_data: [u8; 20],
    body: QuoteBody,
    /// Length of the signed region (header and body, up to the signature data length)
    signed_len: usize,
    signature_data: Vec<u8>,
    signature: [u8; 64],
    attestation_key: [u8; 64],
    qe_cert_data: QeCertData,
}

fn malformed(msg: String) -> EcheckError {
    EcheckError::MalformedQuote(msg)
}

impl Quote {
    /// Parse a quote from its binary encoding.
    ///
    /// Bytes after the signature data are ignored (some TDX quotes are padded).
    ///
    /// # Errors
    /// [`EcheckError::UnsupportedQuoteVersion`] for versions other than 3, 4 and 5,
    /// [`EcheckError::UnsupportedAttestationKeyType`] for keys other than ECDSA
    /// P-256, [`EcheckError::UnsupportedTeeType`] / [`EcheckError::UnsupportedBodyType`]
    /// for unknown TEE or body types, and [`EcheckError::MalformedQuote`] for
    /// anything else that does not match the format.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        let version = r.u16("quote version").map_err(malformed)?;
        if !(3..=5).contains(&version) {
            return Err(EcheckError::UnsupportedQuoteVersion(version));
        }
        let attestation_key_type = r.u16("attestation key type").map_err(malformed)?;
        if attestation_key_type != ATTESTATION_KEY_TYPE_ECDSA_P256 {
            return Err(EcheckError::UnsupportedAttestationKeyType(
                attestation_key_type,
            ));
        }
        let tee_code = r.u32("TEE type").map_err(malformed)?;
        let qe_svn = r.u16("QE SVN").map_err(malformed)?;
        let pce_svn = r.u16("PCE SVN").map_err(malformed)?;
        let qe_vendor_id = r.array::<16>("QE vendor ID").map_err(malformed)?;
        let user_data = r.array::<20>("user data").map_err(malformed)?;

        // Version 3 is SGX only; its TEE type field is reserved
        let tee_type = if version == 3 {
            TeeType::Sgx
        } else {
            TeeType::from_code(tee_code).ok_or(EcheckError::UnsupportedTeeType(tee_code))?
        };

        let body_type = match version {
            3 => BodyType::SgxEnclaveReport,
            4 => match tee_type {
                TeeType::Sgx => BodyType::SgxEnclaveReport,
                TeeType::Tdx => BodyType::TdReport10,
            },
            _ => {
                let code = r.u16("body type").map_err(malformed)?;
                let size = r.u32("body size").map_err(malformed)?;
                let body_type =
                    BodyType::from_code(code).ok_or(EcheckError::UnsupportedBodyType(code))?;
                if size as usize != body_type.size() {
                    return Err(malformed(format!(
                        "body type {} has size {}, expected {}",
                        code,
                        size,
                        body_type.size()
                    )));
                }
                if body_type.tee_type() != tee_type {
                    return Err(malformed(format!(
                        "body type {} does not match TEE type {}",
                        code, tee_type
                    )));
                }
                body_type
            }
        };

        let body_bytes = r.take(body_type.size(), "quote body").map_err(malformed)?;
        let body = match body_type {
            BodyType::SgxEnclaveReport => {
                QuoteBody::Sgx(SgxReportBody::from_bytes(body_bytes).unwrap())
            }
            _ => QuoteBody::Td(TdReport::parse(body_bytes, body_type)),
        };
        let signed_len = HEADER_SIZE + if version == 5 { 6 } else { 0 } + body_type.size();

        let sig_len = r.u32("signature data length").map_err(malformed)? as usize;
        let signature_data = r
            .take(sig_len, "signature data")
            .map_err(malformed)?
            .to_vec();

        let mut s = Reader::new(&signature_data);
        let signature = s.array::<64>("quote signature").map_err(malformed)?;
        let attestation_key = s.array::<64>("attestation key").map_err(malformed)?;
        let qe_block = if version == 3 {
            s.take(signature_data.len() - 128, "QE certification data")
                .map_err(malformed)?
        } else {
            let cert_type = s.u16("certification data type").map_err(malformed)?;
            if cert_type != CERT_TYPE_QE_REPORT {
                return Err(malformed(format!(
                    "unsupported certification data type {} (expected {})",
                    cert_type, CERT_TYPE_QE_REPORT
                )));
            }
            let len = s.u32("certification data size").map_err(malformed)? as usize;
            s.take(len, "QE report certification data")
                .map_err(malformed)?
        };
        let qe_cert_data = QeCertData::parse(qe_block).map_err(malformed)?;

        Ok(Self {
            raw_data: data.to_vec(),
            version,
            attestation_key_type,
            tee_type,
            body_type,
            qe_svn,
            pce_svn,
            qe_vendor_id,
            user_data,
            body,
            signed_len,
            signature_data,
            signature,
            attestation_key,
            qe_cert_data,
        })
    }

    /// The quote as given to [`Quote::from_bytes`], including any trailing bytes.
    pub fn raw_data(&self) -> &[u8] {
        &self.raw_data
    }

    /// Quote version (3, 4 or 5).
    pub fn version(&self) -> u16 {
        self.version
    }

    /// Attestation key type (always 2, ECDSA P-256).
    pub fn attestation_key_type(&self) -> u16 {
        self.attestation_key_type
    }

    /// TEE that produced the quote.
    pub fn tee_type(&self) -> TeeType {
        self.tee_type
    }

    /// Kind of report in the quote body.
    pub fn body_type(&self) -> BodyType {
        self.body_type
    }

    /// Quoting enclave security version number.
    pub fn qe_svn(&self) -> u16 {
        self.qe_svn
    }

    /// Provisioning certification enclave security version number.
    pub fn pce_svn(&self) -> u16 {
        self.pce_svn
    }

    /// Quoting enclave vendor ID.
    pub fn qe_vendor_id(&self) -> &[u8; 16] {
        &self.qe_vendor_id
    }

    /// User data from the quote header (set by the quoting enclave).
    pub fn user_data(&self) -> &[u8; 20] {
        &self.user_data
    }

    /// Decoded quote body.
    pub fn body(&self) -> &QuoteBody {
        &self.body
    }

    /// The SGX enclave report, for SGX quotes.
    pub fn sgx_report(&self) -> Option<&SgxReportBody> {
        match &self.body {
            QuoteBody::Sgx(r) => Some(r),
            QuoteBody::Td(_) => None,
        }
    }

    /// The TD report, for TDX quotes.
    pub fn td_report(&self) -> Option<&TdReport> {
        match &self.body {
            QuoteBody::Td(r) => Some(r),
            QuoteBody::Sgx(_) => None,
        }
    }

    /// Report data of the enclave or TD (64 bytes).
    pub fn report_data(&self) -> &[u8; 64] {
        match &self.body {
            QuoteBody::Sgx(r) => &r.report_data,
            QuoteBody::Td(r) => &r.report_data,
        }
    }

    /// Signature data (quote signature, attestation key, QE certification data).
    pub fn signature_data(&self) -> &[u8] {
        &self.signature_data
    }

    /// Measurements as hex strings.
    pub fn get_info(&self) -> QuoteInfo {
        QuoteInfo::new(&self.body)
    }

    /// Header information.
    pub fn get_detailed_info(&self) -> DetailedQuoteInfo {
        DetailedQuoteInfo {
            version: self.version,
            attestation_key_type: self.attestation_key_type,
            tee_type: self.tee_type,
            body_type: self.body_type.code(),
            qe_svn: self.qe_svn,
            pce_svn: self.pce_svn,
            raw_data_size: self.raw_data.len(),
        }
    }

    /// Verify the quote at the current system time: see [`Quote::verify_at`].
    ///
    /// Not available on `wasm32-unknown-unknown`, which has no system clock.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn verify(&self) -> Result<()> {
        self.verify_at(crate::unix_time_now()?)
    }

    /// Verify the quote at the given time (seconds since the Unix epoch).
    ///
    /// Checks the quote signature, the PCK certificate chain up to the Intel SGX
    /// Root CA, and the certification of the attestation key by the PCK
    /// certificate. It does not check what the report data contains: for a quote
    /// from a certificate, use [`verify_quote_at`](crate::verify_quote_at), which
    /// also binds the report data to the certificate's key.
    pub fn verify_at(&self, unix_time: i64) -> Result<()> {
        self.verify_ecdsa_signature()?;
        let pck_chain = self.extract_pck_cert_chain()?;
        pck_chain.verify_with_intel_ca_at(unix_time)?;
        self.verify_attestation_key_certification(&pck_chain.pck_public_key()?)
    }

    /// Verify the quote's ECDSA signature with its attestation key.
    pub fn verify_ecdsa_signature(&self) -> Result<()> {
        verify_ecdsa_p256(
            &self.attestation_key,
            &self.raw_data[..self.signed_len],
            &self.signature,
        )
    }

    /// Check MRENCLAVE and/or MRSIGNER of an SGX quote (constant-time).
    ///
    /// `None` skips that check. Returns [`EcheckError::WrongTeeType`] for a TDX quote.
    pub fn verify_measurements(
        &self,
        expected_mr_enclave: Option<&[u8; 32]>,
        expected_mr_signer: Option<&[u8; 32]>,
    ) -> Result<()> {
        let report = self.sgx_report().ok_or(EcheckError::WrongTeeType {
            expected: TeeType::Sgx,
            actual: self.tee_type,
        })?;

        if let Some(expected) = expected_mr_enclave {
            if !constant_time_compare_32(&report.mr_enclave, expected) {
                return Err(EcheckError::MrEnclaveMismatch {
                    expected: *expected,
                    actual: report.mr_enclave,
                });
            }
        }

        if let Some(expected) = expected_mr_signer {
            if !constant_time_compare_32(&report.mr_signer, expected) {
                return Err(EcheckError::MrSignerMismatch {
                    expected: *expected,
                    actual: report.mr_signer,
                });
            }
        }

        Ok(())
    }

    /// Check MRTD of a TDX quote (constant-time).
    ///
    /// Returns [`EcheckError::WrongTeeType`] for an SGX quote.
    pub fn verify_td_measurements(&self, expected_mr_td: &[u8; 48]) -> Result<()> {
        let report = self.td_report().ok_or(EcheckError::WrongTeeType {
            expected: TeeType::Tdx,
            actual: self.tee_type,
        })?;
        if !crate::crypto::constant_time_compare(&report.mr_td, expected_mr_td) {
            return Err(EcheckError::MrTdMismatch {
                expected: *expected_mr_td,
                actual: report.mr_td,
            });
        }
        Ok(())
    }

    /// Extract the PCK certificate chain from the QE certification data.
    pub fn extract_pck_cert_chain(&self) -> Result<PckCertChain> {
        PckCertChain::from_pem(&self.qe_cert_data.pck_chain_pem)
    }

    /// Verify the QE report signature with the PCK certificate's public key (`x || y`).
    ///
    /// This proves the QE report was generated by Intel hardware certified by Intel.
    pub fn verify_qe_report_signature(&self, pck_public_key: &[u8; 64]) -> Result<()> {
        verify_ecdsa_p256(
            pck_public_key,
            &self.qe_cert_data.qe_report,
            &self.qe_cert_data.qe_report_sig,
        )
        .map_err(|_| {
            EcheckError::AttestationKeyVerificationFailed(
                "QE report signature verification failed - attestation key is NOT certified by Intel"
                    .into(),
            )
        })
    }

    /// Verify that the QE report binds the attestation key.
    ///
    /// The QE report's report data must be
    /// `SHA-256(attestation key || QE authentication data)` followed by 32 zero bytes.
    pub fn verify_qe_report_data(&self) -> Result<()> {
        let qe_report_data = &self.qe_cert_data.qe_report[320..384];
        let expected_hash = sha256_multi(&[&self.attestation_key, &self.qe_cert_data.auth_data]);

        if !constant_time_compare_32(qe_report_data[..32].try_into().unwrap(), &expected_hash)
            || qe_report_data[32..].iter().any(|&b| b != 0)
        {
            return Err(EcheckError::AttestationKeyVerificationFailed(
                "QE report data does not match the hash of the attestation key".into(),
            ));
        }

        Ok(())
    }

    /// Verify the certification of the attestation key by the PCK certificate:
    /// [`verify_qe_report_signature`](Self::verify_qe_report_signature), then
    /// [`verify_qe_report_data`](Self::verify_qe_report_data).
    pub fn verify_attestation_key_certification(&self, pck_public_key: &[u8; 64]) -> Result<()> {
        self.verify_qe_report_signature(pck_public_key)?;
        self.verify_qe_report_data()
    }
}

/// Extract the quote from an X.509 certificate (DER encoded).
pub fn extract_quote_from_der(cert_der: &[u8]) -> Result<Quote> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| {
        EcheckError::X509ParseError(format!("Failed to parse certificate: {:?}", e))
    })?;

    extract_quote_from_x509(&cert)
}

/// Extract the quote from an X.509 certificate (PEM encoded).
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

/// Extract the quote from a parsed X.509 certificate
fn extract_quote_from_x509(cert: &X509Certificate) -> Result<Quote> {
    let quote_data = cert
        .extensions()
        .iter()
        .find(|ext| ext.oid.to_string() == SGX_QUOTE_OID)
        .map(|ext| ext.value)
        .ok_or_else(|| EcheckError::QuoteExtensionNotFound(SGX_QUOTE_OID.to_string()))?;

    // The quote extension data may be wrapped in an ASN.1 OCTET STRING
    let raw_quote_data = match der_parser::parse_der(quote_data) {
        Ok((_, obj)) => obj.as_slice().unwrap_or(quote_data),
        Err(_) => quote_data,
    };

    let header =
        SgxQuoteHeader::from_bytes(raw_quote_data).ok_or(EcheckError::QuoteDataTooShort {
            actual: raw_quote_data.len(),
            expected: SgxQuoteHeader::SIZE,
        })?;

    let available = raw_quote_data.len() - SgxQuoteHeader::SIZE;
    if header.size as usize > available {
        return Err(EcheckError::QuoteDataTooShort {
            actual: available,
            expected: header.size as usize,
        });
    }

    Quote::from_bytes(
        &raw_quote_data[SgxQuoteHeader::SIZE..SgxQuoteHeader::SIZE + header.size as usize],
    )
}

/// Verify that the quote's report data is the SHA-256 hash of the certificate's
/// public key followed by 32 zero bytes.
pub(crate) fn verify_report_data(cert_der: &[u8], quote: &Quote) -> Result<()> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| {
        EcheckError::X509ParseError(format!("Failed to parse certificate: {:?}", e))
    })?;

    let pub_key_hash = sha256(cert.public_key().raw);
    let report_data = quote.report_data();
    let report_data_hash: [u8; 32] = report_data[0..32].try_into().unwrap();

    if !constant_time_compare_32(&report_data_hash, &pub_key_hash) {
        return Err(EcheckError::ReportDataMismatch {
            expected: pub_key_hash,
            actual: report_data_hash,
        });
    }

    for (i, &value) in report_data.iter().enumerate().skip(32) {
        if value != 0 {
            return Err(EcheckError::NonZeroPadding { position: i, value });
        }
    }

    Ok(())
}
