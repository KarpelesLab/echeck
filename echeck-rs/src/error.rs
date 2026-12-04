//! Error types for the echeck library.

use thiserror::Error;

use crate::types::TeeType;

/// The error type for all echeck operations.
///
/// New variants may be added in minor releases.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum EcheckError {
    /// Certificate is empty or invalid
    #[error("certificate is empty or invalid")]
    InvalidCertificate,

    /// SGX quote extension not found in certificate
    #[error("SGX quote extension not found in certificate (OID: {0})")]
    QuoteExtensionNotFound(String),

    /// Quote data is too short
    #[error("quote data too short: {actual} bytes, need at least {expected}")]
    QuoteDataTooShort {
        /// Number of bytes available
        actual: usize,
        /// Number of bytes required
        expected: usize,
    },

    /// The quote does not match the DCAP quote format
    #[error("malformed quote: {0}")]
    MalformedQuote(String),

    /// Unsupported quote version
    #[error("unsupported quote version: {0} (supported: 3, 4, 5)")]
    UnsupportedQuoteVersion(u16),

    /// Unsupported attestation key type
    #[error("unsupported attestation key type: {0} (only 2, ECDSA P-256, is supported)")]
    UnsupportedAttestationKeyType(u16),

    /// Unsupported TEE type in a v4/v5 quote header
    #[error("unsupported TEE type: 0x{0:08x}")]
    UnsupportedTeeType(u32),

    /// Unsupported body type in a v5 quote
    #[error("unsupported quote body type: {0}")]
    UnsupportedBodyType(u16),

    /// The operation needs a quote from another TEE (e.g. MRENCLAVE on a TDX quote)
    #[error("{actual} quote where a {expected} quote is required")]
    WrongTeeType {
        /// TEE type the operation applies to
        expected: TeeType,
        /// TEE type of the quote
        actual: TeeType,
    },

    /// Report data does not match certificate public key hash
    #[error("report data does not match certificate public key hash")]
    ReportDataMismatch {
        /// SHA-256 hash of the certificate's public key
        expected: [u8; 32],
        /// First 32 bytes of the quote's report data
        actual: [u8; 32],
    },

    /// Non-zero padding in report data
    #[error("non-zero padding found in report data at position {position}: 0x{value:02x}")]
    NonZeroPadding {
        /// Byte offset within the 64-byte report data
        position: usize,
        /// The offending byte value
        value: u8,
    },

    /// ECDSA signature verification failed
    #[error("ECDSA signature verification failed: {0}")]
    SignatureVerificationFailed(String),

    /// Certificate chain verification failed
    #[error("certificate chain verification failed: {0}")]
    CertChainVerificationFailed(String),

    /// Attestation key verification failed
    #[error("attestation key verification failed: {0}")]
    AttestationKeyVerificationFailed(String),

    /// MRENCLAVE mismatch
    #[error("MRENCLAVE mismatch")]
    MrEnclaveMismatch {
        /// Expected MRENCLAVE
        expected: [u8; 32],
        /// MRENCLAVE found in the quote
        actual: [u8; 32],
    },

    /// MRSIGNER mismatch
    #[error("MRSIGNER mismatch")]
    MrSignerMismatch {
        /// Expected MRSIGNER
        expected: [u8; 32],
        /// MRSIGNER found in the quote
        actual: [u8; 32],
    },

    /// MRTD mismatch
    #[error("MRTD mismatch")]
    MrTdMismatch {
        /// Expected MRTD
        expected: [u8; 48],
        /// MRTD found in the quote
        actual: [u8; 48],
    },

    /// PEM parsing failed
    #[error("PEM parsing failed: {0}")]
    PemParseError(String),

    /// X.509 parsing failed
    #[error("X.509 parsing failed: {0}")]
    X509ParseError(String),

    /// Crypto error
    #[error("crypto error: {0}")]
    CryptoError(String),

    /// IO error
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
}

/// Result type alias for echeck operations.
pub type Result<T> = std::result::Result<T, EcheckError>;
