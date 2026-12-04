//! Error types for the echeck library.

use thiserror::Error;

/// The main error type for the echeck library.
#[derive(Error, Debug)]
pub enum EcheckError {
    /// Certificate is empty or invalid
    #[error("certificate is empty or invalid")]
    InvalidCertificate,

    /// SGX quote extension not found in certificate
    #[error("SGX quote extension not found in certificate (OID: {0})")]
    QuoteExtensionNotFound(String),

    /// Quote data is too short
    #[error("quote data too short: {actual} bytes, need at least {expected}")]
    QuoteDataTooShort { actual: usize, expected: usize },

    /// Invalid quote format
    #[error("invalid quote format: version {version}, size {size}")]
    InvalidQuoteFormat { version: u16, size: usize },

    /// Report data does not match certificate public key hash
    #[error("report data does not match certificate public key hash")]
    ReportDataMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },

    /// Non-zero padding in report data
    #[error("non-zero padding found in report data at position {position}: 0x{value:02x}")]
    NonZeroPadding { position: usize, value: u8 },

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
    MREnclaveMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },

    /// MRSIGNER mismatch
    #[error("MRSIGNER mismatch")]
    MRSignerMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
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

    /// Invalid auth data
    #[error("invalid auth data: {0}")]
    InvalidAuthData(String),

    /// IO error
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    /// Unsupported quote version
    #[error("unsupported quote version: {0} (only version 3 ECDSA quotes are supported)")]
    UnsupportedQuoteVersion(u16),
}

/// Result type alias for echeck operations.
pub type Result<T> = std::result::Result<T, EcheckError>;
