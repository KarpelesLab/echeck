//! Error types for the echeck library.

use thiserror::Error;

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

    /// Invalid quote format
    #[error("invalid quote format: version {version}, size {size}")]
    InvalidQuoteFormat {
        /// Quote version
        version: u16,
        /// Quote size in bytes
        size: usize,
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
