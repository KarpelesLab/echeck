//! SGX data structures and types.

use serde::{Deserialize, Serialize};

/// OID for SGX quote extension in X.509 certificates
pub const SGX_QUOTE_OID: &str = "1.3.6.1.4.1.311.105.1";

/// SGX Quote Header (16 bytes) - prepended to quote data in certificates
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct SGXQuoteHeader {
    /// Version of the header structure
    pub version: u32,
    /// Type of quote or data that follows
    pub type_: u32,
    /// Size of the data after this header
    pub size: u32,
    /// Reserved field
    pub reserved: u32,
}

impl SGXQuoteHeader {
    /// Size of the header in bytes
    pub const SIZE: usize = 16;

    /// Parse header from bytes
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            version: u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
            type_: u32::from_le_bytes([data[4], data[5], data[6], data[7]]),
            size: u32::from_le_bytes([data[8], data[9], data[10], data[11]]),
            reserved: u32::from_le_bytes([data[12], data[13], data[14], data[15]]),
        })
    }
}

/// SGX Report Body (384 bytes) - contains enclave measurements
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct SGXReportBody {
    /// Security Version of the CPU (16 bytes)
    pub cpu_svn: [u8; 16],
    /// Which fields defined in SSA.MISC (4 bytes)
    pub misc_select: u32,
    /// Reserved field 1 (12 bytes)
    pub reserved1: [u8; 12],
    /// ISV assigned Extended Product ID (16 bytes)
    pub isv_ext_prod_id: [u8; 16],
    /// Any special capabilities the enclave possesses (16 bytes)
    pub attributes: [u8; 16],
    /// ENCLAVE measurement (32 bytes)
    pub mr_enclave: [u8; 32],
    /// Reserved field 2 (32 bytes)
    pub reserved2: [u8; 32],
    /// SIGNER measurement (32 bytes)
    pub mr_signer: [u8; 32],
    /// Reserved field 3 (32 bytes)
    pub reserved3: [u8; 32],
    /// CONFIGID (64 bytes)
    pub config_id: [u8; 64],
    /// Product ID of the Enclave (2 bytes)
    pub isv_prod_id: u16,
    /// Security Version of the Enclave (2 bytes)
    pub isv_svn: u16,
    /// CONFIGSVN (2 bytes)
    pub config_svn: u16,
    /// Reserved field 4 (42 bytes)
    pub reserved4: [u8; 42],
    /// ISV assigned Family ID (16 bytes)
    pub isv_family_id: [u8; 16],
    /// Data provided by the user (64 bytes)
    pub report_data: [u8; 64],
}

impl SGXReportBody {
    /// Size of the report body in bytes
    pub const SIZE: usize = 384;

    /// Parse report body from bytes
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < Self::SIZE {
            return None;
        }

        let mut offset = 0;

        let mut cpu_svn = [0u8; 16];
        cpu_svn.copy_from_slice(&data[offset..offset + 16]);
        offset += 16;

        let misc_select = u32::from_le_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
        offset += 4;

        let mut reserved1 = [0u8; 12];
        reserved1.copy_from_slice(&data[offset..offset + 12]);
        offset += 12;

        let mut isv_ext_prod_id = [0u8; 16];
        isv_ext_prod_id.copy_from_slice(&data[offset..offset + 16]);
        offset += 16;

        let mut attributes = [0u8; 16];
        attributes.copy_from_slice(&data[offset..offset + 16]);
        offset += 16;

        let mut mr_enclave = [0u8; 32];
        mr_enclave.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;

        let mut reserved2 = [0u8; 32];
        reserved2.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;

        let mut mr_signer = [0u8; 32];
        mr_signer.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;

        let mut reserved3 = [0u8; 32];
        reserved3.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;

        let mut config_id = [0u8; 64];
        config_id.copy_from_slice(&data[offset..offset + 64]);
        offset += 64;

        let isv_prod_id = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;

        let isv_svn = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;

        let config_svn = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;

        let mut reserved4 = [0u8; 42];
        reserved4.copy_from_slice(&data[offset..offset + 42]);
        offset += 42;

        let mut isv_family_id = [0u8; 16];
        isv_family_id.copy_from_slice(&data[offset..offset + 16]);
        offset += 16;

        let mut report_data = [0u8; 64];
        report_data.copy_from_slice(&data[offset..offset + 64]);

        Some(Self {
            cpu_svn,
            misc_select,
            reserved1,
            isv_ext_prod_id,
            attributes,
            mr_enclave,
            reserved2,
            mr_signer,
            reserved3,
            config_id,
            isv_prod_id,
            isv_svn,
            config_svn,
            reserved4,
            isv_family_id,
            report_data,
        })
    }
}

/// Essential measurements extracted from an SGX quote
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuoteInfo {
    /// MRENCLAVE value (32 bytes as hex string)
    pub mr_enclave: String,
    /// MRSIGNER value (32 bytes as hex string)
    pub mr_signer: String,
    /// ISV Product ID
    pub isv_prod_id: u16,
    /// ISV Security Version Number
    pub isv_svn: u16,
    /// Report data (64 bytes as hex string)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_data: Option<String>,
}

impl QuoteInfo {
    /// Create QuoteInfo from raw byte arrays
    pub fn new(
        mr_enclave: &[u8; 32],
        mr_signer: &[u8; 32],
        isv_prod_id: u16,
        isv_svn: u16,
        report_data: Option<&[u8; 64]>,
    ) -> Self {
        Self {
            mr_enclave: hex::encode(mr_enclave),
            mr_signer: hex::encode(mr_signer),
            isv_prod_id,
            isv_svn,
            report_data: report_data.map(|d| hex::encode(d)),
        }
    }
}

/// Detailed quote information for JSON output
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetailedQuoteInfo {
    /// Quote version
    pub version: u16,
    /// Signature type
    pub sign_type: u16,
    /// QE SVN (for v3 quotes)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qe_svn: Option<u16>,
    /// PCE SVN (for v3 quotes)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pce_svn: Option<u16>,
    /// Raw data size
    pub raw_data_size: usize,
}

/// SGX Authentication Data structure
#[derive(Debug, Clone)]
pub struct SGXAuthData {
    /// Size of auth data (typically 0x0020)
    pub auth_data_size: u16,
    /// 32 bytes of auth data
    pub auth_data: [u8; 32],
    /// Certificate type (typically 0x0005)
    pub cert_type: u16,
    /// Size of certificate data
    pub cert_data_size: u32,
    /// Certificate data (PEM formatted PCK certs)
    pub cert_data: Vec<u8>,
}

impl SGXAuthData {
    /// Header size (before variable-length cert_data)
    pub const HEADER_SIZE: usize = 2 + 32 + 2 + 4; // 40 bytes

    /// Parse auth data from bytes at the given offset
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < Self::HEADER_SIZE {
            return None;
        }

        let auth_data_size = u16::from_le_bytes([data[0], data[1]]);

        // Validate auth data size
        if auth_data_size != 0x0020 {
            return None;
        }

        let mut auth_data = [0u8; 32];
        auth_data.copy_from_slice(&data[2..34]);

        let cert_type = u16::from_le_bytes([data[34], data[35]]);
        let cert_data_size = u32::from_le_bytes([data[36], data[37], data[38], data[39]]);

        // Validate cert type
        if cert_type != 0x0005 {
            return None;
        }

        // Validate cert data size (max 64KB)
        if cert_data_size > 64 * 1024 {
            return None;
        }

        let cert_data_start = Self::HEADER_SIZE;
        let cert_data_end = cert_data_start + cert_data_size as usize;

        if data.len() < cert_data_end {
            return None;
        }

        let cert_data = data[cert_data_start..cert_data_end].to_vec();

        Some(Self {
            auth_data_size,
            auth_data,
            cert_type,
            cert_data_size,
            cert_data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sgx_quote_header_size() {
        assert_eq!(SGXQuoteHeader::SIZE, 16);
    }

    #[test]
    fn test_sgx_report_body_size() {
        assert_eq!(SGXReportBody::SIZE, 384);
    }

    #[test]
    fn test_quote_info_serialization() {
        let info = QuoteInfo::new(
            &[0u8; 32],
            &[1u8; 32],
            42,
            1,
            None,
        );
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("\"isv_prod_id\":42"));
    }
}
