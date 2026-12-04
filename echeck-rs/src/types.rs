//! Quote data structures: TEE and body types, SGX enclave reports and TD reports.

use serde::{Deserialize, Serialize};

/// OID of the X.509 extension carrying the quote in RA-TLS certificates.
pub const SGX_QUOTE_OID: &str = "1.3.6.1.4.1.311.105.1";

/// Trusted execution environment that produced a quote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
#[non_exhaustive]
pub enum TeeType {
    /// Intel SGX enclave (TEE type `0x00000000`).
    Sgx,
    /// Intel TDX trust domain (TEE type `0x00000081`).
    Tdx,
}

impl TeeType {
    /// Value of the TEE type field in v4/v5 quote headers.
    pub fn code(self) -> u32 {
        match self {
            TeeType::Sgx => 0x0000_0000,
            TeeType::Tdx => 0x0000_0081,
        }
    }

    pub(crate) fn from_code(code: u32) -> Option<Self> {
        match code {
            0x0000_0000 => Some(TeeType::Sgx),
            0x0000_0081 => Some(TeeType::Tdx),
            _ => None,
        }
    }
}

impl std::fmt::Display for TeeType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TeeType::Sgx => "SGX",
            TeeType::Tdx => "TDX",
        })
    }
}

/// Kind of report carried in the quote body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum BodyType {
    /// SGX enclave report (384 bytes), body type 1.
    SgxEnclaveReport,
    /// TD report for TDX 1.0 (584 bytes), body type 2.
    TdReport10,
    /// TD report for TDX 1.5 (648 bytes), body type 3.
    TdReport15,
    /// Extended TD report for TDX 1.5 (885 bytes), body type 4.
    TdReport15Ex,
}

impl BodyType {
    /// Value of the body type field in v5 quotes.
    pub fn code(self) -> u16 {
        match self {
            BodyType::SgxEnclaveReport => 1,
            BodyType::TdReport10 => 2,
            BodyType::TdReport15 => 3,
            BodyType::TdReport15Ex => 4,
        }
    }

    /// Size of the body in bytes.
    pub fn size(self) -> usize {
        match self {
            BodyType::SgxEnclaveReport => SgxReportBody::SIZE,
            BodyType::TdReport10 => TdReport::SIZE_10,
            BodyType::TdReport15 => TdReport::SIZE_15,
            BodyType::TdReport15Ex => TdReport::SIZE_15_EX,
        }
    }

    /// TEE type this body belongs to.
    pub fn tee_type(self) -> TeeType {
        match self {
            BodyType::SgxEnclaveReport => TeeType::Sgx,
            _ => TeeType::Tdx,
        }
    }

    pub(crate) fn from_code(code: u16) -> Option<Self> {
        match code {
            1 => Some(BodyType::SgxEnclaveReport),
            2 => Some(BodyType::TdReport10),
            3 => Some(BodyType::TdReport15),
            4 => Some(BodyType::TdReport15Ex),
            _ => None,
        }
    }
}

fn array<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    data[offset..offset + N].try_into().unwrap()
}

fn u16_at(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(array(data, offset))
}

pub(crate) fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(array(data, offset))
}

/// SGX enclave report (384 bytes): the quote body of SGX quotes, and the QE report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SgxReportBody {
    /// Security version of the CPU
    pub cpu_svn: [u8; 16],
    /// SSA frame extended feature set (MISCSELECT)
    pub misc_select: u32,
    /// Reserved
    pub reserved1: [u8; 12],
    /// ISV assigned extended product ID
    pub isv_ext_prod_id: [u8; 16],
    /// Enclave attributes
    pub attributes: [u8; 16],
    /// Enclave measurement (MRENCLAVE)
    pub mr_enclave: [u8; 32],
    /// Reserved
    pub reserved2: [u8; 32],
    /// Hash of the enclave signer's public key (MRSIGNER)
    pub mr_signer: [u8; 32],
    /// Reserved
    pub reserved3: [u8; 32],
    /// Enclave configuration ID (CONFIGID)
    pub config_id: [u8; 64],
    /// ISV product ID
    pub isv_prod_id: u16,
    /// ISV security version number
    pub isv_svn: u16,
    /// Configuration security version number (CONFIGSVN)
    pub config_svn: u16,
    /// Reserved
    pub reserved4: [u8; 42],
    /// ISV assigned family ID
    pub isv_family_id: [u8; 16],
    /// Data provided by the enclave
    pub report_data: [u8; 64],
}

impl SgxReportBody {
    /// Size of the report in bytes
    pub const SIZE: usize = 384;

    /// Parse a report from its 384-byte encoding; `None` if `data` is shorter.
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            cpu_svn: array(data, 0),
            misc_select: u32_at(data, 16),
            reserved1: array(data, 20),
            isv_ext_prod_id: array(data, 32),
            attributes: array(data, 48),
            mr_enclave: array(data, 64),
            reserved2: array(data, 96),
            mr_signer: array(data, 128),
            reserved3: array(data, 160),
            config_id: array(data, 192),
            isv_prod_id: u16_at(data, 256),
            isv_svn: u16_at(data, 258),
            config_svn: u16_at(data, 260),
            reserved4: array(data, 262),
            isv_family_id: array(data, 304),
            report_data: array(data, 320),
        })
    }
}

/// TD report: the quote body of TDX quotes.
///
/// Covers TD reports 1.0 (584 bytes) and 1.5 (648 bytes); for the extended 1.5
/// report (885 bytes) the fields past the 1.5 layout are not decoded, but are
/// part of [`Quote::raw_data`](crate::Quote::raw_data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TdReport {
    /// TEE TCB security version numbers
    pub tee_tcb_svn: [u8; 16],
    /// Measurement of the TDX module (MRSEAM)
    pub mr_seam: [u8; 48],
    /// Signer of the TDX module (MRSIGNERSEAM), zero for Intel's module
    pub mr_signer_seam: [u8; 48],
    /// TDX module attributes
    pub seam_attributes: [u8; 8],
    /// TD attributes
    pub td_attributes: [u8; 8],
    /// Extended features available to the TD (XFAM)
    pub xfam: [u8; 8],
    /// Measurement of the initial TD contents (MRTD)
    pub mr_td: [u8; 48],
    /// Software-defined configuration ID (MRCONFIGID)
    pub mr_config_id: [u8; 48],
    /// Software-defined TD owner ID (MROWNER)
    pub mr_owner: [u8; 48],
    /// Software-defined owner configuration (MROWNERCONFIG)
    pub mr_owner_config: [u8; 48],
    /// Runtime-extendable measurement registers RTMR0 to RTMR3
    pub rtmr: [[u8; 48]; 4],
    /// Data provided by the TD
    pub report_data: [u8; 64],
    /// Second TEE TCB SVN (TD report 1.5 and later)
    pub tee_tcb_svn2: Option<[u8; 16]>,
    /// Measurement of the service TDs bound to this TD (TD report 1.5 and later)
    pub mr_service_td: Option<[u8; 48]>,
}

impl TdReport {
    /// Size of a TD report 1.0
    pub const SIZE_10: usize = 584;
    /// Size of a TD report 1.5
    pub const SIZE_15: usize = 648;
    /// Size of an extended TD report 1.5
    pub const SIZE_15_EX: usize = 885;

    /// Parse a TD report of the given body type from its binary encoding.
    ///
    /// Returns `None` if `body_type` is not a TD report type or `data` is
    /// shorter than `body_type.size()`.
    pub fn from_bytes(data: &[u8], body_type: BodyType) -> Option<Self> {
        (body_type.tee_type() == TeeType::Tdx && data.len() >= body_type.size())
            .then(|| Self::parse(data, body_type))
    }

    /// Parse a TD report; `data` must hold at least `body_type.size()` bytes
    /// and `body_type` must be a TD report type.
    pub(crate) fn parse(data: &[u8], body_type: BodyType) -> Self {
        let td15 = body_type != BodyType::TdReport10;
        Self {
            tee_tcb_svn: array(data, 0),
            mr_seam: array(data, 16),
            mr_signer_seam: array(data, 64),
            seam_attributes: array(data, 112),
            td_attributes: array(data, 120),
            xfam: array(data, 128),
            mr_td: array(data, 136),
            mr_config_id: array(data, 184),
            mr_owner: array(data, 232),
            mr_owner_config: array(data, 280),
            rtmr: [
                array(data, 328),
                array(data, 376),
                array(data, 424),
                array(data, 472),
            ],
            report_data: array(data, 520),
            tee_tcb_svn2: td15.then(|| array(data, 584)),
            mr_service_td: td15.then(|| array(data, 600)),
        }
    }
}

/// Decoded quote body.
// One body per quote: boxing the larger TD report would not save anything.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum QuoteBody {
    /// SGX enclave report
    Sgx(SgxReportBody),
    /// TD report
    Td(TdReport),
}

/// Quote measurements as hex strings, for display and serialization.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct QuoteInfo {
    /// TEE type
    pub tee_type: TeeType,
    /// Report data (64 bytes)
    pub report_data: String,
    /// SGX: MRENCLAVE
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mr_enclave: Option<String>,
    /// SGX: MRSIGNER
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mr_signer: Option<String>,
    /// SGX: ISV product ID
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isv_prod_id: Option<u16>,
    /// SGX: ISV security version number
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isv_svn: Option<u16>,
    /// TDX: MRTD
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mr_td: Option<String>,
    /// TDX: RTMR0 to RTMR3
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtmr: Option<[String; 4]>,
    /// TDX: MRCONFIGID
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mr_config_id: Option<String>,
    /// TDX: MROWNER
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mr_owner: Option<String>,
    /// TDX: MROWNERCONFIG
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mr_owner_config: Option<String>,
    /// TDX: MRSEAM
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mr_seam: Option<String>,
    /// TDX: TD attributes
    #[serde(skip_serializing_if = "Option::is_none")]
    pub td_attributes: Option<String>,
    /// TDX: XFAM
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xfam: Option<String>,
    /// TDX: TEE TCB SVN
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tee_tcb_svn: Option<String>,
    /// TDX 1.5: MRSERVICETD
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mr_service_td: Option<String>,
}

impl QuoteInfo {
    pub(crate) fn new(body: &QuoteBody) -> Self {
        let mut info = QuoteInfo {
            tee_type: TeeType::Sgx,
            report_data: String::new(),
            mr_enclave: None,
            mr_signer: None,
            isv_prod_id: None,
            isv_svn: None,
            mr_td: None,
            rtmr: None,
            mr_config_id: None,
            mr_owner: None,
            mr_owner_config: None,
            mr_seam: None,
            td_attributes: None,
            xfam: None,
            tee_tcb_svn: None,
            mr_service_td: None,
        };
        match body {
            QuoteBody::Sgx(r) => {
                info.report_data = hex::encode(r.report_data);
                info.mr_enclave = Some(hex::encode(r.mr_enclave));
                info.mr_signer = Some(hex::encode(r.mr_signer));
                info.isv_prod_id = Some(r.isv_prod_id);
                info.isv_svn = Some(r.isv_svn);
            }
            QuoteBody::Td(r) => {
                info.tee_type = TeeType::Tdx;
                info.report_data = hex::encode(r.report_data);
                info.mr_td = Some(hex::encode(r.mr_td));
                info.rtmr = Some(r.rtmr.map(hex::encode));
                info.mr_config_id = Some(hex::encode(r.mr_config_id));
                info.mr_owner = Some(hex::encode(r.mr_owner));
                info.mr_owner_config = Some(hex::encode(r.mr_owner_config));
                info.mr_seam = Some(hex::encode(r.mr_seam));
                info.td_attributes = Some(hex::encode(r.td_attributes));
                info.xfam = Some(hex::encode(r.xfam));
                info.tee_tcb_svn = Some(hex::encode(r.tee_tcb_svn));
                info.mr_service_td = r.mr_service_td.map(hex::encode);
            }
        }
        info
    }
}

/// Quote header information, for display and serialization.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DetailedQuoteInfo {
    /// Quote version (3, 4 or 5)
    pub version: u16,
    /// Attestation key type (2 = ECDSA P-256)
    pub attestation_key_type: u16,
    /// TEE type
    pub tee_type: TeeType,
    /// Body type code (1 = SGX, 2 = TD 1.0, 3 = TD 1.5, 4 = TD 1.5 extended)
    pub body_type: u16,
    /// Quoting enclave security version number
    pub qe_svn: u16,
    /// Provisioning certification enclave security version number
    pub pce_svn: u16,
    /// Size of the quote in bytes
    pub raw_data_size: usize,
}

/// QE certification data (type 5: PCK certificate chain) parsed from the signature data.
#[derive(Debug, Clone)]
pub(crate) struct QeCertData {
    /// QE report (384 bytes)
    pub qe_report: [u8; 384],
    /// QE report signature (r || s)
    pub qe_report_sig: [u8; 64],
    /// QE authentication data
    pub auth_data: Vec<u8>,
    /// PCK certificate chain (concatenated PEM)
    pub pck_chain_pem: Vec<u8>,
}

impl QeCertData {
    /// Maximum size of the PCK certificate chain
    const MAX_CERT_DATA_SIZE: usize = 64 * 1024;

    /// Parse the QE certification data block (QE report, its signature, auth
    /// data, then certification data of type 5).
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let mut r = Reader::new(data);
        let qe_report = r.array::<384>("QE report")?;
        let qe_report_sig = r.array::<64>("QE report signature")?;
        let auth_len = r.u16("QE authentication data size")? as usize;
        let auth_data = r.take(auth_len, "QE authentication data")?.to_vec();
        let cert_type = r.u16("certification data type")?;
        if cert_type != 5 {
            return Err(format!(
                "unsupported certification data type {} (expected 5, PCK certificate chain)",
                cert_type
            ));
        }
        let cert_len = r.u32("certification data size")? as usize;
        if cert_len > Self::MAX_CERT_DATA_SIZE {
            return Err(format!("certification data too large: {} bytes", cert_len));
        }
        let pck_chain_pem = r.take(cert_len, "PCK certificate chain")?.to_vec();
        Ok(Self {
            qe_report,
            qe_report_sig,
            auth_data,
            pck_chain_pem,
        })
    }
}

/// Bounds-checked little-endian reader.
pub(crate) struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn take(&mut self, len: usize, what: &str) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.data.len())
            .ok_or_else(|| {
                format!(
                    "{}: need {} bytes at offset {}, only {} available",
                    what,
                    len,
                    self.pos,
                    self.data.len().saturating_sub(self.pos)
                )
            })?;
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    pub fn array<const N: usize>(&mut self, what: &str) -> Result<[u8; N], String> {
        Ok(self.take(N, what)?.try_into().unwrap())
    }

    pub fn u16(&mut self, what: &str) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.array(what)?))
    }

    pub fn u32(&mut self, what: &str) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.array(what)?))
    }
}

/// Header (16 bytes) prepended to the quote in the certificate extension.
///
/// Layout: version (u32), type (u32), size (u32), reserved (u32); only `size` is used.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SgxQuoteHeader {
    /// Size of the quote data after this header
    pub size: u32,
}

impl SgxQuoteHeader {
    /// Size of the header in bytes
    pub const SIZE: usize = 16;

    /// Parse header from bytes
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        (data.len() >= Self::SIZE).then(|| Self {
            size: u32_at(data, 8),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_sizes() {
        assert_eq!(BodyType::SgxEnclaveReport.size(), 384);
        assert_eq!(BodyType::TdReport10.size(), 584);
        assert_eq!(BodyType::TdReport15.size(), 648);
        assert_eq!(BodyType::TdReport15Ex.size(), 885);
    }

    #[test]
    fn reader_bounds() {
        let mut r = Reader::new(&[1, 0, 2]);
        assert_eq!(r.u16("a").unwrap(), 1);
        assert!(r.u16("b").is_err());
        assert!(r.take(usize::MAX, "c").is_err());
    }
}
