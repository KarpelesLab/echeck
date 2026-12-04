//! echeck command-line tool
//!
//! Verifies Intel DCAP quotes (SGX and TDX), either embedded in X.509
//! certificates (RA-TLS) or as raw quote files.

use clap::Parser;
use echeck::{extract_quote, verify_quote_at, EcheckError, Quote, QuoteBody};
use serde::Serialize;
use std::io::{self, Read};
use std::process::ExitCode;
use x509_parser::prelude::FromDer;

/// Version information
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Verify Intel DCAP quotes (SGX and TDX) embedded in X.509 certificates or raw quote files
#[derive(Parser, Debug)]
#[command(name = "echeck")]
#[command(author = "KarpelesLab")]
#[command(version = VERSION)]
#[command(
    about = "Verify Intel DCAP quotes (SGX and TDX) embedded in X.509 certificates or raw quote files"
)]
#[command(long_about = r#"
Verifies Intel DCAP quotes (versions 3, 4 and 5; SGX enclaves and TDX trust domains).

For a certificate, verification includes:
- Report data validation (certificate public key hash)
- ECDSA signature verification
- PCK certificate chain verification against Intel's Root CA
- Attestation key certification verification

With --quote, the input is a raw binary quote and the report data check is skipped.

EXAMPLES:
    echeck test/sample.pem
    echeck -v test/sample.pem
    echeck --json test/sample.pem
    cat test/sample.pem | echeck -
    echeck --mrenclave=df2493c11fc01708af6913323b64e20ae84b12779dbe44ba428da66dfc4488f5 test/sample.pem
    echeck --quote -v test/quotes/tdx-v4.dat
"#)]
struct Args {
    /// Certificate file (or raw quote file with --quote) to verify; '-' for stdin
    #[arg(required = true)]
    certificate: String,

    /// Enable verbose output
    #[arg(short, long)]
    verbose: bool,

    /// Quiet mode (only errors)
    #[arg(short, long)]
    quiet: bool,

    /// Raw output mode (machine readable key=value format)
    #[arg(short, long)]
    raw: bool,

    /// Output in JSON format
    #[arg(long)]
    json: bool,

    /// Input is a raw binary quote, not a certificate (skips the report data check)
    #[arg(long)]
    quote: bool,

    /// Verification time in seconds since the Unix epoch (default: now)
    #[arg(long, value_name = "UNIX_SECONDS")]
    time: Option<i64>,

    /// Expected MRENCLAVE value (64 hex characters, SGX quotes)
    #[arg(long)]
    mrenclave: Option<String>,

    /// Expected MRSIGNER value (64 hex characters, SGX quotes)
    #[arg(long)]
    mrsigner: Option<String>,

    /// Expected MRTD value (96 hex characters, TDX quotes)
    #[arg(long)]
    mrtd: Option<String>,
}

/// JSON output structure
#[derive(Serialize)]
struct JsonOutput {
    success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quote: Option<JsonQuoteInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate: Option<JsonCertInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    measurements: Option<JsonMeasurements>,
    #[serde(skip_serializing_if = "Option::is_none")]
    td_measurements: Option<JsonTdMeasurements>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pck_cert_chain: Option<JsonPCKCertChain>,
}

#[derive(Serialize)]
struct JsonQuoteInfo {
    version: u16,
    sign_type: u16,
    tee_type: String,
    body_type: u16,
    qe_svn: u16,
    pce_svn: u16,
    raw_data_size: usize,
}

#[derive(Serialize)]
struct JsonCertInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key_hash: Option<String>,
}

#[derive(Serialize)]
struct JsonMeasurements {
    mr_enclave: String,
    mr_signer: String,
    isv_prod_id: u16,
    isv_svn: u16,
}

#[derive(Serialize)]
struct JsonTdMeasurements {
    mr_td: String,
    rtmr0: String,
    rtmr1: String,
    rtmr2: String,
    rtmr3: String,
    mr_config_id: String,
    mr_owner: String,
    mr_owner_config: String,
    mr_seam: String,
    mr_signer_seam: String,
    td_attributes: String,
    xfam: String,
    tee_tcb_svn: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tee_tcb_svn2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mr_service_td: Option<String>,
    report_data: String,
}

#[derive(Serialize)]
struct JsonPCKCertChain {
    certificate_count: usize,
    certificates: Vec<JsonPCKCertificate>,
}

#[derive(Serialize)]
struct JsonPCKCertificate {
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            handle_error(&args, &msg);
            ExitCode::FAILURE
        }
    }
}

fn run(args: &Args) -> Result<(), String> {
    let expected_mrenclave = parse_hex::<32>(&args.mrenclave, "MRENCLAVE")?;
    let expected_mrsigner = parse_hex::<32>(&args.mrsigner, "MRSIGNER")?;
    let expected_mrtd = parse_hex::<48>(&args.mrtd, "MRTD")?;

    let input = load_input(&args.certificate).map_err(|e| {
        if args.quote {
            format!("Error loading quote: {}", e)
        } else {
            format!("Error loading certificate: {}", e)
        }
    })?;

    let now = match args.time {
        Some(t) => t,
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
    };

    // Certificate input: PEM certificate; quote input: raw quote bytes
    let cert_pem = if args.quote { None } else { Some(&input[..]) };

    let quote = match cert_pem {
        Some(pem) => {
            extract_quote(pem).map_err(|e| format!("Error extracting SGX quote: {}", e))?
        }
        None => Quote::from_bytes(&input).map_err(|e| format!("Error parsing quote: {}", e))?,
    };

    let verified = match cert_pem {
        Some(pem) => verify_quote_at(pem, &quote, now),
        None => quote.verify_at(now),
    };
    verified.map_err(|e| format_verification_error(&e, args))?;

    if expected_mrenclave.is_some() || expected_mrsigner.is_some() {
        quote
            .verify_measurements(expected_mrenclave.as_ref(), expected_mrsigner.as_ref())
            .map_err(|e| format_measurement_error(&e, args))?;
    }
    if let Some(mrtd) = &expected_mrtd {
        quote
            .verify_td_measurements(mrtd)
            .map_err(|e| format_measurement_error(&e, args))?;
    }

    if args.json {
        print_json_output(cert_pem, &quote);
    } else if args.raw {
        print_raw_output(&quote);
    } else if args.verbose {
        print_verbose_output(cert_pem, &quote);
    } else if !args.quiet {
        println!("{} quote verification successful", quote.tee_type());
    }

    Ok(())
}

fn parse_hex<const N: usize>(
    value: &Option<String>,
    name: &str,
) -> Result<Option<[u8; N]>, String> {
    let Some(v) = value else { return Ok(None) };
    if v.len() != N * 2 {
        return Err(format!(
            "Invalid {} format (expected {} hex characters)",
            name,
            N * 2
        ));
    }
    let decoded =
        hex::decode(v).map_err(|e| format!("Invalid {} format (not valid hex): {}", name, e))?;
    Ok(Some(decoded.try_into().unwrap()))
}

fn load_input(filename: &str) -> io::Result<Vec<u8>> {
    const MAX_INPUT_SIZE: usize = 1024 * 1024; // 1MB

    if filename == "-" {
        let mut buffer = Vec::new();
        let mut stdin = io::stdin().take(MAX_INPUT_SIZE as u64 + 1);
        stdin.read_to_end(&mut buffer)?;
        if buffer.len() > MAX_INPUT_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Input exceeds maximum size of {} bytes", MAX_INPUT_SIZE),
            ));
        }
        Ok(buffer)
    } else {
        std::fs::read(filename)
    }
}

fn with_details(mut msg: String, args: &Args, expected: &[u8], actual: &[u8]) -> String {
    if args.verbose {
        msg.push_str(&format!("\nExpected: {}", hex::encode(expected)));
        msg.push_str(&format!("\nActual: {}", hex::encode(actual)));
    }
    msg
}

fn format_verification_error(e: &EcheckError, args: &Args) -> String {
    match e {
        EcheckError::ReportDataMismatch { expected, actual } => with_details(
            "Report data does not match certificate public key hash".into(),
            args,
            expected,
            actual,
        ),
        EcheckError::CertChainVerificationFailed(reason) => {
            format!("Certificate chain verification failed: {}", reason)
        }
        _ => format!("Quote verification failed: {}", e),
    }
}

fn format_measurement_error(e: &EcheckError, args: &Args) -> String {
    match e {
        EcheckError::MrEnclaveMismatch { expected, actual } => with_details(
            "MRENCLAVE value does not match expected value".into(),
            args,
            expected,
            actual,
        ),
        EcheckError::MrSignerMismatch { expected, actual } => with_details(
            "MRSIGNER value does not match expected value".into(),
            args,
            expected,
            actual,
        ),
        EcheckError::MrTdMismatch { expected, actual } => with_details(
            "MRTD value does not match expected value".into(),
            args,
            expected,
            actual,
        ),
        _ => format!("Measurement verification failed: {}", e),
    }
}

fn handle_error(args: &Args, message: &str) {
    if args.json {
        let output = JsonOutput {
            success: false,
            error: Some(message.to_string()),
            quote: None,
            certificate: None,
            measurements: None,
            td_measurements: None,
            pck_cert_chain: None,
        };
        println!("{}", serde_json::to_string_pretty(&output).unwrap());
    } else if !args.quiet {
        eprintln!("Error: {}", message);
    }
}

/// Subject, issuer and SHA-256 of the public key of a PEM certificate
fn cert_details(cert_pem: &[u8]) -> Option<(String, String, [u8; 32])> {
    let pem = pem::parse(cert_pem).ok()?;
    let (_, cert) = x509_parser::prelude::X509Certificate::from_der(pem.contents()).ok()?;
    Some((
        cert.subject().to_string(),
        cert.issuer().to_string(),
        echeck::compute_public_key_hash(cert.public_key().raw),
    ))
}

/// Subject and issuer of each certificate in the PCK chain
fn pck_chain_details(quote: &Quote) -> Option<Vec<(Option<String>, Option<String>)>> {
    let chain = quote.extract_pck_cert_chain().ok()?;
    Some(
        chain
            .certificates()
            .iter()
            .map(
                |der| match x509_parser::prelude::X509Certificate::from_der(der) {
                    Ok((_, cert)) => (
                        Some(cert.subject().to_string()),
                        Some(cert.issuer().to_string()),
                    ),
                    Err(_) => (None, None),
                },
            )
            .collect(),
    )
}

/// Name/value pairs of a quote's measurements, in display order
fn measurements(quote: &Quote) -> Vec<(&'static str, String)> {
    match quote.body() {
        QuoteBody::Sgx(r) => vec![
            ("MRENCLAVE", hex::encode(r.mr_enclave)),
            ("MRSIGNER", hex::encode(r.mr_signer)),
            ("ISV Product ID", r.isv_prod_id.to_string()),
            ("ISV SVN", r.isv_svn.to_string()),
        ],
        QuoteBody::Td(r) => {
            let mut m = vec![
                ("MRTD", hex::encode(r.mr_td)),
                ("RTMR0", hex::encode(r.rtmr[0])),
                ("RTMR1", hex::encode(r.rtmr[1])),
                ("RTMR2", hex::encode(r.rtmr[2])),
                ("RTMR3", hex::encode(r.rtmr[3])),
                ("MRCONFIGID", hex::encode(r.mr_config_id)),
                ("MROWNER", hex::encode(r.mr_owner)),
                ("MROWNERCONFIG", hex::encode(r.mr_owner_config)),
                ("MRSEAM", hex::encode(r.mr_seam)),
                ("MRSIGNERSEAM", hex::encode(r.mr_signer_seam)),
                ("TD attributes", hex::encode(r.td_attributes)),
                ("XFAM", hex::encode(r.xfam)),
                ("TEE TCB SVN", hex::encode(r.tee_tcb_svn)),
            ];
            if let Some(v) = r.tee_tcb_svn2 {
                m.push(("TEE TCB SVN2", hex::encode(v)));
            }
            if let Some(v) = r.mr_service_td {
                m.push(("MRSERVICETD", hex::encode(v)));
            }
            m.push(("Report data", hex::encode(r.report_data)));
            m
        }
        _ => Vec::new(),
    }
}

fn print_verbose_output(cert_pem: Option<&[u8]>, quote: &Quote) {
    if let Some((_, _, hash)) = cert_pem.and_then(cert_details) {
        println!(
            "Certificate public key hash verified: {}",
            hex::encode(hash)
        );
    }

    println!("{} quote verification successful", quote.tee_type());
    for (name, value) in measurements(quote) {
        println!("{}: {}", name, value);
    }
    println!("Quote size: {} bytes", quote.raw_data().len());
    println!("Quote version: {}", quote.version());
    println!("Attestation key type: {}", quote.attestation_key_type());
    println!("TEE type: {}", quote.tee_type());
    println!("Body type: {}", quote.body_type().code());
    println!("QE SVN: {}", quote.qe_svn());
    println!("PCE SVN: {}", quote.pce_svn());

    if let Some(chain) = pck_chain_details(quote) {
        println!("Found PCK certificate chain ({} certificates)", chain.len());
        for (i, (subject, _)) in chain.iter().enumerate() {
            if let Some(subject) = subject {
                println!("Certificate {}: {}", i + 1, subject);
            }
        }
    }
}

fn print_raw_output(quote: &Quote) {
    match quote.body() {
        QuoteBody::Sgx(r) => {
            println!("mrenclave={}", hex::encode(r.mr_enclave));
            println!("mrsigner={}", hex::encode(r.mr_signer));
            println!("version={}", quote.version());
            println!("signtype={}", quote.attestation_key_type());
            println!("isvprodid={}", r.isv_prod_id);
            println!("isvsvn={}", r.isv_svn);
        }
        QuoteBody::Td(r) => {
            println!("version={}", quote.version());
            println!("signtype={}", quote.attestation_key_type());
            println!("teetype=tdx");
            println!("bodytype={}", quote.body_type().code());
            println!("mrtd={}", hex::encode(r.mr_td));
            for (i, rtmr) in r.rtmr.iter().enumerate() {
                println!("rtmr{}={}", i, hex::encode(rtmr));
            }
            println!("mrconfigid={}", hex::encode(r.mr_config_id));
            println!("mrowner={}", hex::encode(r.mr_owner));
            println!("mrownerconfig={}", hex::encode(r.mr_owner_config));
            println!("mrseam={}", hex::encode(r.mr_seam));
            println!("mrsignerseam={}", hex::encode(r.mr_signer_seam));
            println!("tdattributes={}", hex::encode(r.td_attributes));
            println!("xfam={}", hex::encode(r.xfam));
            println!("teetcbsvn={}", hex::encode(r.tee_tcb_svn));
            if let Some(v) = r.tee_tcb_svn2 {
                println!("teetcbsvn2={}", hex::encode(v));
            }
            if let Some(v) = r.mr_service_td {
                println!("mrservicetd={}", hex::encode(v));
            }
            println!("reportdata={}", hex::encode(r.report_data));
        }
        _ => {}
    }
    println!("qesvn={}", quote.qe_svn());
    println!("pcesvn={}", quote.pce_svn());
}

fn print_json_output(cert_pem: Option<&[u8]>, quote: &Quote) {
    let measurements = quote.sgx_report().map(|r| JsonMeasurements {
        mr_enclave: hex::encode(r.mr_enclave),
        mr_signer: hex::encode(r.mr_signer),
        isv_prod_id: r.isv_prod_id,
        isv_svn: r.isv_svn,
    });
    let td_measurements = quote.td_report().map(|r| JsonTdMeasurements {
        mr_td: hex::encode(r.mr_td),
        rtmr0: hex::encode(r.rtmr[0]),
        rtmr1: hex::encode(r.rtmr[1]),
        rtmr2: hex::encode(r.rtmr[2]),
        rtmr3: hex::encode(r.rtmr[3]),
        mr_config_id: hex::encode(r.mr_config_id),
        mr_owner: hex::encode(r.mr_owner),
        mr_owner_config: hex::encode(r.mr_owner_config),
        mr_seam: hex::encode(r.mr_seam),
        mr_signer_seam: hex::encode(r.mr_signer_seam),
        td_attributes: hex::encode(r.td_attributes),
        xfam: hex::encode(r.xfam),
        tee_tcb_svn: hex::encode(r.tee_tcb_svn),
        tee_tcb_svn2: r.tee_tcb_svn2.map(hex::encode),
        mr_service_td: r.mr_service_td.map(hex::encode),
        report_data: hex::encode(r.report_data),
    });

    let output = JsonOutput {
        success: true,
        error: None,
        quote: Some(JsonQuoteInfo {
            version: quote.version(),
            sign_type: quote.attestation_key_type(),
            tee_type: quote.tee_type().to_string(),
            body_type: quote.body_type().code(),
            qe_svn: quote.qe_svn(),
            pce_svn: quote.pce_svn(),
            raw_data_size: quote.raw_data().len(),
        }),
        certificate: cert_pem
            .and_then(cert_details)
            .map(|(subject, issuer, hash)| JsonCertInfo {
                subject: Some(subject),
                issuer: Some(issuer),
                public_key_hash: Some(hex::encode(hash)),
            }),
        measurements,
        td_measurements,
        pck_cert_chain: pck_chain_details(quote).map(|chain| JsonPCKCertChain {
            certificate_count: chain.len(),
            certificates: chain
                .into_iter()
                .map(|(subject, issuer)| JsonPCKCertificate { subject, issuer })
                .collect(),
        }),
    };

    println!("{}", serde_json::to_string_pretty(&output).unwrap());
}
