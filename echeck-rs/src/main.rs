//! SGX Certificate Checker CLI Tool
//!
//! A command-line utility for extracting and validating Intel SGX quotes
//! embedded in X.509 certificates.

use clap::Parser;
use echeck::{extract_quote, verify_quote_at, EcheckError, Quote};
use serde::Serialize;
use std::io::{self, Read};
use std::process::ExitCode;
use x509_parser::prelude::FromDer;

/// Version information
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// SGX Certificate Checker - Verify Intel SGX quotes embedded in X.509 certificates
#[derive(Parser, Debug)]
#[command(name = "echeck")]
#[command(author = "KarpelesLab")]
#[command(version = VERSION)]
#[command(
    about = "SGX Certificate Checker - Verify Intel SGX quotes embedded in X.509 certificates"
)]
#[command(long_about = r#"
A utility for extracting and validating Intel SGX quotes embedded in X.509 certificates.

This tool performs comprehensive verification including:
- Report data validation (certificate public key hash)
- ECDSA signature verification
- PCK certificate chain verification against Intel's Root CA
- Attestation key certification verification

EXAMPLES:
    echeck test/sample.pem
    echeck -v test/sample.pem
    echeck --json test/sample.pem
    cat test/sample.pem | echeck -
    echeck --mrenclave=df2493c11fc01708af6913323b64e20ae84b12779dbe44ba428da66dfc4488f5 test/sample.pem
"#)]
struct Args {
    /// Certificate file to verify (use '-' for stdin)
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

    /// Expected MRENCLAVE value (64 hex characters)
    #[arg(long)]
    mrenclave: Option<String>,

    /// Expected MRSIGNER value (64 hex characters)
    #[arg(long)]
    mrsigner: Option<String>,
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
    pck_cert_chain: Option<JsonPCKCertChain>,
}

#[derive(Serialize)]
struct JsonQuoteInfo {
    version: u16,
    sign_type: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    qe_svn: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pce_svn: Option<u16>,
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

    // Validate MRENCLAVE and MRSIGNER if provided
    let expected_mrenclave = match validate_hex_value(&args.mrenclave, "MRENCLAVE") {
        Ok(v) => v,
        Err(e) => {
            handle_error(&args, &e);
            return ExitCode::FAILURE;
        }
    };

    let expected_mrsigner = match validate_hex_value(&args.mrsigner, "MRSIGNER") {
        Ok(v) => v,
        Err(e) => {
            handle_error(&args, &e);
            return ExitCode::FAILURE;
        }
    };

    // Load certificate
    let cert_pem = match load_certificate(&args.certificate) {
        Ok(data) => data,
        Err(e) => {
            handle_error(&args, &format!("Error loading certificate: {}", e));
            return ExitCode::FAILURE;
        }
    };

    // Extract SGX quote
    let quote = match extract_quote(&cert_pem) {
        Ok(q) => q,
        Err(e) => {
            handle_error(&args, &format!("Error extracting SGX quote: {}", e));
            return ExitCode::FAILURE;
        }
    };

    // Verify the quote
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if let Err(e) = verify_quote_at(&cert_pem, &quote, now) {
        let error_msg = format_verification_error(&e, &args);
        handle_error(&args, &error_msg);
        return ExitCode::FAILURE;
    }

    // Get quote information
    let info = quote.get_info();

    // Verify measurements if provided
    if expected_mrenclave.is_some() || expected_mrsigner.is_some() {
        if let Err(e) =
            quote.verify_measurements(expected_mrenclave.as_ref(), expected_mrsigner.as_ref())
        {
            let error_msg = format_measurement_error(&e, &info, &args);
            handle_error(&args, &error_msg);
            return ExitCode::FAILURE;
        }
    }

    // Output results based on mode
    if args.json {
        print_json_output(&cert_pem, &quote);
    } else if args.raw {
        print_raw_output(&quote);
    } else if args.verbose {
        print_verbose_output(&cert_pem, &quote);
    } else if !args.quiet {
        println!("SGX quote verification successful");
    }

    ExitCode::SUCCESS
}

fn validate_hex_value(value: &Option<String>, name: &str) -> Result<Option<[u8; 32]>, String> {
    match value {
        None => Ok(None),
        Some(v) => {
            if v.len() != 64 {
                return Err(format!(
                    "Invalid {} format (expected 64 hex characters)",
                    name
                ));
            }
            let decoded = hex::decode(v)
                .map_err(|e| format!("Invalid {} format (not valid hex): {}", name, e))?;
            let mut result = [0u8; 32];
            result.copy_from_slice(&decoded);
            Ok(Some(result))
        }
    }
}

fn load_certificate(filename: &str) -> io::Result<Vec<u8>> {
    const MAX_CERT_SIZE: usize = 1024 * 1024; // 1MB

    if filename == "-" {
        let mut buffer = Vec::new();
        let mut stdin = io::stdin().take(MAX_CERT_SIZE as u64 + 1);
        stdin.read_to_end(&mut buffer)?;
        if buffer.len() > MAX_CERT_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Input exceeds maximum size of {} bytes", MAX_CERT_SIZE),
            ));
        }
        Ok(buffer)
    } else {
        std::fs::read(filename)
    }
}

fn format_verification_error(e: &EcheckError, args: &Args) -> String {
    match e {
        EcheckError::ReportDataMismatch { expected, actual } => {
            let mut msg = "Report data does not match certificate public key hash".to_string();
            if args.verbose {
                msg.push_str(&format!("\nExpected: {}", hex::encode(expected)));
                msg.push_str(&format!("\nActual: {}", hex::encode(actual)));
            }
            msg
        }
        EcheckError::InvalidQuoteFormat { version, size } => {
            format!(
                "Invalid quote format (version {}, size {} bytes)",
                version, size
            )
        }
        EcheckError::CertChainVerificationFailed(reason) => {
            format!("Certificate chain verification failed: {}", reason)
        }
        _ => format!("Quote verification failed: {}", e),
    }
}

fn format_measurement_error(e: &EcheckError, _info: &echeck::QuoteInfo, args: &Args) -> String {
    match e {
        EcheckError::MrEnclaveMismatch { expected, actual } => {
            let mut msg = "MRENCLAVE value does not match expected value".to_string();
            if args.verbose {
                msg.push_str(&format!("\nExpected: {}", hex::encode(expected)));
                msg.push_str(&format!("\nActual: {}", hex::encode(actual)));
            }
            msg
        }
        EcheckError::MrSignerMismatch { expected, actual } => {
            let mut msg = "MRSIGNER value does not match expected value".to_string();
            if args.verbose {
                msg.push_str(&format!("\nExpected: {}", hex::encode(expected)));
                msg.push_str(&format!("\nActual: {}", hex::encode(actual)));
            }
            msg
        }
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
            pck_cert_chain: None,
        };
        println!("{}", serde_json::to_string_pretty(&output).unwrap());
    } else if !args.quiet {
        eprintln!("Error: {}", message);
    }
}

fn print_verbose_output(cert_pem: &[u8], quote: &Quote) {
    let info = quote.get_info();

    // Try to compute and display certificate public key hash
    if let Ok(pem) = pem::parse(cert_pem) {
        if let Ok((_, cert)) = x509_parser::prelude::X509Certificate::from_der(pem.contents()) {
            let pub_key_hash = echeck::compute_public_key_hash(cert.public_key().raw);
            println!(
                "Certificate public key hash verified: {}",
                hex::encode(pub_key_hash)
            );
        }
    }

    println!("SGX Quote verification successful");
    println!("MRENCLAVE: {}", info.mr_enclave);
    println!("MRSIGNER: {}", info.mr_signer);
    println!("ISV Product ID: {}", info.isv_prod_id);
    println!("ISV SVN: {}", info.isv_svn);
    println!("SGX Quote extracted: {} bytes", quote.raw_data.len());
    println!("Quote version: {}", quote.version);
    println!("Signature type: {}", quote.sign_type);

    if quote.version == 3 {
        println!("QE SVN: {}", quote.qe_svn);
        println!("PCE SVN: {}", quote.pce_svn);
    }

    // Try to extract and display PCK certificate chain info
    if let Ok(pck_chain) = quote.extract_pck_cert_chain() {
        println!(
            "Found PCK certificate chain ({} certificates)",
            pck_chain.certificates().len()
        );
        for (i, cert_der) in pck_chain.certificates().iter().enumerate() {
            if let Ok((_, cert)) = x509_parser::prelude::X509Certificate::from_der(cert_der) {
                println!("Certificate {}: {}", i + 1, cert.subject());
            }
        }
    }
}

fn print_raw_output(quote: &Quote) {
    let info = quote.get_info();

    println!("mrenclave={}", info.mr_enclave);
    println!("mrsigner={}", info.mr_signer);
    println!("version={}", quote.version);
    println!("signtype={}", quote.sign_type);
    println!("isvprodid={}", info.isv_prod_id);
    println!("isvsvn={}", info.isv_svn);

    if quote.version == 3 {
        println!("qesvn={}", quote.qe_svn);
        println!("pcesvn={}", quote.pce_svn);
    }
}

fn print_json_output(cert_pem: &[u8], quote: &Quote) {
    let info = quote.get_info();

    let mut output = JsonOutput {
        success: true,
        error: None,
        quote: Some(JsonQuoteInfo {
            version: quote.version,
            sign_type: quote.sign_type,
            qe_svn: if quote.version == 3 {
                Some(quote.qe_svn)
            } else {
                None
            },
            pce_svn: if quote.version == 3 {
                Some(quote.pce_svn)
            } else {
                None
            },
            raw_data_size: quote.raw_data.len(),
        }),
        certificate: None,
        measurements: Some(JsonMeasurements {
            mr_enclave: info.mr_enclave.clone(),
            mr_signer: info.mr_signer.clone(),
            isv_prod_id: info.isv_prod_id,
            isv_svn: info.isv_svn,
        }),
        pck_cert_chain: None,
    };

    // Try to add certificate info
    if let Ok(pem) = pem::parse(cert_pem) {
        if let Ok((_, cert)) = x509_parser::prelude::X509Certificate::from_der(pem.contents()) {
            let pub_key_hash = echeck::compute_public_key_hash(cert.public_key().raw);
            output.certificate = Some(JsonCertInfo {
                subject: Some(cert.subject().to_string()),
                issuer: Some(cert.issuer().to_string()),
                public_key_hash: Some(hex::encode(pub_key_hash)),
            });
        }
    }

    // Try to add PCK certificate chain info
    if let Ok(pck_chain) = quote.extract_pck_cert_chain() {
        let mut certificates = Vec::new();
        for cert_der in pck_chain.certificates() {
            if let Ok((_, cert)) = x509_parser::prelude::X509Certificate::from_der(cert_der) {
                certificates.push(JsonPCKCertificate {
                    subject: Some(cert.subject().to_string()),
                    issuer: Some(cert.issuer().to_string()),
                });
            } else {
                certificates.push(JsonPCKCertificate {
                    subject: None,
                    issuer: None,
                });
            }
        }
        output.pck_cert_chain = Some(JsonPCKCertChain {
            certificate_count: pck_chain.certificates().len(),
            certificates,
        });
    }

    println!("{}", serde_json::to_string_pretty(&output).unwrap());
}
