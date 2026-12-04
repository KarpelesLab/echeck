use echeck::{extract_quote, verify_measurements, verify_quote_at, EcheckError, PckCertChain};

const SAMPLES: [&[u8]; 2] = [
    include_bytes!("data/sample.pem"),
    include_bytes!("data/sample2.pem"),
];

/// 2026-01-01T00:00:00Z: inside the validity period of every sample certificate.
const VALID_TIME: i64 = 1_767_225_600;

#[test]
fn samples_verify() {
    for pem in SAMPLES {
        let quote = extract_quote(pem).unwrap();
        verify_quote_at(pem, &quote, VALID_TIME).unwrap();
    }
}

#[test]
fn expired_or_not_yet_valid_chain_is_rejected() {
    let pem = SAMPLES[0];
    let quote = extract_quote(pem).unwrap();
    // 2033-06-01: PCK certificate and intermediate CA have expired.
    // 2020-01-01: PCK certificate is not yet valid.
    for t in [1_985_472_000, 1_577_836_800] {
        let err = verify_quote_at(pem, &quote, t).unwrap_err();
        assert!(
            matches!(err, EcheckError::CertChainVerificationFailed(_)),
            "{err}"
        );
    }
}

#[test]
fn unsupported_quote_version_is_rejected() {
    let pem = SAMPLES[0];
    let mut quote = extract_quote(pem).unwrap();
    for version in [2, 4, 5] {
        quote.version = version;
        let err = verify_quote_at(pem, &quote, VALID_TIME).unwrap_err();
        assert!(
            matches!(err, EcheckError::UnsupportedQuoteVersion(v) if v == version),
            "{err}"
        );
    }
}

#[test]
fn chain_verifies() {
    let quote = extract_quote(SAMPLES[0]).unwrap();
    let chain = quote.extract_pck_cert_chain().unwrap();
    assert_eq!(chain.certificates().len(), 3);
    chain.verify_with_intel_ca_at(VALID_TIME).unwrap();
}

#[test]
fn tampered_pck_certificate_is_rejected() {
    let quote = extract_quote(SAMPLES[0]).unwrap();
    let chain = quote.extract_pck_cert_chain().unwrap();

    // Change the PCK certificate's notAfter date: it still parses and is still
    // valid, but its signature no longer matches.
    let mut certs = chain.certificates().to_vec();
    let pos = certs[0]
        .windows(13)
        .position(|w| w == b"320429211139Z")
        .expect("notAfter date not found");
    certs[0][pos + 1] = b'1'; // 2032 -> 2031

    let pem: String = certs
        .into_iter()
        .map(|der| pem::encode(&pem::Pem::new("CERTIFICATE", der)))
        .collect();
    let forged = PckCertChain::from_pem(pem.as_bytes()).unwrap();

    let err = forged.verify_with_intel_ca_at(VALID_TIME).unwrap_err();
    assert!(
        matches!(err, EcheckError::CertChainVerificationFailed(ref m) if m.contains("signature")),
        "{err}"
    );
}

#[test]
fn chain_with_wrong_root_is_rejected() {
    let quote = extract_quote(SAMPLES[0]).unwrap();
    let chain = quote.extract_pck_cert_chain().unwrap();
    // Use the intermediate CA as the trust anchor: the chain's own copy of the
    // Intel root is then not trusted, and must not be accepted as an anchor.
    let intermediate = chain.intermediate_cert_der().unwrap().to_vec();
    assert!(chain.verify_with_ca_at(&intermediate, VALID_TIME).is_err());
}

#[test]
fn measurements() {
    let quote = extract_quote(SAMPLES[0]).unwrap();
    let mr_enclave = quote.report_body.mr_enclave;
    let mr_signer = quote.report_body.mr_signer;
    verify_measurements(&quote, Some(&mr_enclave), Some(&mr_signer)).unwrap();

    let mut wrong = mr_enclave;
    wrong[0] ^= 1;
    assert!(matches!(
        verify_measurements(&quote, Some(&wrong), None),
        Err(EcheckError::MrEnclaveMismatch { .. })
    ));
}
