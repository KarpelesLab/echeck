//! Raw DCAP quote vectors (SGX v3, TDX v4 and v5): see tests/data/quotes/README.md.

use echeck::{BodyType, EcheckError, Quote, TeeType};
use serde_json::Value;

const VECTORS: [(&str, &[u8]); 7] = [
    ("sgx-v3.dat", include_bytes!("data/quotes/sgx-v3.dat")),
    ("tdx-v4.dat", include_bytes!("data/quotes/tdx-v4.dat")),
    (
        "tdx-v4-tappd.dat",
        include_bytes!("data/quotes/tdx-v4-tappd.dat"),
    ),
    (
        "tdx-v4-spr-e4.dat",
        include_bytes!("data/quotes/tdx-v4-spr-e4.dat"),
    ),
    (
        "tdx-v5-td15.dat",
        include_bytes!("data/quotes/tdx-v5-td15.dat"),
    ),
    (
        "tdx-v5-td15-b.dat",
        include_bytes!("data/quotes/tdx-v5-td15-b.dat"),
    ),
    (
        "tdx-v5-td15ex.dat",
        include_bytes!("data/quotes/tdx-v5-td15ex.dat"),
    ),
];

fn expected() -> Value {
    serde_json::from_str(include_str!("data/quotes/expected.json")).unwrap()
}

fn valid_at() -> i64 {
    expected()["valid_at"].as_i64().unwrap()
}

fn hex_field(e: &Value, name: &str) -> Option<String> {
    e.get(name).map(|v| v.as_str().unwrap().to_string())
}

#[test]
fn vectors_parse_and_verify() {
    let expected = expected();
    let quotes = expected["quotes"].as_object().unwrap();
    assert_eq!(quotes.len(), VECTORS.len());

    for (name, data) in VECTORS {
        let e = &quotes[name];
        let quote = Quote::from_bytes(data).unwrap_or_else(|err| panic!("{name}: {err}"));

        assert_eq!(
            quote.version() as u64,
            e["version"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            quote.tee_type().code() as u64,
            e["tee_type"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            quote.body_type().code() as u64,
            e["body_type"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            quote.qe_svn() as u64,
            e["qe_svn"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            quote.pce_svn() as u64,
            e["pce_svn"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            Some(hex::encode(quote.report_data())),
            hex_field(e, "report_data"),
            "{name}"
        );

        match quote.tee_type() {
            TeeType::Sgx => {
                let r = quote.sgx_report().unwrap();
                assert_eq!(Some(hex::encode(r.mr_enclave)), hex_field(e, "mr_enclave"));
                assert_eq!(Some(hex::encode(r.mr_signer)), hex_field(e, "mr_signer"));
                assert_eq!(r.isv_prod_id as u64, e["isv_prod_id"].as_u64().unwrap());
                assert_eq!(r.isv_svn as u64, e["isv_svn"].as_u64().unwrap());
            }
            _ => {
                let r = quote.td_report().unwrap();
                assert_eq!(Some(hex::encode(r.mr_td)), hex_field(e, "mr_td"), "{name}");
                assert_eq!(
                    Some(hex::encode(r.mr_seam)),
                    hex_field(e, "mr_seam"),
                    "{name}"
                );
                assert_eq!(
                    Some(hex::encode(r.mr_config_id)),
                    hex_field(e, "mr_config_id"),
                    "{name}"
                );
                for (i, rtmr) in r.rtmr.iter().enumerate() {
                    let field = format!("rtmr{i}");
                    assert_eq!(Some(hex::encode(rtmr)), hex_field(e, &field), "{name}");
                }
                assert_eq!(
                    r.mr_service_td.map(hex::encode),
                    hex_field(e, "mr_service_td"),
                    "{name}"
                );
                assert_eq!(
                    r.tee_tcb_svn2.map(hex::encode),
                    hex_field(e, "tee_tcb_svn2"),
                    "{name}"
                );
            }
        }

        quote
            .verify_at(valid_at())
            .unwrap_or_else(|err| panic!("{name}: {err}"));
    }
}

#[test]
fn tampered_signed_region_is_rejected() {
    for (name, data) in VECTORS {
        // A byte of the report data, inside the signed region of every layout
        let quote = Quote::from_bytes(data).unwrap();
        let offset = match quote.body_type() {
            BodyType::SgxEnclaveReport => 48 + 320,
            _ if quote.version() == 5 => 54 + 520,
            _ => 48 + 520,
        };
        let mut tampered = data.to_vec();
        tampered[offset] ^= 1;
        let quote = Quote::from_bytes(&tampered).unwrap();
        let err = quote.verify_at(valid_at()).unwrap_err();
        assert!(
            matches!(err, EcheckError::SignatureVerificationFailed(_)),
            "{name}: {err}"
        );
    }
}

#[test]
fn verification_time_is_enforced() {
    for (name, data) in VECTORS {
        let quote = Quote::from_bytes(data).unwrap();
        // 2020-01-01 (before every PCK certificate) and 2050-01-01 (after the root CA)
        for t in [1_577_836_800, 2_524_608_000] {
            let err = quote.verify_at(t).unwrap_err();
            assert!(
                matches!(err, EcheckError::CertChainVerificationFailed(_)),
                "{name} at {t}: {err}"
            );
        }
    }
}

#[test]
fn unsupported_header_values_are_rejected() {
    let sgx = VECTORS[0].1;
    let tdx_v5 = VECTORS[4].1;

    for version in [0u16, 1, 2, 6] {
        let mut q = sgx.to_vec();
        q[0..2].copy_from_slice(&version.to_le_bytes());
        assert!(matches!(
            Quote::from_bytes(&q),
            Err(EcheckError::UnsupportedQuoteVersion(v)) if v == version
        ));
    }

    let mut q = sgx.to_vec();
    q[2..4].copy_from_slice(&3u16.to_le_bytes());
    assert!(matches!(
        Quote::from_bytes(&q),
        Err(EcheckError::UnsupportedAttestationKeyType(3))
    ));

    let mut q = tdx_v5.to_vec();
    q[4..8].copy_from_slice(&0x42u32.to_le_bytes());
    assert!(matches!(
        Quote::from_bytes(&q),
        Err(EcheckError::UnsupportedTeeType(0x42))
    ));

    // TEE type SGX with a TD report body
    let mut q = tdx_v5.to_vec();
    q[4..8].copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        Quote::from_bytes(&q),
        Err(EcheckError::MalformedQuote(_))
    ));

    let mut q = tdx_v5.to_vec();
    q[48..50].copy_from_slice(&9u16.to_le_bytes());
    assert!(matches!(
        Quote::from_bytes(&q),
        Err(EcheckError::UnsupportedBodyType(9))
    ));

    // Body type 2 (584 bytes) with the size of body type 3
    let mut q = tdx_v5.to_vec();
    q[48..50].copy_from_slice(&2u16.to_le_bytes());
    assert!(matches!(
        Quote::from_bytes(&q),
        Err(EcheckError::MalformedQuote(_))
    ));
}

#[test]
fn truncated_quotes_are_rejected() {
    for (name, data) in VECTORS {
        let quote = Quote::from_bytes(data).unwrap();
        let end = quote_end(&quote);
        for len in [0, 10, 47, 48, 400, 700, end - 100, end - 1] {
            assert!(
                matches!(
                    Quote::from_bytes(&data[..len]),
                    Err(EcheckError::MalformedQuote(_))
                ),
                "{name} truncated to {len}"
            );
        }
    }
}

/// Offset of the end of the signature data
fn quote_end(quote: &Quote) -> usize {
    let header_and_body = match quote.version() {
        5 => 54,
        _ => 48,
    } + quote.body_type().size();
    header_and_body + 4 + quote.signature_data().len()
}

#[test]
fn trailing_bytes_are_ignored() {
    let mut q = VECTORS[0].1.to_vec();
    q.extend_from_slice(&[0xAA; 100]);
    Quote::from_bytes(&q)
        .unwrap()
        .verify_at(valid_at())
        .unwrap();
}

#[test]
fn measurement_checks_depend_on_tee_type() {
    let sgx = Quote::from_bytes(VECTORS[0].1).unwrap();
    let tdx = Quote::from_bytes(VECTORS[1].1).unwrap();
    let mr_td = tdx.td_report().unwrap().mr_td;

    tdx.verify_td_measurements(&mr_td).unwrap();
    let mut wrong = mr_td;
    wrong[47] ^= 1;
    assert!(matches!(
        tdx.verify_td_measurements(&wrong),
        Err(EcheckError::MrTdMismatch { .. })
    ));
    assert!(matches!(
        tdx.verify_measurements(Some(&[0; 32]), None),
        Err(EcheckError::WrongTeeType {
            expected: TeeType::Sgx,
            actual: TeeType::Tdx
        })
    ));
    assert!(matches!(
        sgx.verify_td_measurements(&mr_td),
        Err(EcheckError::WrongTeeType { .. })
    ));
}
