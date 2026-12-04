# echeck

Verify Intel DCAP attestation quotes: SGX and TDX, quote versions 3, 4 and 5,
with an ECDSA P-256 attestation key. Quotes can be embedded in X.509
certificates (RA-TLS) or verified on their own. Pure Rust, no OpenSSL, no RNG:
builds for native targets and for `wasm32-unknown-unknown` / `wasm32-wasip1`.

Rust port of [echeck](https://github.com/KarpelesLab/echeck) (C and Go). Quote
layouts: [docs/QUOTE_FORMATS.md](https://github.com/KarpelesLab/echeck/blob/master/docs/QUOTE_FORMATS.md).

## What is verified

`Quote::verify` checks that:

1. the quote is signed by its attestation key;
2. the PCK certificate chain in the quote leads to the embedded Intel SGX Root CA,
   with valid ECDSA P-256 signatures, CA constraints and validity periods;
3. the attestation key is certified by the PCK certificate (QE report signature
   and report data binding).

`verify_quote`, for a quote taken from a certificate, first checks that the
quote's report data is the SHA-256 hash of the certificate's public key
(followed by 32 zero bytes), binding the certificate to the enclave or TD.

Parsing rejects versions other than 3, 4 and 5 (EPID quotes cannot be verified
without Intel's retired attestation service) and keys other than ECDSA P-256.

Measurements are not checked for you: compare MRENCLAVE / MRSIGNER with
`verify_measurements`, MRTD with `verify_td_measurements`, and RTMRs or other
TD fields through `Quote::td_report`. QE identity, TCB status and certificate
revocation (Intel PCS collateral) are not checked either.

## Library

```toml
[dependencies]
echeck = { version = "0.2", default-features = false }
```

`default-features = false` leaves out the CLI's dependencies (`clap`, `serde_json`).

```rust,no_run
use echeck::{extract_quote, verify_measurements, verify_quote};

fn main() -> echeck::Result<()> {
    let cert_pem = std::fs::read("certificate.pem")?;
    let quote = extract_quote(&cert_pem)?;

    verify_quote(&cert_pem, &quote)?;

    let expected_mr_enclave = [0u8; 32]; // your enclave's measurement
    verify_measurements(&quote, Some(&expected_mr_enclave), None)?;

    let info = quote.get_info();
    println!("MRENCLAVE: {}", info.mr_enclave);
    Ok(())
}
```

A raw TDX quote:

```rust,no_run
fn main() -> echeck::Result<()> {
    let quote = echeck::Quote::from_bytes(&std::fs::read("quote.dat")?)?;
    quote.verify()?;

    let td = quote.td_report().expect("not a TDX quote");
    println!("MRTD: {}", hex::encode(td.mr_td));
    Ok(())
}
```

On `wasm32-unknown-unknown` there is no system clock: use `quote.verify_at(unix_time)`
or `verify_quote_at(cert_pem, &quote, unix_time)` with a time supplied by the host.

## CLI

```sh
cargo install echeck

echeck certificate.pem
echeck -v certificate.pem
echeck --json certificate.pem
echeck --mrenclave=<64 hex chars> --mrsigner=<64 hex chars> certificate.pem
cat certificate.pem | echeck -
echeck --quote quote.dat                  # raw quote, SGX or TDX
echeck --quote --mrtd=<96 hex chars> quote.dat
echeck --quote --time=1798761600 quote.dat # verify at a given Unix time
```

The exit status is 0 if verification (and any measurement check) succeeds, 1 otherwise.

## License

MIT
