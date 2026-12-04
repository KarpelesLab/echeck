# echeck

Verify Intel SGX DCAP (ECDSA, version 3) quotes embedded in X.509 certificates,
as used by RA-TLS. Pure Rust, no OpenSSL, no RNG: builds for native targets and
for `wasm32-unknown-unknown` / `wasm32-wasip1`.

Rust port of [echeck](https://github.com/KarpelesLab/echeck) (C and Go).

## What is verified

`verify_quote` checks that:

1. the quote's report data is the SHA-256 hash of the certificate's public key
   (followed by 32 zero bytes), binding the certificate to the enclave;
2. the quote is a version 3 ECDSA quote (other versions are rejected);
3. the quote is signed by its attestation key;
4. the PCK certificate chain in the quote leads to the embedded Intel SGX Root CA,
   with valid ECDSA P-256 signatures, CA constraints and validity periods;
5. the attestation key is certified by the PCK certificate (QE report signature
   and report data binding).

It does **not** check the enclave's identity: compare MRENCLAVE / MRSIGNER
with `verify_measurements`. TCB status and certificate revocation (Intel PCS
collateral) are not checked either.

## Library

```toml
[dependencies]
echeck = { version = "0.1", default-features = false }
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

On `wasm32-unknown-unknown` there is no system clock: use
`verify_quote_at(cert_pem, &quote, unix_time)` with a time supplied by the host.

## CLI

```sh
cargo install echeck

echeck certificate.pem
echeck -v certificate.pem
echeck --json certificate.pem
echeck --mrenclave=<64 hex chars> --mrsigner=<64 hex chars> certificate.pem
cat certificate.pem | echeck -
```

The exit status is 0 if verification (and any measurement check) succeeds, 1 otherwise.

## License

MIT
