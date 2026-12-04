# DCAP quote test vectors

Real Intel DCAP quotes (ECDSA P-256 attestation key) used by the C, Go and
Rust test suites. Every quote verifies, independently of echeck, with:
ECDSA signature over the quote, QE report signed by the PCK certificate,
QE report data binding of the attestation key, and a PCK certificate chain to
the Intel SGX Root CA. All chains are valid at 2027-01-01T00:00:00Z
(`valid_at` in `expected.json`), which tests use as the verification time.

`expected.json` lists the parsed header and body fields of each quote.

| File | Version | TEE | Body | Notes | Source |
|---|---|---|---|---|---|
| `sgx-v3.dat` | 3 | SGX | SGX enclave report (384) | | dcap-qvl `sample/sgx_quote` |
| `tdx-v4.dat` | 4 | TDX | TD report 1.0 (584) | 70 trailing bytes | dcap-qvl `sample/tdx_quote` |
| `tdx-v4-tappd.dat` | 4 | TDX | TD report 1.0 (584) | 70 trailing bytes | dcap-qvl `sample/quote-from-tappd.hex` (hex-decoded) |
| `tdx-v4-spr-e4.dat` | 4 | TDX | TD report 1.0 (584) | 39 trailing bytes | go-tdx-guest `testing/testdata/tdx_prod_quote_SPR_E4.dat` |
| `tdx-v5-td15.dat` | 5 | TDX | TD report 1.5 (648) | | dcap-qvl `sample/tdx_quote_outdated` |
| `tdx-v5-td15-b.dat` | 5 | TDX | TD report 1.5 (648) | | go-tdx-guest `testing/testdata/quote_sample_v5.dat` |
| `tdx-v5-td15ex.dat` | 5 | TDX | TD report 1.5 extended (885) | | dcap-qvl `sample/tdx_quote_td15ex` |

Some TDX quotes are followed by zero padding after the signature data; parsers
must accept and ignore trailing bytes.

No public SGX v4/v5 quote was found; those layouts are covered by the format
description in [`docs/QUOTE_FORMATS.md`](../../docs/QUOTE_FORMATS.md) only.

## Sources and licenses

- [Phala-Network/dcap-qvl](https://github.com/Phala-Network/dcap-qvl) at
  `a14abdc5d110b3098b5ecb82e5dc828eff140297`, MIT License, see
  [`LICENSE-dcap-qvl`](LICENSE-dcap-qvl).
- [google/go-tdx-guest](https://github.com/google/go-tdx-guest) at
  `e38a164ba10ea0d4f8ec5411e121fca73c8c47e7`, Apache License 2.0, see
  [`LICENSE-go-tdx-guest`](LICENSE-go-tdx-guest). Files are unmodified.
