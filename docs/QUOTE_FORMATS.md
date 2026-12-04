# DCAP quote formats supported by echeck

echeck verifies Intel DCAP quotes signed with an ECDSA P-256 attestation key:

| Quote version | TEE | Body |
|---|---|---|
| 3 | SGX | SGX enclave report (384 bytes) |
| 4 | SGX or TDX | SGX enclave report (384) or TD report 1.0 (584) |
| 5 | SGX or TDX | given by a body descriptor: SGX enclave report, TD report 1.0, 1.5 (648) or 1.5 extended (885) |

Versions 1 and 2 (EPID) are rejected: their signatures can only be checked by
Intel's attestation service, which has been retired.

References:
- Version 3: [Intel SGX ECDSA Quote Library API](https://download.01.org/intel-sgx/sgx-dcap/1.28/linux/docs/Intel_SGX_ECDSA_QuoteLibReference_DCAP_API.pdf), appendix "Quote Format".
- Versions 4 and 5: [Intel TDX DCAP Quoting Library API](https://download.01.org/intel-sgx/sgx-dcap/1.28/linux/docs/Intel_TDX_DCAP_Quoting_Library_API.pdf), appendices A.3 and A.4.
- TD report 1.5 extended (body type 4) is not in the 1.28 PDF; its layout follows
  [dcap-qvl](https://github.com/Phala-Network/dcap-qvl/blob/master/src/quote.rs).

Test vectors: [`test/quotes/`](../test/quotes/README.md).

All integers are little-endian. Offsets are in bytes.

## Layout

### Header (48 bytes, all versions)

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 2 | version | 3, 4 or 5 |
| 2 | 2 | attestation key type | must be 2 (ECDSA-256 with P-256) |
| 4 | 4 | TEE type | v4/v5: `0x00000000` SGX, `0x00000081` TDX. v3: reserved, treated as SGX whatever its value |
| 8 | 2 | QE SVN | |
| 10 | 2 | PCE SVN | |
| 12 | 16 | QE vendor ID | |
| 28 | 20 | user data | |

### Body

- v3: SGX enclave report at offset 48 (body type 1).
- v4: at offset 48, SGX enclave report if TEE type is SGX (body type 1), TD report
  1.0 if TDX (body type 2). Any other TEE type is an error.
- v5: body descriptor at offset 48: body type (u16), body size (u32), then the
  body at offset 54. The size must equal the size of the body type:

  | Body type | Body | Size | TEE type |
  |---|---|---|---|
  | 1 | SGX enclave report | 384 | SGX |
  | 2 | TD report 1.0 | 584 | TDX |
  | 3 | TD report 1.5 | 648 | TDX |
  | 4 | TD report 1.5 extended | 885 | TDX |

  Any other type, a size mismatch, or a TEE type that does not match is an error.

Right after the body: signature data length (u32), then the signature data. The
signature data must fit in the quote; bytes after it are ignored (some TDX quotes
carry zero padding).

The **signed region** is everything before the signature data length field:
`48 + 384` (v3, v4 SGX), `48 + 584` (v4 TDX), `54 + body size` (v5).

### SGX enclave report (384 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 16 | CPU SVN |
| 16 | 4 | MISCSELECT |
| 48 | 16 | attributes |
| 64 | 32 | MRENCLAVE |
| 128 | 32 | MRSIGNER |
| 256 | 2 | ISV product ID |
| 258 | 2 | ISV SVN |
| 320 | 64 | report data |

### TD report 1.0 (584 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 16 | TEE TCB SVN |
| 16 | 48 | MRSEAM |
| 64 | 48 | MRSIGNERSEAM |
| 112 | 8 | SEAM attributes |
| 120 | 8 | TD attributes |
| 128 | 8 | XFAM |
| 136 | 48 | MRTD |
| 184 | 48 | MRCONFIGID |
| 232 | 48 | MROWNER |
| 280 | 48 | MROWNERCONFIG |
| 328 | 48 | RTMR0 |
| 376 | 48 | RTMR1 |
| 424 | 48 | RTMR2 |
| 472 | 48 | RTMR3 |
| 520 | 64 | report data |

TD report 1.5 (648 bytes) appends TEE TCB SVN2 (16 bytes, offset 584) and
MRSERVICETD (48 bytes, offset 600). TD report 1.5 extended (885 bytes) appends 237
more bytes after that (VM index, TD ID, device info, service TD bindings); echeck
keeps them in the raw quote but does not interpret them.

### Signature data

| Offset | Size | Field |
|---|---|---|
| 0 | 64 | ECDSA signature of the signed region (r ‖ s, big-endian) |
| 64 | 64 | attestation public key (x ‖ y, big-endian) |
| 128 | | QE certification data (below) |

**v3**: the QE certification data block starts directly at offset 128.

**v4/v5**: at offset 128, certification data type (u16, must be 6 = "QE report
certification data") and size (u32), followed by the QE certification data block
(which must fit in that size).

QE certification data block:

| Size | Field |
|---|---|
| 384 | QE report (an SGX enclave report) |
| 64 | QE report signature (r ‖ s), by the PCK key |
| 2 | QE authentication data size (n) |
| n | QE authentication data |
| 2 | certification data type, must be 5 (PCK certificate chain) |
| 4 | certification data size (at most 64 KiB) |
| | PCK certificate chain, concatenated PEM, leaf first |

## Verification

Verifying a quote (independently of any certificate):

1. The quote parses as described above (version, attestation key type, TEE
   type and body type supported).
2. The ECDSA P-256 / SHA-256 signature over the signed region verifies with the
   attestation public key.
3. The PCK certificate chain verifies up to the embedded Intel SGX Root CA at the
   verification time (signatures, CA constraints, validity periods).
4. The QE report signature (SHA-256 of the 384-byte QE report) verifies with the
   PCK certificate's P-256 key.
5. The first 32 bytes of the QE report's report data equal
   `SHA-256(attestation public key ‖ QE authentication data)`, and the last 32
   bytes are zero.

Verifying a quote embedded in an X.509 certificate (RA-TLS) additionally checks,
first, that the report data of the quote body (SGX report or TD report) is
`SHA-256(certificate SubjectPublicKeyInfo DER) ‖ 32 zero bytes`.

Not checked: QE identity, TCB status, revocation (these need Intel PCS
collateral), and enclave/TD measurements, which the caller compares.

## API (all three implementations)

| | C | Go | Rust |
|---|---|---|---|
| Parse raw quote | `echeck_parse_quote(data, size)` | `ParseQuote(data)` | `Quote::from_bytes(data)` |
| Verify raw quote | `echeck_verify_quote_standalone(quote, result)` | `q.Verify()`, `q.VerifyAt(t)` | `quote.verify()`, `quote.verify_at(unix)` |
| Verify against certificate | `echeck_verify_quote(cert, quote, result)` | `VerifyQuote(cert, q)` | `verify_quote(pem, &q)`, `verify_quote_at(pem, &q, unix)` |
| Verification time | `echeck_set_verification_time(t)` (0 = now) | `VerifyAt` / `VerifyQuoteAt` | `*_at` functions |
| Header fields | `echeck_get_quote_details()` | `q.Version`, `q.TEEType`, `q.BodyType`, ... | `quote.version`, `quote.tee_type`, `quote.body_type`, ... |
| SGX measurements | `echeck_get_quote_info()` (fails for TDX) | `q.GetQuoteInfo()` / `q.Quote.ReportBody` | `quote.sgx_report()` |
| TD measurements | `echeck_get_td_info()` (fails for SGX) | `q.TDReport` (nil for SGX) | `quote.td_report()` |
| Check MRENCLAVE / MRSIGNER | `echeck_verify_quote_measurements()` (fails for TDX) | `q.VerifyMeasurements()` (false for TDX) | `verify_measurements()` (error for TDX) |
| Check MRTD | `echeck_verify_td_measurements(quote, mrtd)` | `q.VerifyTDMeasurements(mrtd)` | `verify_td_measurements()` |

Constants: TEE type SGX `0x00000000`, TDX `0x00000081`; body types 1 (SGX), 2
(TD 1.0), 3 (TD 1.5), 4 (TD 1.5 extended).

CLI (all three): `--quote` treats the input file as a raw binary quote and skips
the certificate binding check; `--time=<unix seconds>` sets the verification
time; `--mrtd=<96 hex chars>` checks MRTD. For TDX quotes, output shows MRTD,
RTMR0–3 and the other TD report fields instead of MRENCLAVE / MRSIGNER;
`--mrenclave` / `--mrsigner` fail on a TDX quote.
