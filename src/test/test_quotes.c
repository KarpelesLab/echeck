/*
 * Library tests for the raw DCAP quotes in test/quotes/.
 *
 * Usage: test_quotes <quote.dat>...
 *
 * For every quote: it parses and verifies at VALID_AT; tampering with the signed
 * region or the QE report makes verification fail; verification fails outside
 * the certificate validity period; header fields outside the supported set are
 * rejected; SGX-only and TDX-only API functions refuse the other kind of quote.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "echeck.h"

/* 2027-01-01T00:00:00Z, see test/quotes/expected.json */
#define VALID_AT ((time_t)1798761600)
/* 2036-01-01T00:00:00Z, after every PCK certificate has expired */
#define EXPIRED_AT ((time_t)2082758400)

#define MAX_QUOTE_SIZE (1024 * 1024)

static int failures = 0;

#define CHECK(cond, name, what) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s: %s\n", (name), (what)); failures++; } \
} while (0)

static unsigned char *read_file(const char *path, size_t *size) {
    FILE *f = fopen(path, "rb");
    unsigned char *buf;
    if (!f) return NULL;
    buf = (unsigned char *)malloc(MAX_QUOTE_SIZE);
    if (!buf) { fclose(f); return NULL; }
    *size = fread(buf, 1, MAX_QUOTE_SIZE, f);
    fclose(f);
    return buf;
}

static int verify_bytes(const unsigned char *data, size_t size) {
    echeck_verification_result_t result;
    echeck_quote_t *q = echeck_parse_quote(data, size);
    int ok;
    if (!q) return 0;
    ok = echeck_verify_quote_standalone(q, &result);
    echeck_free_quote(q);
    return ok;
}

static void set16(unsigned char *p, unsigned v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
static void set32(unsigned char *p, unsigned long v) {
    p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24);
}

static void test_quote(const char *path) {
    size_t size = 0;
    unsigned char *data = read_file(path, &size);
    unsigned char *copy;
    echeck_quote_t *q;
    echeck_quote_details_t d;
    echeck_quote_info_t info;
    echeck_td_info_t td;
    echeck_verification_result_t result;
    size_t body_off, signed_len, qe_report_off;
    unsigned long sig_len;
    int is_tdx;
    unsigned char mrtd[48];
    unsigned char m32[32];

    if (!data || size == 0) {
        fprintf(stderr, "FAIL %s: cannot read\n", path);
        failures++;
        free(data);
        return;
    }
    copy = (unsigned char *)malloc(size);
    if (!copy) { free(data); failures++; return; }

    /* Valid quote */
    echeck_set_verification_time(VALID_AT);
    q = echeck_parse_quote(data, size);
    CHECK(q != NULL, path, "parse");
    if (!q) { free(data); free(copy); return; }
    CHECK(echeck_verify_quote_standalone(q, &result) == 1, path, "standalone verification");
    CHECK(result.signature_valid && result.cert_chain_valid, path, "result flags");
    CHECK(echeck_get_quote_details(q, &d) == 1, path, "details");
    is_tdx = d.tee_type == ECHECK_TEE_TYPE_TDX;

    if (is_tdx) {
        CHECK(echeck_get_quote_info(q, &info) == 0, path, "get_quote_info must fail on TDX");
        memset(m32, 0, sizeof(m32));
        CHECK(echeck_verify_quote_measurements(q, m32, NULL) == 0, path, "MRENCLAVE check must fail on TDX");
        CHECK(echeck_get_td_info(q, &td) == 1, path, "get_td_info");
        CHECK(memcmp(td.report_data, d.report_data, 64) == 0, path, "TD report data");
        CHECK(td.has_td15 == (d.body_type == ECHECK_BODY_TYPE_TD15 || d.body_type == ECHECK_BODY_TYPE_TD15_EX),
              path, "has_td15");
        memcpy(mrtd, td.mr_td, 48);
        CHECK(echeck_verify_td_measurements(q, mrtd) == 1, path, "correct MRTD");
        mrtd[47] ^= 1;
        CHECK(echeck_verify_td_measurements(q, mrtd) == 0, path, "wrong MRTD");
    } else {
        CHECK(echeck_get_td_info(q, &td) == 0, path, "get_td_info must fail on SGX");
        CHECK(echeck_get_quote_info(q, &info) == 1, path, "get_quote_info");
        CHECK(echeck_verify_quote_measurements(q, info.mr_enclave, info.mr_signer) == 1, path, "measurements");
        memset(mrtd, 0, sizeof(mrtd));
        CHECK(echeck_verify_td_measurements(q, mrtd) == 0, path, "MRTD check must fail on SGX");
    }

    /* Outside the certificate validity period */
    echeck_set_verification_time(EXPIRED_AT);
    CHECK(echeck_verify_quote_standalone(q, &result) == 0, path, "expired chain must fail");
    echeck_set_verification_time(VALID_AT);
    echeck_free_quote(q);

    /* Locate the signature data */
    body_off = d.version == 5 ? 54 : 48;
    signed_len = body_off + (d.body_type == ECHECK_BODY_TYPE_SGX ? 384 :
                             d.body_type == ECHECK_BODY_TYPE_TD10 ? 584 :
                             d.body_type == ECHECK_BODY_TYPE_TD15 ? 648 : 885);
    sig_len = (unsigned long)data[signed_len] | ((unsigned long)data[signed_len + 1] << 8) |
              ((unsigned long)data[signed_len + 2] << 16) | ((unsigned long)data[signed_len + 3] << 24);
    qe_report_off = signed_len + 4 + 128 + (d.version == 3 ? 0 : 6);

    /* Tampered header, body and QE report */
    memcpy(copy, data, size); copy[10] ^= 1;               /* PCE SVN */
    CHECK(!verify_bytes(copy, size), path, "tampered header must fail");
    memcpy(copy, data, size); copy[body_off + 100] ^= 1;   /* body */
    CHECK(!verify_bytes(copy, size), path, "tampered body must fail");
    memcpy(copy, data, size); copy[signed_len + 4 + 70] ^= 1; /* attestation key */
    CHECK(!verify_bytes(copy, size), path, "tampered attestation key must fail");
    memcpy(copy, data, size); copy[qe_report_off + 10] ^= 1; /* QE report */
    CHECK(!verify_bytes(copy, size), path, "tampered QE report must fail");

    /* Malformed or unsupported quotes must not parse */
    CHECK(echeck_parse_quote(data, signed_len + 2) == NULL, path, "truncated quote");
    CHECK(echeck_parse_quote(data, signed_len + 4 + sig_len - 1) == NULL, path, "truncated signature data");
    memcpy(copy, data, size); set16(copy, 2);
    CHECK(echeck_parse_quote(copy, size) == NULL, path, "version 2");
    memcpy(copy, data, size); set16(copy, 6);
    CHECK(echeck_parse_quote(copy, size) == NULL, path, "version 6");
    memcpy(copy, data, size); set16(copy + 2, 3);
    CHECK(echeck_parse_quote(copy, size) == NULL, path, "attestation key type 3");
    if (d.version >= 4) {
        memcpy(copy, data, size); set32(copy + 4, 0x12);
        CHECK(echeck_parse_quote(copy, size) == NULL, path, "unknown TEE type");
        memcpy(copy, data, size); set32(copy + 4, is_tdx ? 0 : 0x81);
        CHECK(echeck_parse_quote(copy, size) == NULL || d.version == 4, path, "mismatched TEE type");
    }
    if (d.version == 5) {
        memcpy(copy, data, size); set16(copy + 48, 9);
        CHECK(echeck_parse_quote(copy, size) == NULL, path, "unknown body type");
        memcpy(copy, data, size); set32(copy + 50, 600);
        CHECK(echeck_parse_quote(copy, size) == NULL, path, "wrong body size");
    }

    free(copy);
    free(data);
    printf("ok   %s (v%u, %s, body type %u)\n", path, d.version, is_tdx ? "TDX" : "SGX", d.body_type);
}

int main(int argc, char *argv[]) {
    int i;

    if (argc < 2) {
        fprintf(stderr, "Usage: %s <quote.dat>...\n", argv[0]);
        return 2;
    }
    if (!echeck_initialize()) {
        fprintf(stderr, "Failed to initialize OpenSSL\n");
        return 2;
    }
    CHECK(echeck_parse_quote(NULL, 0) == NULL, "api", "NULL quote");

    for (i = 1; i < argc; i++) {
        test_quote(argv[i]);
    }

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("all checks passed\n");
    return 0;
}
