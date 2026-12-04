#include "echeck.h"
#include "echeck_internal.h"
#include "sgx_quote_verify.h"
#include "sgx_utils.h"
#include <stdlib.h>
#include <string.h>
/* OpenSSL headers are accessed through openssl_runtime.h */

/* Check if a measurement is set (not all zeros) */
static int is_mr_value_valid(const unsigned char *mr_value, size_t size) {
    for (size_t i = 0; i < size; i++) {
        if (mr_value[i] != 0) {
            return 1;
        }
    }
    return 0;
}

/* Verify the quote's own checks: supported format, non-zero measurements and the
 * ECDSA signature over the signed region. The caller initializes result. */
int verify_sgx_quote(const dcap_quote_t *quote, echeck_verification_result_t *result) {
    if (!quote || !result) {
        return 0;
    }

    /* Check 1: quote format. The parser only accepts DCAP v3/v4/v5 ECDSA P-256
     * quotes with a supported TEE and body type. */
    result->checks_performed++;
    result->quote_valid = 1;
    result->checks_passed++;

    /* Checks 2 and 3: the enclave measurements are set. SGX: MRENCLAVE and
     * MRSIGNER. TDX: there is no MRENCLAVE/MRSIGNER, both checks test MRTD. */
    if (dcap_is_td(quote)) {
        result->mr_enclave_valid = is_mr_value_valid(quote->body + TD_REPORT_MRTD_OFFSET, 48);
        result->mr_signer_valid = result->mr_enclave_valid;
    } else {
        result->mr_enclave_valid = is_mr_value_valid(quote->body + SGX_REPORT_MRENCLAVE_OFFSET, 32);
        result->mr_signer_valid = is_mr_value_valid(quote->body + SGX_REPORT_MRSIGNER_OFFSET, 32);
    }
    result->checks_performed += 2;
    result->checks_passed += result->mr_enclave_valid + result->mr_signer_valid;

    /* Check 4: signature data length. The parser rejects quotes whose
     * signature data does not fit, so this always passes for a parsed quote. */
    result->checks_performed++;
    if (quote->sig_data_len > 0) {
        result->checks_passed++;
    }

    /* Check 5: ECDSA signature over the header and body */
    result->checks_performed++;
    if (verify_quote_ecdsa_signature(quote)) {
        result->signature_valid = 1;
        result->checks_passed++;
    } else {
        fprintf(stderr, "Error: Quote ECDSA signature verification failed\n");
        if (!result->error_message) {
            result->error_message = "Quote signature verification failed";
        }
    }

    result->valid = (result->checks_passed == result->checks_performed);
    return result->valid;
}

/* Verify that the report data of the quote body is SHA-256(certificate public key)
 * followed by 32 zero bytes */
int verify_report_data(const dcap_quote_t *quote, const unsigned char *pubkey_hash,
                       unsigned int pubkey_hash_len) {
    const uint8_t *report_data;
    int report_data_valid = 1;

    if (!quote || !quote->report_data || !pubkey_hash) {
        fprintf(stderr, "ERROR: invalid parameters in verify_report_data\n");
        return 0;
    }

    if (pubkey_hash_len != SHA256_DIGEST_LENGTH) {
        fprintf(stderr, "ERROR: Invalid pubkey_hash_len (%u) in verify_report_data, expected %d\n",
                pubkey_hash_len, SHA256_DIGEST_LENGTH);
        return 0;
    }

    report_data = quote->report_data;
    print_hex("Report Data (first 32 bytes)", report_data, SHA256_DIGEST_LENGTH);
    print_hex("Pubkey Hash (32 bytes)", pubkey_hash, SHA256_DIGEST_LENGTH);

    /* Constant-time comparison to prevent timing attacks */
    if (CRYPTO_memcmp(report_data, pubkey_hash, SHA256_DIGEST_LENGTH) != 0) {
        report_data_valid = 0;
        if (is_verbose_mode()) {
            fprintf(stderr, "Report data hash mismatch\n");
        }
    }

    /* Remaining bytes must be zero (padding) */
    for (int i = SHA256_DIGEST_LENGTH; i < 64; i++) {
        if (report_data[i] != 0) {
            report_data_valid = 0;
            if (is_verbose_mode()) {
                fprintf(stderr, "Non-zero padding at position %d: 0x%02x\n", i, report_data[i]);
            }
            break;
        }
    }

    if (is_verbose_mode()) {
        fprintf(stderr, "Report data verification result: %s\n",
                report_data_valid ? "VALID" : "INVALID");
    }

    return report_data_valid;
}
