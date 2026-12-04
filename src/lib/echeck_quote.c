#include "echeck.h"
#include "echeck_internal.h"
#include "echeck_quote.h"
#include "sgx_quote_parser.h"
#include "sgx_quote_verify.h"
#include "sgx_cert_verify.h"
#include "ca.h"  /* For get_trusted_ca_stack() */
#include <stdlib.h>
#include <string.h>
/* Don't include direct OpenSSL headers when we have runtime loading */

/**
 * Create a new quote structure from raw data: the data is copied and parsed.
 */
echeck_quote_t* echeck_quote_create(const unsigned char *data, size_t size) {
    const char *error = NULL;
    echeck_quote_t *quote;

    if (!data || size == 0) {
        return NULL;
    }

    quote = (echeck_quote_t*)malloc(sizeof(echeck_quote_t));
    if (!quote) {
        return NULL;
    }

    quote->data = (unsigned char*)malloc(size);
    if (!quote->data) {
        free(quote);
        return NULL;
    }
    memcpy(quote->data, data, size);
    quote->data_size = size;

    if (!dcap_parse_quote(quote->data, quote->data_size, &quote->parsed, &error)) {
        fprintf(stderr, "Error: Invalid quote: %s\n", error ? error : "parse error");
        echeck_quote_free(quote);
        return NULL;
    }

    return quote;
}

/**
 * Free a quote structure
 */
void echeck_quote_free(echeck_quote_t *quote) {
    if (quote) {
        if (quote->data) {
            free(quote->data);
        }
        free(quote);
    }
}

/**
 * Public API implementation
 */

ECHECK_API echeck_quote_t* echeck_extract_quote(void *cert) {
    if (!cert) {
        return NULL;
    }

    /* Extract the quote from the certificate extension */
    sgx_quote_buffer_t buffer = {NULL, 0};
    if (!extract_sgx_quote(cert, &buffer)) {
        return NULL;
    }

    /* Create a new quote structure */
    echeck_quote_t *quote = echeck_quote_create(buffer.data, buffer.length);

    /* Free the temporary buffer */
    free(buffer.data);

    return quote;
}

ECHECK_API echeck_quote_t* echeck_parse_quote(const uint8_t *data, size_t size) {
    return echeck_quote_create(data, size);
}

ECHECK_API void echeck_free_quote(echeck_quote_t *quote) {
    echeck_quote_free(quote);
}

ECHECK_API int echeck_get_quote_info(echeck_quote_t *quote, echeck_quote_info_t *info) {
    const uint8_t *body;

    if (!quote || !info || dcap_is_td(&quote->parsed)) {
        return 0;
    }

    body = quote->parsed.body;
    memcpy(info->mr_enclave, body + SGX_REPORT_MRENCLAVE_OFFSET, 32);
    memcpy(info->mr_signer, body + SGX_REPORT_MRSIGNER_OFFSET, 32);
    info->isv_prod_id = extract_uint16(body + SGX_REPORT_ISVPRODID_OFFSET);
    info->isv_svn = extract_uint16(body + SGX_REPORT_ISVSVN_OFFSET);

    return 1;
}

ECHECK_API int echeck_get_quote_details(echeck_quote_t *quote, echeck_quote_details_t *details) {
    if (!quote || !details) {
        return 0;
    }

    memset(details, 0, sizeof(*details));
    details->version = quote->parsed.version;
    details->att_key_type = quote->parsed.att_key_type;
    details->tee_type = quote->parsed.tee_type;
    details->body_type = quote->parsed.body_type;
    details->qe_svn = quote->parsed.qe_svn;
    details->pce_svn = quote->parsed.pce_svn;
    memcpy(details->report_data, quote->parsed.report_data, 64);

    return 1;
}

ECHECK_API int echeck_get_td_info(echeck_quote_t *quote, echeck_td_info_t *info) {
    const uint8_t *body;
    int i;

    if (!quote || !info || !dcap_is_td(&quote->parsed)) {
        return 0;
    }

    body = quote->parsed.body;
    memset(info, 0, sizeof(*info));
    memcpy(info->tee_tcb_svn, body + TD_REPORT_TEE_TCB_SVN_OFFSET, 16);
    memcpy(info->mr_seam, body + TD_REPORT_MRSEAM_OFFSET, 48);
    memcpy(info->mr_signer_seam, body + TD_REPORT_MRSIGNERSEAM_OFFSET, 48);
    memcpy(info->seam_attributes, body + TD_REPORT_SEAM_ATTR_OFFSET, 8);
    memcpy(info->td_attributes, body + TD_REPORT_TD_ATTR_OFFSET, 8);
    memcpy(info->xfam, body + TD_REPORT_XFAM_OFFSET, 8);
    memcpy(info->mr_td, body + TD_REPORT_MRTD_OFFSET, 48);
    memcpy(info->mr_config_id, body + TD_REPORT_MRCONFIGID_OFFSET, 48);
    memcpy(info->mr_owner, body + TD_REPORT_MROWNER_OFFSET, 48);
    memcpy(info->mr_owner_config, body + TD_REPORT_MROWNERCONFIG_OFFSET, 48);
    for (i = 0; i < 4; i++) {
        memcpy(info->rtmr[i], body + TD_REPORT_RTMR0_OFFSET + 48 * i, 48);
    }
    memcpy(info->report_data, body + TD_REPORT_REPORTDATA_OFFSET, 64);

    if (quote->parsed.body_type == DCAP_BODY_TYPE_TD15 ||
        quote->parsed.body_type == DCAP_BODY_TYPE_TD15_EX) {
        info->has_td15 = 1;
        memcpy(info->tee_tcb_svn2, body + TD_REPORT_TEE_TCB_SVN2_OFFSET, 16);
        memcpy(info->mr_service_td, body + TD_REPORT_MRSERVICETD_OFFSET, 48);
    }

    return 1;
}

ECHECK_API int echeck_verify_quote_measurements(echeck_quote_t *quote,
                                        const uint8_t *expected_mrenclave,
                                        const uint8_t *expected_mrsigner) {
    if (!quote || (!expected_mrenclave && !expected_mrsigner)) {
        return 0;
    }

    /* MRENCLAVE / MRSIGNER only exist in SGX quotes */
    if (dcap_is_td(&quote->parsed)) {
        return 0;
    }

    /* Use constant-time comparison to prevent timing attacks */
    if (expected_mrenclave) {
        if (CRYPTO_memcmp(quote->parsed.body + SGX_REPORT_MRENCLAVE_OFFSET, expected_mrenclave, 32) != 0) {
            return 0;
        }
    }

    if (expected_mrsigner) {
        if (CRYPTO_memcmp(quote->parsed.body + SGX_REPORT_MRSIGNER_OFFSET, expected_mrsigner, 32) != 0) {
            return 0;
        }
    }

    return 1;
}

ECHECK_API int echeck_verify_td_measurements(echeck_quote_t *quote, const uint8_t *expected_mrtd) {
    if (!quote || !expected_mrtd || !dcap_is_td(&quote->parsed)) {
        return 0;
    }

    /* Use constant-time comparison to prevent timing attacks */
    return CRYPTO_memcmp(quote->parsed.body + TD_REPORT_MRTD_OFFSET, expected_mrtd, 48) == 0;
}

ECHECK_API void echeck_free_certificate(void *cert) {
    if (cert) {
        X509_free((X509*)cert);
    }
}

/* Quote signature, PCK chain and attestation key checks. Fills result; the
 * report_data_matches_cert flag is left to the caller. Returns 1 if all passed. */
static int verify_quote_core(echeck_quote_t *quote, echeck_verification_result_t *result) {
    const dcap_quote_t *parsed = &quote->parsed;
    int verify_result = verify_sgx_quote(parsed, result);
    int cert_chain_valid = 0;
    int attest_key_valid = 0;

    if (!verify_result) {
        result->valid = 0;
        return 0;
    }

    /* Certificate chain verification - very important for security! */
    STACK_OF(X509) *ca_stack = get_trusted_ca_stack();
    if (!ca_stack) {
        result->error_message = "Failed to load trusted CA certificates";
        result->valid = 0;
        return 0;
    }

    sgx_cert_verification_result_t cert_result = {0};

    if (extract_pck_cert_chain(parsed, &cert_result)) {
        if (verify_pck_cert_chain_internal(&cert_result, ca_stack)) {
            cert_chain_valid = 1;
            result->cert_chain_valid = 1;

            if (verify_attestation_key_internal(parsed, &cert_result)) {
                attest_key_valid = 1;
            } else {
                result->error_message = "Attestation key verification failed";
            }
        } else {
            result->error_message = "Certificate chain verification failed";
        }
        free_cert_verification_result(&cert_result);
    } else {
        result->error_message = "Failed to extract PCK certificate chain";
    }

    sk_X509_pop_free(ca_stack, X509_free);

    if (is_verbose_mode()) {
        fprintf(stderr, "Final validation components:\n");
        fprintf(stderr, "  - Quote verification: %d\n", verify_result);
        fprintf(stderr, "  - Certificate chain valid: %d\n", cert_chain_valid);
        fprintf(stderr, "  - Attestation key valid: %d\n", attest_key_valid);
    }

    return verify_result && cert_chain_valid && attest_key_valid;
}

ECHECK_API int echeck_verify_quote_standalone(echeck_quote_t *quote, echeck_verification_result_t *result) {
    if (!quote || !result) {
        return 0;
    }

    memset(result, 0, sizeof(echeck_verification_result_t));
    result->valid = verify_quote_core(quote, result);
    return result->valid;
}

ECHECK_API int echeck_verify_quote(void *cert_ptr, echeck_quote_t *quote, echeck_verification_result_t *result) {
    if (!cert_ptr || !quote || !result) {
        return 0;
    }

    X509 *cert = (X509 *)cert_ptr;

    memset(result, 0, sizeof(echeck_verification_result_t));

    /* Compute the hash of the certificate's public key (SubjectPublicKeyInfo DER) */
    unsigned char pubkey_hash[SHA256_DIGEST_LENGTH];
    EVP_PKEY *pubkey = X509_get_pubkey(cert);
    if (!pubkey) {
        result->error_message = "Failed to get public key from certificate";
        return 0;
    }

    unsigned char *pubkey_data = NULL;
    int pubkey_len = i2d_PUBKEY(pubkey, &pubkey_data);

    if (pubkey_len <= 0 || !pubkey_data) {
        EVP_PKEY_free(pubkey);
        result->error_message = "Failed to serialize public key";
        return 0;
    }

    if (!SHA256(pubkey_data, pubkey_len, pubkey_hash)) {
        OPENSSL_free(pubkey_data);
        EVP_PKEY_free(pubkey);
        result->error_message = "Failed to hash public key";
        return 0;
    }

    OPENSSL_free(pubkey_data);
    EVP_PKEY_free(pubkey);

    /* Verify that the report data matches the certificate's public key hash.
     * Continue even if it doesn't, so raw mode shows the complete result set. */
    result->report_data_matches_cert = verify_report_data(&quote->parsed, pubkey_hash, SHA256_DIGEST_LENGTH);

    if (is_verbose_mode()) {
        fprintf(stderr, "Report data match result: %d\n", result->report_data_matches_cert);
    }

    int core_valid = verify_quote_core(quote, result);

    result->valid = core_valid && result->report_data_matches_cert;
    if (core_valid && !result->report_data_matches_cert) {
        result->error_message = "Report data does not match certificate public key hash";
    }

    if (is_verbose_mode()) {
        fprintf(stderr, "  - Report data matches cert: %d\n", result->report_data_matches_cert);
        fprintf(stderr, "  - Final valid result: %d\n", result->valid);
    }

    return result->valid;
}
