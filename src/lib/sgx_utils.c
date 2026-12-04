#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>

#include "echeck.h"
#include "echeck_internal.h"
#include "sgx_utils.h"
/* OpenSSL headers are accessed through openssl_runtime.h included in common.h */

/* Dump a buffer (first 32 bytes) in verbose mode */
void dump_buffer(const char *name, const unsigned char *data, size_t len) {
    if (is_verbose_mode()) {
        fprintf(stderr, "%s (%zu bytes): ", name, len);
        for (size_t i = 0; i < len && i < 32; i++) {
            fprintf(stderr, "%02x", data[i]);
        }
        if (len > 32) fprintf(stderr, "...");
        fprintf(stderr, "\n");
    }
}

/* Build a P-256 public key from raw x || y coordinates (64 bytes, big-endian).
 * The point is validated to be on the curve. */
int ec_pubkey_from_xy(const uint8_t *xy, EVP_PKEY **out_key) {
    if (!xy || !out_key) {
        fprintf(stderr, "Invalid parameters for public key construction\n");
        return 0;
    }

    /* Create EVP_PKEY context for creating keys with the modern API */
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!ctx) {
        print_openssl_error("Failed to create EVP_PKEY_CTX");
        return 0;
    }
    
    /* Initialize key generation parameters */
    if (EVP_PKEY_paramgen_init(ctx) != 1) {
        print_openssl_error("Failed to initialize paramgen");
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }
    
    /* Set curve to P-256 (same as NID_X9_62_prime256v1) */
    if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) != 1) {
        print_openssl_error("Failed to set curve parameters");
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }
    
    /* Generate parameters */
    EVP_PKEY *params = NULL;
    if (EVP_PKEY_paramgen(ctx, &params) != 1) {
        print_openssl_error("Failed to generate parameters");
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }
    
    /* Create a new EVP_PKEY for the final key */
    EVP_PKEY *pkey = EVP_PKEY_new();
    if (!pkey) {
        print_openssl_error("Failed to create EVP_PKEY");
        EVP_PKEY_free(params);
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }
    
    /* Clean up the parameter generation context */
    EVP_PKEY_CTX_free(ctx);
    
    /* Now we need to set the public key data */
    /* For OpenSSL 3.0+, we'll use the low-level APIs to set the key data */
    
    /* Create a temporary EC_KEY structure */
    /* Note: We're still using the deprecated EC_KEY functions here because
     * OpenSSL 3.0 doesn't yet provide a simple way to set raw coordinates
     * without using the EC_KEY API. In a future version, this should be
     * replaced with the newer APIs once they're available. */
    EC_KEY *ec_key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (!ec_key) {
        print_openssl_error("Failed to create temporary EC_KEY");
        EVP_PKEY_free(pkey);
        EVP_PKEY_free(params);
        return 0;
    }
    
    /* Convert the raw X and Y coordinates to BIGNUMs */
    BIGNUM *x = BN_bin2bn(xy, 32, NULL);
    BIGNUM *y = BN_bin2bn(xy + 32, 32, NULL);
    
    if (!x || !y) {
        print_openssl_error("Failed to convert key coordinates to BIGNUMs");
        if (x) BN_free(x);
        if (y) BN_free(y);
        EC_KEY_free(ec_key);
        EVP_PKEY_free(pkey);
        EVP_PKEY_free(params);
        return 0;
    }
    
    /* Set the public key coordinates
     * EC_KEY_set_public_key_affine_coordinates validates the point is on the curve */
    if (EC_KEY_set_public_key_affine_coordinates(ec_key, x, y) != 1) {
        print_openssl_error("Failed to set EC key coordinates - invalid point");
        BN_free(x);
        BN_free(y);
        EC_KEY_free(ec_key);
        EVP_PKEY_free(pkey);
        EVP_PKEY_free(params);
        return 0;
    }

    /* Perform explicit key validation for defense-in-depth
     * This checks: point is on curve, not at infinity, and in correct subgroup */
    if (EC_KEY_check_key(ec_key) != 1) {
        print_openssl_error("EC key validation failed - malformed public key");
        BN_free(x);
        BN_free(y);
        EC_KEY_free(ec_key);
        EVP_PKEY_free(pkey);
        EVP_PKEY_free(params);
        return 0;
    }

    /* Set the EC_KEY into the EVP_PKEY */
    if (EVP_PKEY_set1_EC_KEY(pkey, ec_key) != 1) {
        print_openssl_error("Failed to set EC key in EVP_PKEY");
        BN_free(x);
        BN_free(y);
        EC_KEY_free(ec_key);
        EVP_PKEY_free(pkey);
        EVP_PKEY_free(params);
        return 0;
    }
    
    /* Clean up */
    BN_free(x);
    BN_free(y);
    EC_KEY_free(ec_key);
    EVP_PKEY_free(params);
    
    /* Set the output parameter */
    *out_key = pkey;
    return 1;
}


/* Verify an ECDSA P-256 signature (r || s, 64 bytes) over SHA-256(message) */
int verify_ecdsa_p256_rs(const uint8_t *message, size_t message_len,
                         const uint8_t *sig_rs, EVP_PKEY *pubkey) {
    unsigned char hash[SHA256_DIGEST_LENGTH];

    if (!message || !sig_rs || !pubkey) {
        return 0;
    }
    if (!SHA256(message, message_len, hash)) {
        print_openssl_error("Failed to compute SHA-256");
        return 0;
    }
    return verify_quote_signature_raw(hash, SHA256_DIGEST_LENGTH, sig_rs, 32, sig_rs + 32, 32, pubkey);
}

/* Verify the quote signature (signed region) with the attestation key in the quote */
int verify_quote_ecdsa_signature(const dcap_quote_t *quote) {
    EVP_PKEY *attest_key = NULL;
    int result;

    if (!quote || !quote->attest_key || !quote->quote_sig) {
        return 0;
    }
    if (!ec_pubkey_from_xy(quote->attest_key, &attest_key)) {
        fprintf(stderr, "Error: Invalid attestation public key in quote\n");
        return 0;
    }
    dump_buffer("Quote signature", quote->quote_sig, 64);
    /* The signed region is the header and body: everything before the signature data length */
    result = verify_ecdsa_p256_rs(quote->data, quote->signed_len,
                                  quote->quote_sig, attest_key);
    EVP_PKEY_free(attest_key);
    return result;
}

/* Verify the QE Report signature with the PCK certificate's public key.
 *
 * The QE Report signature proves that:
 * 1. The QE Report was generated by genuine Intel SGX hardware
 * 2. The PCK certificate (signed by Intel) vouches for this specific QE Report
 * 3. The attestation key hash in the QE Report's report_data is certified by Intel
 */
int verify_qe_report_signature(const dcap_quote_t *quote, EVP_PKEY *pck_pubkey) {
    int result;

    if (!quote || !quote->qe_report || !pck_pubkey) {
        fprintf(stderr, "Invalid parameters for QE report signature verification\n");
        return 0;
    }

    dump_buffer("QE Report signature", quote->qe_report_sig, 64);
    result = verify_ecdsa_p256_rs(quote->qe_report, DCAP_SGX_REPORT_SIZE, quote->qe_report_sig, pck_pubkey);
    if (result) {
        if (is_verbose_mode()) {
            fprintf(stderr, "QE Report signature verification: PASSED\n");
        }
    } else {
        fprintf(stderr, "Error: QE Report signature verification FAILED - signature invalid\n");
    }
    return result;
}

/* Verify that the QE Report's report_data is SHA256(attestation_key || auth_data)
 * followed by 32 zero bytes. This proves the attestation key is bound to the
 * QE Report certified by Intel. */
int verify_qe_report_data(const dcap_quote_t *quote) {
    unsigned char expected_hash[SHA256_DIGEST_LENGTH];
    const uint8_t *qe_report_data;
    EVP_MD_CTX *mdctx;
    int i;

    if (!quote || !quote->qe_report || !quote->attest_key) {
        fprintf(stderr, "Invalid parameters for QE report data verification\n");
        return 0;
    }

    mdctx = EVP_MD_CTX_new();
    if (!mdctx) {
        print_openssl_error("Failed to create hash context for attestation key binding");
        return 0;
    }
    if (EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(mdctx, quote->attest_key, 64) != 1 ||
        (quote->auth_data_len > 0 &&
         EVP_DigestUpdate(mdctx, quote->auth_data, quote->auth_data_len) != 1) ||
        EVP_DigestFinal_ex(mdctx, expected_hash, NULL) != 1) {
        print_openssl_error("Failed to compute attestation key binding hash");
        EVP_MD_CTX_free(mdctx);
        return 0;
    }
    EVP_MD_CTX_free(mdctx);

    qe_report_data = quote->qe_report + SGX_REPORT_REPORTDATA_OFFSET;
    print_hex("Expected hash (SHA256(attest_key||auth_data))", expected_hash, SHA256_DIGEST_LENGTH);
    print_hex("QE Report report_data", qe_report_data, 64);

    /* Constant-time comparison to prevent timing attacks */
    if (CRYPTO_memcmp(expected_hash, qe_report_data, SHA256_DIGEST_LENGTH) != 0) {
        fprintf(stderr, "Error: QE Report report_data does not match expected hash of attestation key\n");
        return 0;
    }
    for (i = SHA256_DIGEST_LENGTH; i < 64; i++) {
        if (qe_report_data[i] != 0) {
            fprintf(stderr, "Error: QE Report report_data has non-zero padding\n");
            return 0;
        }
    }

    if (is_verbose_mode()) {
        fprintf(stderr, "QE Report data verification: PASSED (attestation key is properly bound)\n");
    }
    return 1;
}

/* Verify ECDSA signature with extracted key and quote hash */
int verify_quote_signature_raw(const unsigned char *quote_hash, unsigned int quote_hash_len,
                             const unsigned char *sig_r, unsigned int sig_r_len,
                             const unsigned char *sig_s, unsigned int sig_s_len,
                             EVP_PKEY *pubkey) {
    /* For SGX quote signatures, we need to convert the r,s components to a DER-encoded
     * signature that OpenSSL can process, and then verify it against the quote hash */
    
    /* We'll try both verification methods: traditional EC_KEY and modern EVP */
    int result = 0;
    
    /* Method 1: Using low-level EC_KEY functions */
    /* This is less preferred but provides a fallback if the EVP method doesn't work */
    
    /* Create a temporary ECDSA_SIG object */
    ECDSA_SIG *sig = ECDSA_SIG_new();
    if (!sig) {
        print_openssl_error("Failed to create ECDSA_SIG");
        return 0;
    }
    
    /* Validate lengths before passing to BN_bin2bn (takes int, not unsigned int) */
    if (sig_r_len > INT_MAX || sig_s_len > INT_MAX) {
        fprintf(stderr, "Error: signature component length exceeds INT_MAX\n");
        ECDSA_SIG_free(sig);
        return 0;
    }

    /* Set the R and S components */
    BIGNUM *r = BN_bin2bn(sig_r, (int)sig_r_len, NULL);
    BIGNUM *s = BN_bin2bn(sig_s, (int)sig_s_len, NULL);
    
    if (!r || !s) {
        print_openssl_error("Failed to convert signature components to BIGNUMs");
        if (r) BN_free(r);
        if (s) BN_free(s);
        ECDSA_SIG_free(sig);
        return 0;
    }
    
    /* Set the signature components in the ECDSA_SIG object */
    if (ECDSA_SIG_set0(sig, r, s) != 1) {
        print_openssl_error("Failed to set signature components");
        BN_free(r);
        BN_free(s);
        ECDSA_SIG_free(sig);
        return 0;
    }
    
    /* Convert the ECDSA_SIG to DER format for the second method */
    unsigned char *sig_der = NULL;
    int sig_der_len = i2d_ECDSA_SIG(sig, &sig_der);
    
    /* Method 2: Using EC_KEY_get1_EC_KEY and ECDSA_do_verify */
    /* This is deprecated in OpenSSL 3.0 but more reliable for our specific case */
    /* We're knowingly working with the deprecated API here as a fallback */
    EC_KEY *ec_key = EVP_PKEY_get1_EC_KEY(pubkey);
    if (ec_key) {
        /* Verify the signature directly using ECDSA_do_verify */
        int ec_result = ECDSA_do_verify(quote_hash, quote_hash_len, sig, ec_key);
        
        if (ec_result == 1) {
            result = 1;
        } else if (ec_result == 0) {
            /* We'll fall back to the EVP method if available */
        } else {
            print_openssl_error("Error during ECDSA signature verification (EC_KEY method)");
        }
        
        /* Clean up EC_KEY */
        EC_KEY_free(ec_key);
    }
    
    /* If the first method didn't produce a positive result and we have a valid DER signature, 
       try the second method */
    if (!result && sig_der != NULL && sig_der_len > 0) {
        /* Method 3: Using EVP APIs */
        EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();
        if (md_ctx) {
            /* Initialize the verification operation */
            if (EVP_DigestVerifyInit(md_ctx, NULL, EVP_sha256(), NULL, pubkey) == 1) {
                /* Update the verification context */
                if (EVP_DigestVerifyUpdate(md_ctx, quote_hash, quote_hash_len) == 1) {
                    /* Verify the signature */
                    int evp_result = EVP_DigestVerifyFinal(md_ctx, sig_der, sig_der_len);
                    
                    if (evp_result == 1) {
                        result = 1;
                    } else if (evp_result == 0) {
                        /* EVP verification failed */
                    } else {
                        print_openssl_error("Error during ECDSA signature verification (EVP method)");
                    }
                }
            }
            
            /* Clean up */
            EVP_MD_CTX_free(md_ctx);
        }
    }
    
    /* Clean up */
    if (sig_der) OPENSSL_free(sig_der);
    ECDSA_SIG_free(sig);
    
    /* Return the verification result */
    return result;
}