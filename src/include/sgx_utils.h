#ifndef SGX_UTILS_H
#define SGX_UTILS_H

/* Include centralized OpenSSL header */
#include "echeck_openssl.h"
#include "quote_format.h"

/* Debug utility to dump a buffer with a name */
void dump_buffer(const char *name, const unsigned char *data, size_t len);

/* Build a P-256 public key from raw x || y coordinates (64 bytes, big-endian) */
int ec_pubkey_from_xy(const uint8_t *xy, EVP_PKEY **out_key);

/* Verify an ECDSA P-256 signature (r || s, 64 bytes) over SHA-256(message) */
int verify_ecdsa_p256_rs(const uint8_t *message, size_t message_len,
                         const uint8_t *sig_rs, EVP_PKEY *pubkey);

/* Verify the quote signature over the signed region with the quote's attestation key */
int verify_quote_ecdsa_signature(const dcap_quote_t *quote);

/* Verify the QE report signature with the PCK certificate's public key */
int verify_qe_report_signature(const dcap_quote_t *quote, EVP_PKEY *pck_pubkey);

/* Verify that the QE report data binds the attestation key and QE authentication data */
int verify_qe_report_data(const dcap_quote_t *quote);

/* Verify ECDSA signature with extracted key and quote hash */
int verify_quote_signature_raw(const unsigned char *quote_hash, unsigned int quote_hash_len,
                             const unsigned char *sig_r, unsigned int sig_r_len,
                             const unsigned char *sig_s, unsigned int sig_s_len,
                             EVP_PKEY *pubkey);

#endif /* SGX_UTILS_H */
