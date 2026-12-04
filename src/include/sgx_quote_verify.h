#ifndef SGX_QUOTE_VERIFY_H
#define SGX_QUOTE_VERIFY_H

/* Include centralized OpenSSL header */
#include "echeck_openssl.h"
#include "quote_format.h"

/* Using echeck_verification_result_t from public API */
typedef echeck_verification_result_t sgx_verification_result_t;

/* Verify the quote format, measurements and ECDSA signature */
int verify_sgx_quote(const dcap_quote_t *quote, echeck_verification_result_t *result);

/* Verify that the quote's report data matches a certificate public key hash */
int verify_report_data(const dcap_quote_t *quote, const unsigned char *pubkey_hash,
                       unsigned int pubkey_hash_len);

#endif /* SGX_QUOTE_VERIFY_H */
