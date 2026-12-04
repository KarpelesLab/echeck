#ifndef SGX_QUOTE_PARSER_H
#define SGX_QUOTE_PARSER_H

/* SGX types included via echeck.h */

/* Include centralized OpenSSL header */
#include "echeck_openssl.h"

/* Result structure for quote extraction */
typedef struct {
    unsigned char *data;
    size_t length;
} sgx_quote_buffer_t;

/* Extract SGX quote extension from a certificate */
int extract_sgx_quote(void *cert_ptr, sgx_quote_buffer_t *quote_buffer);

#endif /* SGX_QUOTE_PARSER_H */