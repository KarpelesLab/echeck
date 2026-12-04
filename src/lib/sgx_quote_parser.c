#include "echeck.h"
#include "echeck_internal.h"
#include "sgx_quote_parser.h"
#include <stdlib.h>
#include <string.h>
#include <limits.h>

/* All OpenSSL functions are accessed through openssl_runtime.h now */

/* Extract SGX quote extension from a certificate */
int extract_sgx_quote(void *cert_ptr, sgx_quote_buffer_t *quote_buffer) {
    X509 *cert = (X509 *)cert_ptr;
    int i, nid, ext_count;
    X509_EXTENSION *ext = NULL;
    ASN1_OCTET_STRING *ext_data = NULL;


    /* Initialize output */
    quote_buffer->data = NULL;
    quote_buffer->length = 0;

    /* Register the SGX OID (returns existing NID if already registered) */
    nid = OBJ_create(SGX_QUOTE_OID, "SGXQuote", "Intel SGX Quote Extension");
    if (nid == NID_undef) {
        /* NID_undef only returned on actual errors, not for already-registered OIDs */
        print_openssl_error("Failed to register SGX Quote OID");
        return 0;
    }


    /* Get the number of extensions */
    ext_count = X509_get_ext_count(cert);

    if (ext_count <= 0) {
        fprintf(stderr, "No extensions found in certificate\n");
        return 0;
    }

    /* Look for the SGX quote extension */
    for (i = 0; i < ext_count; i++) {
        ext = X509_get_ext(cert, i);
        if (!ext) {
            continue;
        }


        /* Check if this is the SGX quote extension */
        ASN1_OBJECT *obj = X509_EXTENSION_get_object(ext);
        int ext_nid = OBJ_obj2nid(obj);

        if (ext_nid == nid) {
            /* Get the extension data */
            ext_data = X509_EXTENSION_get_data(ext);
            if (!ext_data) {
                fprintf(stderr, "SGX quote extension found but data is empty\n");
                return 0;
            }


            /* Get the raw data from the extension */
            
            const unsigned char *raw_data = ASN1_STRING_get0_data(ext_data);
            int raw_len = ASN1_STRING_length(ext_data);

            /* Check if we have at least enough data for the header */
            if (raw_len < (int)sizeof(sgx_quote_header_t)) {
                fprintf(stderr, "SGX quote data too short for header: %d bytes\n", raw_len);
                return 0;
            }

            /* Parse the header using extract_uint32 for alignment-safe access
             * on strict-alignment architectures (e.g., ARM). The struct is packed
             * (#pragma pack(push, 1)) and raw_data may not be properly aligned. */
            sgx_quote_header_t *header = (sgx_quote_header_t *)raw_data;
            uint32_t header_version = extract_uint32((uint8_t*)&header->version);
            uint32_t header_type = extract_uint32((uint8_t*)&header->type);
            uint32_t quote_size = extract_uint32((uint8_t*)&header->size);
            uint32_t reserved = extract_uint32((uint8_t*)&header->reserved);
            (void)header_version; /* Suppress unused variable warning */
            (void)header_type;
            (void)reserved;

            /* Process header information */

            /* Header information parsed (not printed in the updated Unix-like version) */

            /* Verify the size makes sense - reject if header claims more data than available */
            if (quote_size > raw_len - sizeof(sgx_quote_header_t)) {
                fprintf(stderr, "Error: SGX quote size in header (%u) exceeds available data (%zu)\n",
                        quote_size, raw_len - sizeof(sgx_quote_header_t));
                return 0;
            }

            /* Allocate memory for the quote data (excluding the header) */
            quote_buffer->length = quote_size;
            if (quote_size > 0) {
                quote_buffer->data = (unsigned char *)malloc(quote_buffer->length);
                if (!quote_buffer->data) {
                    fprintf(stderr, "Memory allocation failed\n");
                    return 0;
                }

                /* Copy just the quote data (after the header) */
                memcpy(quote_buffer->data, raw_data + sizeof(sgx_quote_header_t), quote_buffer->length);
            } else {
                fprintf(stderr, "ERROR: Zero or negative quote size: %u\n", quote_size);
                quote_buffer->data = NULL;
                return 0;
            }
            
            return 1;
        }
    }
    
    /* SGX quote extension not found */
    return 0;
}
