/**
 * @file echeck_internal.h
 * @brief Intel SGX Quote Verification Library - Internal API
 *
 * This file contains internal functions and structures used by the library.
 * Not intended for public use.
 */

#ifndef ECHECK_INTERNAL_H
#define ECHECK_INTERNAL_H

#include "echeck.h"
#include "echeck_quote.h"
#include <time.h>

/* Include centralized OpenSSL header */
#include "echeck_openssl.h"

/* Verification time for certificate chains (0 = current time), from common.c */
time_t get_verification_time(void);

/* Internal functions from sgx_utils.c */
void dump_buffer(const char *name, const unsigned char *data, size_t len);

/* Error handling utility (from common.c) */
void print_openssl_error(const char *msg);

/* Utility functions from common.c */
uint32_t extract_uint32(const uint8_t *data);
uint16_t extract_uint16(const uint8_t *data);
void print_hex(const char *label, const uint8_t *data, size_t len);
int is_verbose_mode(void);

#endif /* ECHECK_INTERNAL_H */