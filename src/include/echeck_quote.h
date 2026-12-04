/**
 * @file echeck_quote.h
 * @brief Internal definition of quote structure
 */

#ifndef ECHECK_QUOTE_H
#define ECHECK_QUOTE_H

#include "echeck.h"
#include "sgx_types.h"
#include "quote_format.h"

/**
 * @brief Internal quote structure
 */
struct echeck_quote_t {
    unsigned char *data;      /* Raw quote data (owned) */
    size_t data_size;         /* Size of raw quote data */
    dcap_quote_t parsed;      /* Parsed view (pointers into data) */
};

/**
 * @brief Create a new quote structure from raw data (copied and parsed)
 *
 * @param data Raw quote data
 * @param size Size of quote data
 * @return echeck_quote_t* New quote structure or NULL on error
 */
echeck_quote_t* echeck_quote_create(const unsigned char *data, size_t size);

/**
 * @brief Free a quote structure
 *
 * @param quote Quote structure to free
 */
void echeck_quote_free(echeck_quote_t *quote);

#endif /* ECHECK_QUOTE_H */
