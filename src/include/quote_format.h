/**
 * @file quote_format.h
 * @brief Bounds-checked parser for Intel DCAP quotes (versions 3, 4 and 5)
 *
 * See docs/QUOTE_FORMATS.md for the layouts. The parser never casts quote bytes
 * to structures: every field is located by offset after checking it lies inside
 * the buffer, and the result only holds pointers into the caller's buffer.
 */

#ifndef QUOTE_FORMAT_H
#define QUOTE_FORMAT_H

#include <stddef.h>
#include <stdint.h>

#define DCAP_HEADER_SIZE            48
#define DCAP_BODY_DESCRIPTOR_SIZE   6
#define DCAP_ATT_KEY_TYPE_ECDSA_P256 2
#define DCAP_TEE_TYPE_SGX           0x00000000u
#define DCAP_TEE_TYPE_TDX           0x00000081u

#define DCAP_BODY_TYPE_SGX          1
#define DCAP_BODY_TYPE_TD10         2
#define DCAP_BODY_TYPE_TD15         3
#define DCAP_BODY_TYPE_TD15_EX      4

#define DCAP_SGX_REPORT_SIZE        384
#define DCAP_TD10_REPORT_SIZE       584
#define DCAP_TD15_REPORT_SIZE       648
#define DCAP_TD15_EX_REPORT_SIZE    885

#define DCAP_CERT_TYPE_PCK_CHAIN    5
#define DCAP_CERT_TYPE_QE_REPORT    6
#define DCAP_MAX_PCK_CHAIN_SIZE     (64 * 1024)

/* Offsets within an SGX enclave report (also used for the QE report) */
#define SGX_REPORT_MRENCLAVE_OFFSET   64
#define SGX_REPORT_MRSIGNER_OFFSET    128
#define SGX_REPORT_ISVPRODID_OFFSET   256
#define SGX_REPORT_ISVSVN_OFFSET      258
#define SGX_REPORT_REPORTDATA_OFFSET  320

/* Offsets within a TD report */
#define TD_REPORT_TEE_TCB_SVN_OFFSET     0
#define TD_REPORT_MRSEAM_OFFSET          16
#define TD_REPORT_MRSIGNERSEAM_OFFSET    64
#define TD_REPORT_SEAM_ATTR_OFFSET       112
#define TD_REPORT_TD_ATTR_OFFSET         120
#define TD_REPORT_XFAM_OFFSET            128
#define TD_REPORT_MRTD_OFFSET            136
#define TD_REPORT_MRCONFIGID_OFFSET      184
#define TD_REPORT_MROWNER_OFFSET         232
#define TD_REPORT_MROWNERCONFIG_OFFSET   280
#define TD_REPORT_RTMR0_OFFSET           328
#define TD_REPORT_REPORTDATA_OFFSET      520
#define TD_REPORT_TEE_TCB_SVN2_OFFSET    584
#define TD_REPORT_MRSERVICETD_OFFSET     600

/** Parsed view of a DCAP quote; all pointers point into the parsed buffer. */
typedef struct {
    const uint8_t *data;     /* start of the quote */
    uint16_t version;
    uint16_t att_key_type;
    uint32_t tee_type;       /* SGX for v3 quotes, whatever the reserved field holds */
    uint16_t body_type;      /* DCAP_BODY_TYPE_* (derived for v3/v4) */
    uint16_t qe_svn;
    uint16_t pce_svn;

    const uint8_t *body;     /* SGX enclave report or TD report */
    size_t body_size;
    const uint8_t *report_data; /* 64 bytes inside body */

    size_t signed_len;       /* bytes [0, signed_len) are signed by the attestation key */

    const uint8_t *sig_data; /* signature data */
    size_t sig_data_len;
    const uint8_t *quote_sig;     /* 64 bytes, r || s */
    const uint8_t *attest_key;    /* 64 bytes, x || y */
    const uint8_t *qe_report;     /* 384 bytes */
    const uint8_t *qe_report_sig; /* 64 bytes, r || s */
    const uint8_t *auth_data;
    size_t auth_data_len;
    const uint8_t *pck_chain;     /* concatenated PEM */
    size_t pck_chain_len;
} dcap_quote_t;

/**
 * Parse a DCAP quote.
 *
 * @param data   quote bytes (trailing bytes after the signature data are ignored)
 * @param len    number of bytes available
 * @param out    parsed view (pointers into data)
 * @param error  set to a static error message on failure (may be NULL)
 * @return 1 on success, 0 on failure
 */
int dcap_parse_quote(const uint8_t *data, size_t len, dcap_quote_t *out, const char **error);

/** Return 1 if the quote body is a TD report. */
int dcap_is_td(const dcap_quote_t *quote);

#endif /* QUOTE_FORMAT_H */
