#include "quote_format.h"

#include <string.h>

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* 1 if [off, off + n) lies inside a buffer of len bytes (overflow-safe) */
static int in_bounds(size_t len, size_t off, size_t n) {
    return off <= len && n <= len - off;
}

#define FAIL(msg) do { if (error) *error = (msg); return 0; } while (0)

static size_t body_size_for_type(uint16_t body_type) {
    switch (body_type) {
        case DCAP_BODY_TYPE_SGX:     return DCAP_SGX_REPORT_SIZE;
        case DCAP_BODY_TYPE_TD10:    return DCAP_TD10_REPORT_SIZE;
        case DCAP_BODY_TYPE_TD15:    return DCAP_TD15_REPORT_SIZE;
        case DCAP_BODY_TYPE_TD15_EX: return DCAP_TD15_EX_REPORT_SIZE;
        default:                     return 0;
    }
}

int dcap_is_td(const dcap_quote_t *quote) {
    return quote->body_type != DCAP_BODY_TYPE_SGX;
}

int dcap_parse_quote(const uint8_t *data, size_t len, dcap_quote_t *out, const char **error) {
    size_t body_off, off, cert_size, qe_block_end;
    uint32_t sig_len;
    uint16_t cert_type;

    if (error) *error = NULL;
    if (!data || !out) FAIL("Invalid parameters");
    memset(out, 0, sizeof(*out));

    if (!in_bounds(len, 0, DCAP_HEADER_SIZE)) FAIL("Quote too short for header");

    out->data = data;
    out->version = rd16(data);
    out->att_key_type = rd16(data + 2);
    out->tee_type = rd32(data + 4);
    out->qe_svn = rd16(data + 8);
    out->pce_svn = rd16(data + 10);

    if (out->version != 3 && out->version != 4 && out->version != 5) {
        FAIL("Unsupported quote version (only DCAP versions 3, 4 and 5 are supported)");
    }
    if (out->att_key_type != DCAP_ATT_KEY_TYPE_ECDSA_P256) {
        FAIL("Unsupported attestation key type (only ECDSA P-256 is supported)");
    }

    /* Locate the body */
    if (out->version == 3) {
        out->tee_type = DCAP_TEE_TYPE_SGX;
        out->body_type = DCAP_BODY_TYPE_SGX;
        body_off = DCAP_HEADER_SIZE;
    } else if (out->version == 4) {
        if (out->tee_type == DCAP_TEE_TYPE_SGX) {
            out->body_type = DCAP_BODY_TYPE_SGX;
        } else if (out->tee_type == DCAP_TEE_TYPE_TDX) {
            out->body_type = DCAP_BODY_TYPE_TD10;
        } else {
            FAIL("Unsupported TEE type");
        }
        body_off = DCAP_HEADER_SIZE;
    } else {
        uint32_t declared_size;
        if (out->tee_type != DCAP_TEE_TYPE_SGX && out->tee_type != DCAP_TEE_TYPE_TDX) {
            FAIL("Unsupported TEE type");
        }
        if (!in_bounds(len, DCAP_HEADER_SIZE, DCAP_BODY_DESCRIPTOR_SIZE)) {
            FAIL("Quote too short for body descriptor");
        }
        out->body_type = rd16(data + DCAP_HEADER_SIZE);
        declared_size = rd32(data + DCAP_HEADER_SIZE + 2);
        if (body_size_for_type(out->body_type) == 0) FAIL("Unsupported quote body type");
        if (declared_size != body_size_for_type(out->body_type)) {
            FAIL("Quote body size does not match its body type");
        }
        if ((out->body_type == DCAP_BODY_TYPE_SGX) != (out->tee_type == DCAP_TEE_TYPE_SGX)) {
            FAIL("Quote body type does not match its TEE type");
        }
        body_off = DCAP_HEADER_SIZE + DCAP_BODY_DESCRIPTOR_SIZE;
    }

    out->body_size = body_size_for_type(out->body_type);
    if (!in_bounds(len, body_off, out->body_size)) FAIL("Quote too short for its body");
    out->body = data + body_off;
    out->report_data = out->body + (dcap_is_td(out) ? TD_REPORT_REPORTDATA_OFFSET
                                                    : SGX_REPORT_REPORTDATA_OFFSET);

    /* Signature data */
    out->signed_len = body_off + out->body_size;
    if (!in_bounds(len, out->signed_len, 4)) FAIL("Quote too short for signature data length");
    sig_len = rd32(data + out->signed_len);
    if (!in_bounds(len, out->signed_len + 4, sig_len)) {
        FAIL("Signature data length exceeds quote size");
    }
    out->sig_data = data + out->signed_len + 4;
    out->sig_data_len = sig_len;

    if (!in_bounds(out->sig_data_len, 0, 128)) FAIL("Signature data too short");
    out->quote_sig = out->sig_data;
    out->attest_key = out->sig_data + 64;
    off = 128;
    qe_block_end = out->sig_data_len;

    if (out->version != 3) {
        /* QE report certification data wrapper (type 6) */
        if (!in_bounds(qe_block_end, off, 6)) FAIL("Signature data too short for certification data header");
        cert_type = rd16(out->sig_data + off);
        cert_size = rd32(out->sig_data + off + 2);
        off += 6;
        if (cert_type != DCAP_CERT_TYPE_QE_REPORT) {
            FAIL("Unsupported certification data type (expected QE report certification data)");
        }
        if (!in_bounds(qe_block_end, off, cert_size)) FAIL("Certification data exceeds signature data");
        qe_block_end = off + cert_size;
    }

    /* QE report, its signature and the QE authentication data */
    if (!in_bounds(qe_block_end, off, DCAP_SGX_REPORT_SIZE + 64 + 2)) {
        FAIL("Signature data too short for QE report");
    }
    out->qe_report = out->sig_data + off;
    out->qe_report_sig = out->qe_report + DCAP_SGX_REPORT_SIZE;
    off += DCAP_SGX_REPORT_SIZE + 64;
    out->auth_data_len = rd16(out->sig_data + off);
    off += 2;
    if (!in_bounds(qe_block_end, off, out->auth_data_len)) FAIL("QE authentication data exceeds signature data");
    out->auth_data = out->sig_data + off;
    off += out->auth_data_len;

    /* PCK certificate chain (type 5) */
    if (!in_bounds(qe_block_end, off, 6)) FAIL("Signature data too short for PCK certification data header");
    cert_type = rd16(out->sig_data + off);
    cert_size = rd32(out->sig_data + off + 2);
    off += 6;
    if (cert_type != DCAP_CERT_TYPE_PCK_CHAIN) {
        FAIL("Unsupported certification data type (expected PCK certificate chain)");
    }
    if (cert_size == 0 || cert_size > DCAP_MAX_PCK_CHAIN_SIZE) FAIL("Invalid PCK certificate chain size");
    if (!in_bounds(qe_block_end, off, cert_size)) FAIL("PCK certificate chain exceeds signature data");
    out->pck_chain = out->sig_data + off;
    out->pck_chain_len = cert_size;

    return 1;
}
