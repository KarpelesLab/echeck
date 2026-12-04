/**
 * @file echeck.h
 * @brief Intel SGX Quote Verification Library - Public API
 *
 * This library provides functions for extracting and validating
 * Intel DCAP quotes (SGX and TDX, quote versions 3, 4 and 5), either embedded
 * in X.509 certificates or as raw quotes. See docs/QUOTE_FORMATS.md.
 */

#ifndef ECHECK_H
#define ECHECK_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* Define visibility macros for shared library symbols */
#if defined(_WIN32) || defined(__CYGWIN__)
  #ifdef ECHECK_SHARED_LIBRARY
    #define ECHECK_API __declspec(dllexport)
  #else
    #define ECHECK_API __declspec(dllimport)
  #endif
  #define ECHECK_PRIVATE
#else
  #if defined(__GNUC__) && __GNUC__ >= 4
    #define ECHECK_API __attribute__ ((visibility ("default")))
    #define ECHECK_PRIVATE __attribute__ ((visibility ("hidden")))
  #else
    #define ECHECK_API
    #define ECHECK_PRIVATE
  #endif
#endif

/**
 * @brief Initialize the library and OpenSSL
 *
 * @return 1 on success, 0 on failure
 */
ECHECK_API int echeck_initialize(void);

/**
 * @brief Quote buffer structure (opaque handle)
 * 
 * This is an opaque structure used to store and pass SGX quotes between API functions.
 */
typedef struct echeck_quote_t echeck_quote_t;

/** @brief TEE type of an SGX quote (header TEE type field) */
#define ECHECK_TEE_TYPE_SGX 0x00000000u
/** @brief TEE type of a TDX quote (header TEE type field) */
#define ECHECK_TEE_TYPE_TDX 0x00000081u

/** @brief Quote body: SGX enclave report (384 bytes) */
#define ECHECK_BODY_TYPE_SGX      1
/** @brief Quote body: TD report 1.0 (584 bytes) */
#define ECHECK_BODY_TYPE_TD10     2
/** @brief Quote body: TD report 1.5 (648 bytes) */
#define ECHECK_BODY_TYPE_TD15     3
/** @brief Quote body: TD report 1.5 extended (885 bytes) */
#define ECHECK_BODY_TYPE_TD15_EX  4

/**
 * @brief Quote info structure to hold extracted measurements (SGX quotes only)
 */
typedef struct {
    uint8_t mr_enclave[32];   /**< MRENCLAVE value (32 bytes) */
    uint8_t mr_signer[32];    /**< MRSIGNER value (32 bytes) */
    uint16_t isv_prod_id;     /**< ISV Product ID */
    uint16_t isv_svn;         /**< ISV SVN (Security Version Number) */
} echeck_quote_info_t;

/**
 * @brief Quote header and body summary, available for every supported quote
 */
typedef struct {
    uint16_t version;          /**< Quote version (3, 4 or 5) */
    uint16_t att_key_type;     /**< Attestation key type (2 = ECDSA P-256) */
    uint32_t tee_type;         /**< ECHECK_TEE_TYPE_SGX or ECHECK_TEE_TYPE_TDX */
    uint16_t body_type;        /**< ECHECK_BODY_TYPE_* (derived for v3 and v4 quotes) */
    uint16_t qe_svn;           /**< Quoting enclave SVN */
    uint16_t pce_svn;          /**< Provisioning certification enclave SVN */
    uint8_t report_data[64];   /**< Report data of the quote body (SGX report or TD report) */
} echeck_quote_details_t;

/**
 * @brief TD report fields of a TDX quote
 */
typedef struct {
    uint8_t tee_tcb_svn[16];     /**< TEE TCB SVN */
    uint8_t mr_seam[48];         /**< Measurement of the TDX module (MRSEAM) */
    uint8_t mr_signer_seam[48];  /**< Signer of the TDX module (MRSIGNERSEAM) */
    uint8_t seam_attributes[8];  /**< TDX module attributes */
    uint8_t td_attributes[8];    /**< TD attributes */
    uint8_t xfam[8];             /**< Extended features available mask (XFAM) */
    uint8_t mr_td[48];           /**< Initial TD measurement (MRTD) */
    uint8_t mr_config_id[48];    /**< Software-defined configuration ID (MRCONFIGID) */
    uint8_t mr_owner[48];        /**< TD owner ID (MROWNER) */
    uint8_t mr_owner_config[48]; /**< Owner-defined configuration (MROWNERCONFIG) */
    uint8_t rtmr[4][48];         /**< Runtime measurement registers RTMR0-RTMR3 */
    uint8_t report_data[64];     /**< Report data */
    int has_td15;                /**< 1 if the TD report 1.5 fields below are present */
    uint8_t tee_tcb_svn2[16];    /**< TEE TCB SVN2 (TD report 1.5 and later) */
    uint8_t mr_service_td[48];   /**< Service TD measurement (TD report 1.5 and later) */
} echeck_td_info_t;

/**
 * @brief Verification result structure
 */
typedef struct {
    /* Basic validation result */
    int valid;                     /**< 1 if valid, 0 if invalid */
    const char *error_message;     /**< Error message (NULL if valid) */
    
    /* Detailed validation flags */
    int mr_enclave_valid;          /**< MRENCLAVE validation result */
    int mr_signer_valid;           /**< MRSIGNER validation result */
    int signature_valid;           /**< Quote signature validation result */
    int quote_valid;               /**< Overall quote format and data validation */
    int report_data_matches_cert;  /**< Report data matches certificate */
    int cert_chain_valid;          /**< Certificate chain validation result */
    
    /* Statistics */
    int checks_performed;          /**< Number of checks performed */
    int checks_passed;             /**< Number of checks that passed */
} echeck_verification_result_t;

/**
 * @brief Load a certificate from a PEM file
 *
 * @param file_path Path to the PEM file
 * @return Certificate pointer on success, NULL on failure
 */
ECHECK_API void* echeck_load_certificate(const char *file_path);

/**
 * @brief Free a certificate that was loaded with echeck_load_certificate
 *
 * @param cert Certificate pointer returned by echeck_load_certificate
 */
ECHECK_API void echeck_free_certificate(void *cert);

/**
 * @brief Extract SGX quote from a certificate
 *
 * @param cert Certificate pointer
 * @return Quote handle on success, NULL on failure
 */
ECHECK_API echeck_quote_t* echeck_extract_quote(void *cert);

/**
 * @brief Free a quote that was extracted with echeck_extract_quote
 *
 * @param quote Quote pointer returned by echeck_extract_quote
 */
ECHECK_API void echeck_free_quote(echeck_quote_t *quote);

/**
 * @brief Get SGX measurements from a quote
 *
 * @param quote Quote handle
 * @param info Pointer to info structure to fill
 * @return 1 on success, 0 on failure or if the quote is not an SGX quote
 *         (use echeck_get_td_info for TDX quotes)
 */
ECHECK_API int echeck_get_quote_info(echeck_quote_t *quote, echeck_quote_info_t *info);

/**
 * @brief Verify a quote against its certificate
 *
 * Checks that the quote's report data is SHA-256(certificate public key DER)
 * followed by 32 zero bytes, then performs the checks of
 * echeck_verify_quote_standalone.
 *
 * @param cert Certificate pointer
 * @param quote Quote handle
 * @param result Verification result structure
 * @return 1 on success, 0 on failure
 */
ECHECK_API int echeck_verify_quote(void *cert, echeck_quote_t *quote, echeck_verification_result_t *result);

/**
 * @brief Verify a quote against expected MRENCLAVE and MRSIGNER values
 *
 * @param quote Quote handle
 * @param expected_mrenclave Expected MRENCLAVE value (32 bytes), NULL to skip check
 * @param expected_mrsigner Expected MRSIGNER value (32 bytes), NULL to skip check
 * @return 1 if the values match (or were NULL), 0 otherwise or if the quote is
 *         not an SGX quote
 */
ECHECK_API int echeck_verify_quote_measurements(echeck_quote_t *quote, const uint8_t *expected_mrenclave, const uint8_t *expected_mrsigner);

/**
 * @brief Parse a raw DCAP quote (versions 3, 4 and 5, SGX or TDX)
 *
 * The data is copied. Bytes after the quote's signature data are ignored.
 *
 * @param data Quote bytes
 * @param size Number of bytes
 * @return Quote handle on success (free with echeck_free_quote), NULL if the
 *         quote is malformed or its version, attestation key type, TEE type or
 *         body type is not supported
 */
ECHECK_API echeck_quote_t* echeck_parse_quote(const uint8_t *data, size_t size);

/**
 * @brief Get header and body summary information from a quote (SGX or TDX)
 *
 * @param quote Quote handle
 * @param details Structure to fill
 * @return 1 on success, 0 on failure
 */
ECHECK_API int echeck_get_quote_details(echeck_quote_t *quote, echeck_quote_details_t *details);

/**
 * @brief Get the TD report fields of a TDX quote
 *
 * @param quote Quote handle
 * @param info Structure to fill
 * @return 1 on success, 0 on failure or if the quote is not a TDX quote
 */
ECHECK_API int echeck_get_td_info(echeck_quote_t *quote, echeck_td_info_t *info);

/**
 * @brief Verify a quote on its own, without binding it to a certificate
 *
 * Checks the quote signature, the PCK certificate chain up to the Intel SGX
 * Root CA (at the time set with echeck_set_verification_time) and the
 * attestation key certification. The quote's report data is not checked:
 * the caller must compare it (see echeck_get_quote_details) with the value it
 * expects. result->report_data_matches_cert is left at 0.
 *
 * @param quote Quote handle
 * @param result Verification result structure
 * @return 1 if the quote is valid, 0 otherwise
 */
ECHECK_API int echeck_verify_quote_standalone(echeck_quote_t *quote, echeck_verification_result_t *result);

/**
 * @brief Check the MRTD of a TDX quote against an expected value
 *
 * Uses a constant-time comparison.
 *
 * @param quote Quote handle
 * @param expected_mrtd Expected MRTD (48 bytes)
 * @return 1 if the quote is a TDX quote with this MRTD, 0 otherwise
 */
ECHECK_API int echeck_verify_td_measurements(echeck_quote_t *quote, const uint8_t *expected_mrtd);

/**
 * @brief Set the time at which certificate chains are verified
 *
 * Applies to all later verifications in the process.
 *
 * @param t Verification time (seconds since the Unix epoch), or 0 for the current time
 */
ECHECK_API void echeck_set_verification_time(time_t t);

/**
 * @brief Set global verbose mode
 *
 * @param verbose 1 to enable verbose mode, 0 to disable
 */
ECHECK_API void echeck_set_verbose_mode(int verbose);

#ifdef __cplusplus
}
#endif

#endif /* ECHECK_H */