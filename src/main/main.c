#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>

#if defined(_WIN32) || defined(_WIN64)
/* Windows-specific includes */
#include <Windows.h>
/* Windows doesn't have unistd.h or getopt.h, use a third-party implementation */
#include "../include/getopt_win.h"
#else
/* Unix-specific includes */
#include <unistd.h>
#include <getopt.h>
#endif

/* Include only the public header */
#include "echeck.h"

/* Largest raw quote file accepted with --quote */
#define MAX_QUOTE_FILE_SIZE (1024 * 1024)

/* Command-line options */
struct options {
    int verbose;
    int quiet;
    int raw;
    int quote_mode;
    char *mrenclave;
    char *mrsigner;
    char *mrtd;
    char *time_str;
    char *cert_file;
};

void print_usage(const char *prog_name) {
    fprintf(stderr, "Usage: %s [OPTIONS] <certificate.pem>\n", prog_name);
    fprintf(stderr, "       %s --quote [OPTIONS] <quote.dat>\n", prog_name);
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "  -h, --help              Display this help message\n");
    fprintf(stderr, "  -v, --verbose           Verbose output\n");
    fprintf(stderr, "  -q, --quiet             Quiet mode (only errors)\n");
    fprintf(stderr, "  -r, --raw               Raw output (no formatting)\n");
    fprintf(stderr, "  --quote                 Input is a raw binary quote (no certificate binding check)\n");
    fprintf(stderr, "  --time=<unix seconds>   Verify certificate chains at this time instead of now\n");
    fprintf(stderr, "  --mrenclave=<hash>      Verify specific MRENCLAVE value (64 hex, SGX quotes)\n");
    fprintf(stderr, "  --mrsigner=<hash>       Verify specific MRSIGNER value (64 hex, SGX quotes)\n");
    fprintf(stderr, "  --mrtd=<hash>           Verify specific MRTD value (96 hex, TDX quotes)\n");
}

/* Convert hex string to binary - requires exact length match */
int hex_to_bin(const char *hex, unsigned char *bin, size_t bin_size) {
    size_t hex_len = strlen(hex);

    /* Require exact length: each byte needs exactly 2 hex characters
     * This prevents partial values for security-critical fields like MRENCLAVE/MRSIGNER */
    if (hex_len != bin_size * 2) {
        return 0;
    }

    for (size_t i = 0; i < hex_len; i += 2) {
        char hex_byte[3] = {hex[i], hex[i+1], 0};
        char *endptr;
        bin[i/2] = (unsigned char)strtol(hex_byte, &endptr, 16);

        /* If endptr doesn't point to the end of the string, conversion failed */
        if (*endptr != '\0') {
            return 0;
        }
    }

    return 1;
}

/* Read a whole binary file (at most MAX_QUOTE_FILE_SIZE bytes) */
static unsigned char *read_file(const char *path, size_t *out_size) {
    FILE *f = fopen(path, "rb");
    unsigned char *buf;
    size_t size = 0;

    if (!f) {
        return NULL;
    }
    buf = (unsigned char *)malloc(MAX_QUOTE_FILE_SIZE + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size = fread(buf, 1, MAX_QUOTE_FILE_SIZE + 1, f);
    if (ferror(f) || size == 0 || size > MAX_QUOTE_FILE_SIZE) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *out_size = size;
    return buf;
}

static void print_hex_line(const char *label, const uint8_t *data, size_t len) {
    fprintf(stdout, "%s", label);
    for (size_t i = 0; i < len; i++) {
        fprintf(stdout, "%02x", data[i]);
    }
    fprintf(stdout, "\n");
}

/* Print the TD report fields, as "key=value" (raw) or "Label: value" */
static void print_td_info(const echeck_td_info_t *td, int raw) {
    char label[32];
    int i;

    print_hex_line(raw ? "mrtd=" : "MRTD: ", td->mr_td, 48);
    for (i = 0; i < 4; i++) {
        snprintf(label, sizeof(label), raw ? "rtmr%d=" : "RTMR%d: ", i);
        print_hex_line(label, td->rtmr[i], 48);
    }
    print_hex_line(raw ? "mrconfigid=" : "MRCONFIGID: ", td->mr_config_id, 48);
    print_hex_line(raw ? "mrowner=" : "MROWNER: ", td->mr_owner, 48);
    print_hex_line(raw ? "mrownerconfig=" : "MROWNERCONFIG: ", td->mr_owner_config, 48);
    print_hex_line(raw ? "mrseam=" : "MRSEAM: ", td->mr_seam, 48);
    print_hex_line(raw ? "mrsignerseam=" : "MRSIGNERSEAM: ", td->mr_signer_seam, 48);
    print_hex_line(raw ? "tdattributes=" : "TD attributes: ", td->td_attributes, 8);
    print_hex_line(raw ? "xfam=" : "XFAM: ", td->xfam, 8);
    print_hex_line(raw ? "teetcbsvn=" : "TEE TCB SVN: ", td->tee_tcb_svn, 16);
    if (td->has_td15) {
        print_hex_line(raw ? "teetcbsvn2=" : "TEE TCB SVN2: ", td->tee_tcb_svn2, 16);
        print_hex_line(raw ? "mrservicetd=" : "MRSERVICETD: ", td->mr_service_td, 48);
    }
    print_hex_line(raw ? "reportdata=" : "Report data: ", td->report_data, 64);
}

int main(int argc, char *argv[]) {
    struct options opts = {0};
    int opt, option_index = 0;
    int exit_code = 1;
    void *cert = NULL;
    echeck_quote_t *quote_obj = NULL;
    echeck_quote_details_t details;
    echeck_quote_info_t quote_info;
    echeck_td_info_t td_info;
    echeck_verification_result_t verify_result;
    int verify_status;
    int is_tdx;

    struct option long_options[] = {
        {"help",      no_argument,       0, 'h'},
        {"verbose",   no_argument,       0, 'v'},
        {"quiet",     no_argument,       0, 'q'},
        {"raw",       no_argument,       0, 'r'},
        {"quote",     no_argument,       0, 'Q'},
        {"time",      required_argument, 0, 't'},
        {"mrenclave", required_argument, 0, 'e'},
        {"mrsigner",  required_argument, 0, 's'},
        {"mrtd",      required_argument, 0, 'd'},
        {0, 0, 0, 0}
    };

    /* Parse command-line options */
    while ((opt = getopt_long(argc, argv, "hvqr", long_options, &option_index)) != -1) {
        switch (opt) {
            case 'h':
                print_usage(argv[0]);
                return 0;
            case 'v':
                opts.verbose = 1;
                break;
            case 'q':
                opts.quiet = 1;
                break;
            case 'r':
                opts.raw = 1;
                break;
            case 'Q':
                opts.quote_mode = 1;
                break;
            case 't':
                opts.time_str = optarg;
                break;
            case 'e':
                opts.mrenclave = optarg;
                break;
            case 's':
                opts.mrsigner = optarg;
                break;
            case 'd':
                opts.mrtd = optarg;
                break;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }

    /* Ensure there's at least one non-option argument (certificate or quote file) */
    if (optind >= argc) {
        fprintf(stderr, "Error: %s file is required\n", opts.quote_mode ? "Quote" : "Certificate");
        print_usage(argv[0]);
        return 1;
    }

    opts.cert_file = argv[optind];

    /* Set global verbose mode based on command-line options */
    echeck_set_verbose_mode(opts.verbose);

    if (opts.time_str) {
        char *endptr = NULL;
        long long t;
        errno = 0;
        t = strtoll(opts.time_str, &endptr, 10);
        if (errno != 0 || !endptr || *endptr != '\0' || endptr == opts.time_str || t <= 0) {
            fprintf(stderr, "Error: Invalid --time value (expected Unix seconds)\n");
            return 1;
        }
        echeck_set_verification_time((time_t)t);
    }

    /* Initialize OpenSSL (using runtime linking if enabled) */
    if (!echeck_initialize()) {
        fprintf(stderr, "Error: Failed to initialize OpenSSL\n");
        return 1;
    }

    if (opts.quote_mode) {
        size_t quote_size = 0;
        unsigned char *quote_data = read_file(opts.cert_file, &quote_size);
        if (!quote_data) {
            fprintf(stderr, "Error: Failed to read quote from %s\n", opts.cert_file);
            return 1;
        }
        quote_obj = echeck_parse_quote(quote_data, quote_size);
        free(quote_data);
        if (!quote_obj) {
            fprintf(stderr, "Error: Failed to parse quote from %s\n", opts.cert_file);
            return 1;
        }
    } else {
        /* Load certificate */
        cert = echeck_load_certificate(opts.cert_file);
        if (!cert) {
            fprintf(stderr, "Error: Failed to load certificate from %s\n", opts.cert_file);
            return 1;
        }

        /* Extract quote */
        quote_obj = echeck_extract_quote(cert);
        if (!quote_obj) {
            fprintf(stderr, "Error: No SGX Quote extension found in certificate\n");
            goto cleanup;
        }
    }

    if (!opts.quiet && opts.verbose) {
        fprintf(stderr, "%s extracted\n", opts.quote_mode ? "Quote" : "SGX Quote");
    }

    if (!echeck_get_quote_details(quote_obj, &details)) {
        fprintf(stderr, "Error: Failed to get quote details\n");
        goto cleanup;
    }
    is_tdx = details.tee_type == ECHECK_TEE_TYPE_TDX;

    if (is_tdx) {
        if (!echeck_get_td_info(quote_obj, &td_info)) {
            fprintf(stderr, "Error: Failed to get TD report\n");
            goto cleanup;
        }
    } else if (!echeck_get_quote_info(quote_obj, &quote_info)) {
        fprintf(stderr, "Error: Failed to get quote info\n");
        goto cleanup;
    }

    /* Verify the quote */
    verify_status = cert ? echeck_verify_quote(cert, quote_obj, &verify_result)
                             : echeck_verify_quote_standalone(quote_obj, &verify_result);

    /* Only exit on verification failure in non-raw mode */
    if (!verify_status && !opts.raw) {
        fprintf(stderr, "Error: Quote verification failed\n");
        if (verify_result.error_message) {
            fprintf(stderr, "%s\n", verify_result.error_message);
        }
        goto cleanup;
    }

    if (opts.verbose && !opts.quiet) {
        if (verify_status) {
            fprintf(stdout, "Quote verification successful\n");
        } else {
            fprintf(stdout, "Quote verification failed: %s\n",
                    verify_result.error_message ? verify_result.error_message : "Unknown error");
        }
        if (cert) {
            fprintf(stdout, "Report data verification: %s\n",
                    verify_result.report_data_matches_cert ? "Passed" : "Failed");
        }
    }

    /* Verify custom MRENCLAVE/MRSIGNER if specified
     * Use the library's echeck_verify_quote_measurements() which uses constant-time
     * comparison (CRYPTO_memcmp) to prevent timing attacks */
    if (opts.mrenclave || opts.mrsigner) {
        unsigned char expected_mrenclave[32];
        unsigned char expected_mrsigner[32];
        unsigned char *mrenclave_ptr = NULL;
        unsigned char *mrsigner_ptr = NULL;

        if (is_tdx) {
            fprintf(stderr, "Error: --mrenclave and --mrsigner only apply to SGX quotes (this is a TDX quote, use --mrtd)\n");
            goto cleanup;
        }

        if (opts.mrenclave) {
            if (!hex_to_bin(opts.mrenclave, expected_mrenclave, sizeof(expected_mrenclave))) {
                fprintf(stderr, "Error: Invalid MRENCLAVE format (expected 64 hex characters)\n");
                goto cleanup;
            }
            mrenclave_ptr = expected_mrenclave;
        }

        if (opts.mrsigner) {
            if (!hex_to_bin(opts.mrsigner, expected_mrsigner, sizeof(expected_mrsigner))) {
                fprintf(stderr, "Error: Invalid MRSIGNER format (expected 64 hex characters)\n");
                goto cleanup;
            }
            mrsigner_ptr = expected_mrsigner;
        }

        /* Use library function with constant-time comparison */
        if (!echeck_verify_quote_measurements(quote_obj, mrenclave_ptr, mrsigner_ptr)) {
            if (opts.mrenclave && opts.mrsigner) {
                fprintf(stderr, "Error: MRENCLAVE or MRSIGNER value does not match expected value\n");
            } else if (opts.mrenclave) {
                fprintf(stderr, "Error: MRENCLAVE value does not match expected value\n");
            } else {
                fprintf(stderr, "Error: MRSIGNER value does not match expected value\n");
            }
            goto cleanup;
        }

        if (opts.verbose && !opts.quiet) {
            if (opts.mrenclave) {
                fprintf(stdout, "MRENCLAVE verification passed\n");
            }
            if (opts.mrsigner) {
                fprintf(stdout, "MRSIGNER verification passed\n");
            }
        }
    }

    /* Verify MRTD if specified (constant-time comparison in the library) */
    if (opts.mrtd) {
        unsigned char expected_mrtd[48];

        if (!is_tdx) {
            fprintf(stderr, "Error: --mrtd only applies to TDX quotes\n");
            goto cleanup;
        }
        if (!hex_to_bin(opts.mrtd, expected_mrtd, sizeof(expected_mrtd))) {
            fprintf(stderr, "Error: Invalid MRTD format (expected 96 hex characters)\n");
            goto cleanup;
        }
        if (!echeck_verify_td_measurements(quote_obj, expected_mrtd)) {
            fprintf(stderr, "Error: MRTD value does not match expected value\n");
            goto cleanup;
        }
        if (opts.verbose && !opts.quiet) {
            fprintf(stdout, "MRTD verification passed\n");
        }
    }

    /* Print verification results based on output mode */
    if (opts.raw) {
        /* Raw output format for machine readability */
        if (is_tdx || opts.quote_mode) {
            fprintf(stdout, "version=%u\n", details.version);
            fprintf(stdout, "teetype=%s\n", is_tdx ? "tdx" : "sgx");
            fprintf(stdout, "bodytype=%u\n", details.body_type);
        }
        if (is_tdx) {
            print_td_info(&td_info, 1);
        } else {
            print_hex_line("mrenclave=", quote_info.mr_enclave, 32);
            print_hex_line("mrsigner=", quote_info.mr_signer, 32);
            fprintf(stdout, "isvprodid=%d\n", quote_info.isv_prod_id);
            fprintf(stdout, "isvsvn=%d\n", quote_info.isv_svn);
        }

        /* Add detailed verification status outputs */
        fprintf(stdout, "valid=%d\n", verify_result.valid);
        fprintf(stdout, "sgx_quote_verified=%d\n", verify_result.quote_valid);
        fprintf(stdout, "signature_verified=%d\n", verify_result.signature_valid);
        fprintf(stdout, "cert_chain_verified=%d\n", verify_result.cert_chain_valid);
        fprintf(stdout, "mrenclave_verified=%d\n", verify_result.mr_enclave_valid);
        fprintf(stdout, "mrsigner_verified=%d\n", verify_result.mr_signer_valid);
        fprintf(stdout, "report_data_verified=%d\n", verify_result.report_data_matches_cert);
        fprintf(stdout, "checks_performed=%d\n", verify_result.checks_performed);
        fprintf(stdout, "checks_passed=%d\n", verify_result.checks_passed);
    } else if (!opts.quiet) {
        /* Normal Unix-like output with optional verbosity */
        if (opts.verbose) {
            fprintf(stdout, "%s Quote verification successful\n", is_tdx ? "TDX" : "SGX");
            if (is_tdx || opts.quote_mode) {
                fprintf(stdout, "Quote version: %u\n", details.version);
            }
            if (is_tdx) {
                print_td_info(&td_info, 0);
            } else {
                print_hex_line("MRENCLAVE: ", quote_info.mr_enclave, 32);
                print_hex_line("MRSIGNER: ", quote_info.mr_signer, 32);
                fprintf(stdout, "ISV Product ID: %d\n", quote_info.isv_prod_id);
                fprintf(stdout, "ISV SVN: %d\n", quote_info.isv_svn);
            }
        } else {
            /* Simple verification success message */
            fprintf(stdout, "%s quote verification successful\n", is_tdx ? "TDX" : "SGX");
        }
    }

    exit_code = 0;

cleanup:
    if (quote_obj) {
        echeck_free_quote(quote_obj);
    }
    if (cert) {
        echeck_free_certificate(cert);
    }

    /*
     * Modern OpenSSL (3.0+) doesn't need explicit cleanup calls.
     * OpenSSL 3.0+ handles cleanup automatically.
     */

    return exit_code;
}
