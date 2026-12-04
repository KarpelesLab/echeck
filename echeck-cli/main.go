package main

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/KarpelesLab/echeck"
)

// Version information
const Version = "1.0.0"

// JSONOutput represents the JSON output format
type JSONOutput struct {
	Success        bool                `json:"success"`
	Error          string              `json:"error,omitempty"`
	Quote          *JSONQuoteInfo      `json:"quote,omitempty"`
	Certificate    *JSONCertInfo       `json:"certificate,omitempty"`
	Measurements   *JSONMeasurements   `json:"measurements,omitempty"`
	TDMeasurements *JSONTDMeasurements `json:"td_measurements,omitempty"`
	PCKCertChain   *JSONPCKCertChain   `json:"pck_cert_chain,omitempty"`
}

// JSONQuoteInfo describes the quote header.
type JSONQuoteInfo struct {
	Version     uint16 `json:"version"`
	SignType    uint16 `json:"sign_type"`
	TEEType     string `json:"tee_type,omitempty"`
	BodyType    uint16 `json:"body_type,omitempty"`
	QESVN       uint16 `json:"qe_svn,omitempty"`
	PCESVN      uint16 `json:"pce_svn,omitempty"`
	RawDataSize int    `json:"raw_data_size"`
}

// JSONMeasurements holds SGX enclave measurements.
type JSONMeasurements struct {
	MREnclave string `json:"mr_enclave"`
	MRSigner  string `json:"mr_signer"`
	ISVProdID uint16 `json:"isv_prod_id"`
	ISVSVN    uint16 `json:"isv_svn"`
}

// JSONTDMeasurements holds TDX trust domain measurements.
type JSONTDMeasurements struct {
	MRTD          string    `json:"mr_td"`
	RTMR          [4]string `json:"rtmr"`
	MRSEAM        string    `json:"mr_seam"`
	MRSignerSEAM  string    `json:"mr_signer_seam"`
	MRConfigID    string    `json:"mr_config_id"`
	MROwner       string    `json:"mr_owner"`
	MROwnerConfig string    `json:"mr_owner_config"`
	TDAttributes  string    `json:"td_attributes"`
	XFAM          string    `json:"xfam"`
	TEETCBSVN     string    `json:"tee_tcb_svn"`
	TEETCBSVN2    string    `json:"tee_tcb_svn2,omitempty"`
	MRServiceTD   string    `json:"mr_service_td,omitempty"`
	ReportData    string    `json:"report_data"`
}

// JSONCertInfo describes the certificate the quote was extracted from.
type JSONCertInfo struct {
	Subject       string `json:"subject"`
	Issuer        string `json:"issuer"`
	PublicKeyHash string `json:"public_key_hash,omitempty"`
}

// JSONPCKCertChain describes the PCK certificate chain carried in the quote.
type JSONPCKCertChain struct {
	CertificateCount int                  `json:"certificate_count"`
	Certificates     []JSONPCKCertificate `json:"certificates"`
}

// JSONPCKCertificate describes one certificate of the PCK chain.
type JSONPCKCertificate struct {
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
}

// CLI flags
var (
	verbose    = flag.Bool("v", false, "Enable verbose output")
	quiet      = flag.Bool("q", false, "Quiet mode (only errors)")
	raw        = flag.Bool("r", false, "Raw output mode (machine readable)")
	jsonOutput = flag.Bool("json", false, "Output in JSON format")
	help       = flag.Bool("h", false, "Display help message")
	version    = flag.Bool("version", false, "Display version information")
	mrenclave  = flag.String("mrenclave", "", "Expected MRENCLAVE value (64 hex characters)")
	mrsigner   = flag.String("mrsigner", "", "Expected MRSIGNER value (64 hex characters)")
	mrtd       = flag.String("mrtd", "", "Expected MRTD value of a TDX quote (96 hex characters)")
	quoteMode  = flag.Bool("quote", false, "Input is a raw binary quote (no certificate binding check)")
	verifyTime = flag.Int64("time", 0, "Verification time in Unix seconds (default: now)")
)

func init() {
	flag.BoolVar(verbose, "verbose", false, "Enable verbose output")
	flag.BoolVar(quiet, "quiet", false, "Quiet mode (only errors)")
	flag.BoolVar(raw, "raw", false, "Raw output mode (machine readable)")
	flag.BoolVar(help, "help", false, "Display help message")
}

func main() {
	flag.Parse()

	if *help {
		printHelp()
		os.Exit(0)
	}

	if *version {
		fmt.Printf("echeck-cli version %s\n", Version)
		os.Exit(0)
	}

	args := flag.Args()
	if len(args) != 1 {
		fmt.Fprintf(os.Stderr, "Error: Please provide exactly one certificate file or '-' for stdin\n")
		printUsage()
		os.Exit(1)
	}

	inputFile := args[0]

	// Validate expected measurements if provided
	var expectedMREnclave, expectedMRSigner, expectedMRTD []byte
	var err error

	if *mrenclave != "" {
		expectedMREnclave, err = validateHexValue(*mrenclave, "MRENCLAVE", 32)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	}

	if *mrsigner != "" {
		expectedMRSigner, err = validateHexValue(*mrsigner, "MRSIGNER", 32)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	}

	if *mrtd != "" {
		expectedMRTD, err = validateHexValue(*mrtd, "MRTD", 48)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	}

	var at time.Time
	if *verifyTime != 0 {
		at = time.Unix(*verifyTime, 0)
	}

	input, err := readInput(inputFile)
	if err != nil {
		handleError(fmt.Sprintf("Error reading input: %v", err))
		os.Exit(1)
	}

	var cert *x509.Certificate
	var quote *echeck.Quote

	if *quoteMode {
		quote, err = echeck.ParseQuote(input)
		if err != nil {
			if *jsonOutput {
				handleError(err.Error())
			} else {
				handleError(fmt.Sprintf("Error parsing quote: %v", err))
			}
			os.Exit(1)
		}
		err = quote.VerifyAt(at)
	} else {
		cert, err = parseCertificate(input)
		if err != nil {
			if *jsonOutput {
				handleError(err.Error())
			} else {
				handleError(fmt.Sprintf("Error loading certificate: %v", err))
			}
			os.Exit(1)
		}

		quote, err = echeck.ExtractQuote(cert)
		if err != nil {
			if *jsonOutput {
				handleError(err.Error())
			} else {
				handleError(fmt.Sprintf("Error extracting SGX quote: %v", err))
			}
			os.Exit(1)
		}

		err = echeck.VerifyQuoteAt(cert, quote, at)
	}

	if err != nil {
		var errorMsg string
		var reportErr echeck.ErrReportDataMismatch
		var formatErr echeck.ErrInvalidQuoteFormat
		var certErr echeck.ErrCertChainVerification

		if errors.As(err, &reportErr) {
			errorMsg = "Report data does not match certificate public key hash"
			if *verbose && !*jsonOutput {
				fmt.Fprintf(os.Stderr, "Expected: %x\n", reportErr.Expected[:32])
				fmt.Fprintf(os.Stderr, "Actual: %x\n", reportErr.Actual[:32])
			}
		} else if errors.As(err, &formatErr) {
			errorMsg = fmt.Sprintf("Invalid quote format (version %d, size %d bytes)",
				formatErr.Version, formatErr.Size)
		} else if errors.As(err, &certErr) {
			errorMsg = fmt.Sprintf("Certificate chain verification failed: %s", certErr.Reason)
		} else {
			errorMsg = fmt.Sprintf("Quote verification failed: %v", err)
		}

		handleError(errorMsg)
		os.Exit(1)
	}

	// Get quote information
	info := quote.GetQuoteInfo()

	if msg := checkMeasurements(quote, info, expectedMREnclave, expectedMRSigner, expectedMRTD); msg != "" {
		handleError(msg)
		os.Exit(1)
	}

	// Output results based on mode
	if *jsonOutput {
		printJSONOutput(cert, quote, info)
	} else if *raw {
		printRawOutput(quote, info)
	} else if *verbose {
		printVerboseOutput(cert, quote, info)
	} else if !*quiet {
		printStandardOutput(quote)
	}
}

// checkMeasurements compares the expected measurements with the quote and
// returns an error message, or "" if they match.
func checkMeasurements(quote *echeck.Quote, info echeck.QuoteInfo, expectedMREnclave, expectedMRSigner, expectedMRTD []byte) string {
	if quote.IsTDX() {
		if expectedMREnclave != nil || expectedMRSigner != nil {
			return "MRENCLAVE and MRSIGNER cannot be checked on a TDX quote (use --mrtd)"
		}
	} else if expectedMRTD != nil {
		return "MRTD cannot be checked on an SGX quote (use --mrenclave / --mrsigner)"
	}

	if expectedMRTD != nil && !quote.VerifyTDMeasurements(expectedMRTD) {
		if *verbose && !*jsonOutput {
			fmt.Fprintf(os.Stderr, "Expected: %x\n", expectedMRTD)
			fmt.Fprintf(os.Stderr, "Actual: %x\n", quote.TDReport.MRTD)
		}
		return "MRTD value does not match expected value"
	}

	if expectedMREnclave == nil && expectedMRSigner == nil {
		return ""
	}
	if quote.VerifyMeasurements(expectedMREnclave, expectedMRSigner) {
		return ""
	}

	var errorMsg string
	if expectedMREnclave != nil && !quote.VerifyMeasurements(expectedMREnclave, nil) {
		errorMsg = "MRENCLAVE value does not match expected value"
		if *verbose && !*jsonOutput {
			fmt.Fprintf(os.Stderr, "Expected: %x\n", expectedMREnclave)
			fmt.Fprintf(os.Stderr, "Actual: %x\n", info.MREnclave)
		}
	}
	if expectedMRSigner != nil && !quote.VerifyMeasurements(nil, expectedMRSigner) {
		if errorMsg != "" {
			errorMsg += " and MRSIGNER value does not match expected value"
		} else {
			errorMsg = "MRSIGNER value does not match expected value"
		}
		if *verbose && !*jsonOutput {
			fmt.Fprintf(os.Stderr, "Expected: %x\n", expectedMRSigner)
			fmt.Fprintf(os.Stderr, "Actual: %x\n", info.MRSigner)
		}
	}
	return errorMsg
}

func printHelp() {
	fmt.Printf("SGX Certificate Checker (echeck-cli) - Go version %s\n\n", Version)
	fmt.Printf("A utility for extracting and validating Intel SGX and TDX DCAP quotes (versions 3, 4 and 5)\n")
	fmt.Printf("embedded in X.509 certificates, or given as raw quote files.\n\n")
	fmt.Printf("USAGE:\n")
	fmt.Printf("    echeck-cli [OPTIONS] <certificate.pem>\n")
	fmt.Printf("    echeck-cli [OPTIONS] --quote <quote.dat>\n")
	fmt.Printf("    echeck-cli [OPTIONS] -\n\n")
	fmt.Printf("ARGS:\n")
	fmt.Printf("    <certificate.pem>    The X.509 certificate containing an SGX quote to be verified\n")
	fmt.Printf("    -                    Read the input from stdin\n\n")
	fmt.Printf("OPTIONS:\n")
	fmt.Printf("    -h, --help           Display this help message\n")
	fmt.Printf("    --version            Display version information\n")
	fmt.Printf("    -v, --verbose        Enable verbose output (prints detailed verification info)\n")
	fmt.Printf("    -q, --quiet          Quiet mode (only errors will be printed, success is silent)\n")
	fmt.Printf("    -r, --raw            Output in machine-readable format (key=value)\n")
	fmt.Printf("    --json               Output in JSON format\n")
	fmt.Printf("    --quote              The input is a raw binary quote; it is verified on its own\n")
	fmt.Printf("                         (no certificate binding check)\n")
	fmt.Printf("    --time=<unix>        Verify the PCK certificate chain at this time (Unix seconds)\n")
	fmt.Printf("    --mrenclave=<hash>   Verify the SGX quote has the specified MRENCLAVE value (64 hex characters)\n")
	fmt.Printf("    --mrsigner=<hash>    Verify the SGX quote has the specified MRSIGNER value (64 hex characters)\n")
	fmt.Printf("    --mrtd=<hash>        Verify the TDX quote has the specified MRTD value (96 hex characters)\n\n")
	fmt.Printf("EXAMPLES:\n")
	fmt.Printf("    echeck-cli test/sample.pem\n")
	fmt.Printf("    echeck-cli -v test/sample.pem\n")
	fmt.Printf("    echeck-cli --json test/sample.pem\n")
	fmt.Printf("    cat test/sample.pem | echeck-cli -\n")
	fmt.Printf("    echeck-cli --mrenclave=df2493c11fc01708af6913323b64e20ae84b12779dbe44ba428da66dfc4488f5 test/sample.pem\n")
	fmt.Printf("    echeck-cli --quote -v test/quotes/tdx-v4.dat\n")
}

func printUsage() {
	fmt.Fprintf(os.Stderr, "Usage: echeck-cli [OPTIONS] <certificate.pem|->\n")
	fmt.Fprintf(os.Stderr, "       echeck-cli [OPTIONS] --quote <quote.dat|->\n")
	fmt.Fprintf(os.Stderr, "Use --help for more information.\n")
}

func validateHexValue(value, name string, size int) ([]byte, error) {
	if len(value) != size*2 {
		return nil, fmt.Errorf("invalid %s format (expected %d hex characters)", name, size*2)
	}

	decoded, err := hex.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("invalid %s format (not valid hex): %v", name, err)
	}

	return decoded, nil
}

// readInput reads the input file, or stdin for "-", up to 1 MiB.
func readInput(filename string) ([]byte, error) {
	// Maximum input size (1MB is generous for PEM certificates and quotes)
	const maxInputSize = 1 * 1024 * 1024

	if filename == "-" {
		// Read from stdin with size limit to prevent memory exhaustion
		data, err := io.ReadAll(io.LimitReader(os.Stdin, maxInputSize))
		if err != nil {
			return nil, fmt.Errorf("failed to read from stdin: %v", err)
		}
		if len(data) == maxInputSize {
			return nil, fmt.Errorf("input exceeds maximum size of %d bytes", maxInputSize)
		}
		return data, nil
	}

	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %v", err)
	}
	return data, nil
}

func parseCertificate(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM certificate")
	}

	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("expected CERTIFICATE block, got %s", block.Type)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %v", err)
	}

	return cert, nil
}

func teeName(quote *echeck.Quote) string {
	if quote.IsTDX() {
		return "TDX"
	}
	return "SGX"
}

func printStandardOutput(quote *echeck.Quote) {
	fmt.Printf("%s quote verification successful\n", teeName(quote))
}

func printVerboseOutput(cert *x509.Certificate, quote *echeck.Quote, info echeck.QuoteInfo) {
	// Compute and display certificate public key hash
	if cert != nil {
		pubKeyDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
		if err == nil {
			pubKeyHash := echeck.ComputePublicKeyHash(pubKeyDER)
			fmt.Printf("Certificate public key hash verified: %x\n", pubKeyHash)
		}
	}

	if td := quote.TDReport; td != nil {
		fmt.Println("TDX Quote verification successful")
		fmt.Printf("MRTD: %x\n", td.MRTD)
		for i, rtmr := range td.RTMR {
			fmt.Printf("RTMR%d: %x\n", i, rtmr)
		}
		fmt.Printf("MRSEAM: %x\n", td.MRSEAM)
		fmt.Printf("MRSIGNERSEAM: %x\n", td.MRSignerSEAM)
		fmt.Printf("MRCONFIGID: %x\n", td.MRConfigID)
		fmt.Printf("MROWNER: %x\n", td.MROwner)
		fmt.Printf("MROWNERCONFIG: %x\n", td.MROwnerConfig)
		fmt.Printf("TD attributes: %x\n", td.TDAttributes)
		fmt.Printf("XFAM: %x\n", td.XFAM)
		fmt.Printf("TEE TCB SVN: %x\n", td.TEETCBSVN)
		if td.TD15 {
			fmt.Printf("TEE TCB SVN2: %x\n", td.TEETCBSVN2)
			fmt.Printf("MRSERVICETD: %x\n", td.MRServiceTD)
		}
		fmt.Printf("Report data: %x\n", td.ReportData)
		fmt.Printf("TDX Quote: %d bytes\n", len(quote.RawData))
		fmt.Printf("Quote version: %d\n", quote.Version)
		fmt.Printf("Signature type: %d\n", quote.AttestationKeyType)
		fmt.Printf("Body type: %d\n", quote.BodyType)
		fmt.Printf("QE SVN: %d\n", quote.QESVN)
		fmt.Printf("PCE SVN: %d\n", quote.PCESVN)
	} else {
		fmt.Println("SGX Quote verification successful")
		fmt.Printf("MRENCLAVE: %x\n", info.MREnclave)
		fmt.Printf("MRSIGNER: %x\n", info.MRSigner)
		fmt.Printf("ISV Product ID: %d\n", info.ISVProdID)
		fmt.Printf("ISV SVN: %d\n", info.ISVSVN)
		fmt.Printf("SGX Quote extracted: %d bytes\n", len(quote.RawData))

		// Display quote version and signature information
		fmt.Printf("Quote version: %d\n", quote.Quote.Version)
		fmt.Printf("Signature type: %d\n", quote.Quote.SignType)
		if quote.Version != 3 {
			fmt.Printf("Body type: %d\n", quote.BodyType)
		}
		fmt.Printf("QE SVN: %d\n", quote.Quote.QESVN)
		fmt.Printf("PCE SVN: %d\n", quote.Quote.PCESVN)
	}

	// Try to extract and display PCK certificate chain info
	pckChain, err := quote.ExtractPCKCertChain()
	if err == nil {
		fmt.Printf("Found PCK certificate chain (%d certificates)\n", len(pckChain.Certificates))
		for i, cert := range pckChain.Certificates {
			fmt.Printf("Certificate %d: %s\n", i+1, cert.Subject.String())
		}
	}
}

func printRawOutput(quote *echeck.Quote, info echeck.QuoteInfo) {
	if td := quote.TDReport; td != nil {
		fmt.Printf("teetype=tdx\n")
		fmt.Printf("mrtd=%x\n", td.MRTD)
		for i, rtmr := range td.RTMR {
			fmt.Printf("rtmr%d=%x\n", i, rtmr)
		}
		fmt.Printf("mrseam=%x\n", td.MRSEAM)
		fmt.Printf("mrsignerseam=%x\n", td.MRSignerSEAM)
		fmt.Printf("mrconfigid=%x\n", td.MRConfigID)
		fmt.Printf("mrowner=%x\n", td.MROwner)
		fmt.Printf("mrownerconfig=%x\n", td.MROwnerConfig)
		fmt.Printf("tdattributes=%x\n", td.TDAttributes)
		fmt.Printf("xfam=%x\n", td.XFAM)
		fmt.Printf("teetcbsvn=%x\n", td.TEETCBSVN)
		if td.TD15 {
			fmt.Printf("teetcbsvn2=%x\n", td.TEETCBSVN2)
			fmt.Printf("mrservicetd=%x\n", td.MRServiceTD)
		}
		fmt.Printf("reportdata=%x\n", td.ReportData)
		fmt.Printf("version=%d\n", quote.Version)
		fmt.Printf("signtype=%d\n", quote.AttestationKeyType)
		fmt.Printf("bodytype=%d\n", quote.BodyType)
		fmt.Printf("qesvn=%d\n", quote.QESVN)
		fmt.Printf("pcesvn=%d\n", quote.PCESVN)
		return
	}

	fmt.Printf("mrenclave=%x\n", info.MREnclave)
	fmt.Printf("mrsigner=%x\n", info.MRSigner)
	fmt.Printf("version=%d\n", quote.Quote.Version)
	fmt.Printf("signtype=%d\n", quote.Quote.SignType)
	fmt.Printf("isvprodid=%d\n", info.ISVProdID)
	fmt.Printf("isvsvn=%d\n", info.ISVSVN)
	if quote.Version != 3 {
		fmt.Printf("bodytype=%d\n", quote.BodyType)
	}
	fmt.Printf("qesvn=%d\n", quote.Quote.QESVN)
	fmt.Printf("pcesvn=%d\n", quote.Quote.PCESVN)
}

func handleError(message string) {
	if *jsonOutput {
		output := JSONOutput{
			Success: false,
			Error:   message,
		}
		jsonData, _ := json.MarshalIndent(output, "", "  ")
		fmt.Println(string(jsonData))
	} else if !*quiet {
		fmt.Fprintf(os.Stderr, "Error: %s\n", message)
	}
}

func printJSONOutput(cert *x509.Certificate, quote *echeck.Quote, info echeck.QuoteInfo) {
	output := JSONOutput{
		Success: true,
		Quote: &JSONQuoteInfo{
			Version:     quote.Quote.Version,
			SignType:    quote.Quote.SignType,
			QESVN:       quote.Quote.QESVN,
			PCESVN:      quote.Quote.PCESVN,
			RawDataSize: len(quote.RawData),
		},
	}
	if quote.Version != 3 {
		output.Quote.TEEType = teeName(quote)
		output.Quote.BodyType = quote.BodyType
	}

	if td := quote.TDReport; td != nil {
		m := &JSONTDMeasurements{
			MRTD:          hex.EncodeToString(td.MRTD[:]),
			MRSEAM:        hex.EncodeToString(td.MRSEAM[:]),
			MRSignerSEAM:  hex.EncodeToString(td.MRSignerSEAM[:]),
			MRConfigID:    hex.EncodeToString(td.MRConfigID[:]),
			MROwner:       hex.EncodeToString(td.MROwner[:]),
			MROwnerConfig: hex.EncodeToString(td.MROwnerConfig[:]),
			TDAttributes:  hex.EncodeToString(td.TDAttributes[:]),
			XFAM:          hex.EncodeToString(td.XFAM[:]),
			TEETCBSVN:     hex.EncodeToString(td.TEETCBSVN[:]),
			ReportData:    hex.EncodeToString(td.ReportData[:]),
		}
		for i, rtmr := range td.RTMR {
			m.RTMR[i] = hex.EncodeToString(rtmr[:])
		}
		if td.TD15 {
			m.TEETCBSVN2 = hex.EncodeToString(td.TEETCBSVN2[:])
			m.MRServiceTD = hex.EncodeToString(td.MRServiceTD[:])
		}
		output.TDMeasurements = m
	} else {
		output.Measurements = &JSONMeasurements{
			MREnclave: fmt.Sprintf("%x", info.MREnclave),
			MRSigner:  fmt.Sprintf("%x", info.MRSigner),
			ISVProdID: info.ISVProdID,
			ISVSVN:    info.ISVSVN,
		}
	}

	if cert != nil {
		output.Certificate = &JSONCertInfo{
			Subject: cert.Subject.String(),
			Issuer:  cert.Issuer.String(),
		}

		// Compute and add certificate public key hash
		pubKeyDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
		if err == nil {
			pubKeyHash := echeck.ComputePublicKeyHash(pubKeyDER)
			output.Certificate.PublicKeyHash = fmt.Sprintf("%x", pubKeyHash)
		}
	}

	// Try to extract and add PCK certificate chain info
	pckChain, err := quote.ExtractPCKCertChain()
	if err == nil {
		pckCertChain := &JSONPCKCertChain{
			CertificateCount: len(pckChain.Certificates),
			Certificates:     make([]JSONPCKCertificate, len(pckChain.Certificates)),
		}
		for i, cert := range pckChain.Certificates {
			pckCertChain.Certificates[i] = JSONPCKCertificate{
				Subject: cert.Subject.String(),
				Issuer:  cert.Issuer.String(),
			}
		}
		output.PCKCertChain = pckCertChain
	}

	jsonData, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		handleError(fmt.Sprintf("Failed to marshal JSON output: %v", err))
		os.Exit(1)
	}
	fmt.Println(string(jsonData))
}
