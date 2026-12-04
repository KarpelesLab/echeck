// Package echeck verifies Intel DCAP quotes (ECDSA P-256 attestation key) for
// SGX enclaves and TDX trust domains: quote versions 3, 4 and 5. Quotes can be
// extracted from X.509 certificates (RA-TLS) and verified against them, or
// parsed and verified on their own. See docs/QUOTE_FORMATS.md for the formats.
package echeck

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"time"
)

const (
	// SGXQuoteOID is the OID for Intel SGX quote extensions in X.509 certificates
	SGXQuoteOID = "1.3.6.1.4.1.311.105.1"
)

// QuoteInfo contains the essential measurements extracted from an SGX quote
type QuoteInfo struct {
	MREnclave  [32]byte // MRENCLAVE value (32 bytes)
	MRSigner   [32]byte // MRSIGNER value (32 bytes)
	ISVProdID  uint16   // ISV Product ID
	ISVSVN     uint16   // ISV SVN (Security Version Number)
	ReportData [64]byte // Report data from the quote
}

// Specific error types for different verification failures

// ErrReportDataMismatch indicates the report data doesn't match the certificate's public key hash
type ErrReportDataMismatch struct {
	Expected []byte
	Actual   []byte
}

func (e ErrReportDataMismatch) Error() string {
	return fmt.Sprintf("report data does not match certificate public key hash: expected %x, got %x", e.Expected[:32], e.Actual[:32])
}

// ErrInvalidQuoteFormat indicates the quote format or version is invalid
type ErrInvalidQuoteFormat struct {
	Version uint16
	Size    int
}

func (e ErrInvalidQuoteFormat) Error() string {
	return fmt.Sprintf("invalid quote format: version %d, size %d bytes", e.Version, e.Size)
}

// ErrCertChainVerification indicates certificate chain verification failed
type ErrCertChainVerification struct {
	Reason string
}

func (e ErrCertChainVerification) Error() string {
	return fmt.Sprintf("certificate chain verification failed: %s", e.Reason)
}

// SGXQuoteHeader represents the header structure that precedes SGX quote data
type SGXQuoteHeader struct {
	Version  uint32 // Version of the header structure
	Type     uint32 // Type of quote or data that follows
	Size     uint32 // Size of the data after this header
	Reserved uint32 // Reserved field, possibly for alignment or future use
}

// SGXReportBody represents the SGX report body structure (384 bytes)
type SGXReportBody struct {
	CPUSVN       [16]byte // Security Version of the CPU
	MiscSelect   uint32   // Which fields defined in SSA.MISC
	Reserved1    [12]byte // Reserved field 1
	ISVExtProdID [16]byte // ISV assigned Extended Product ID
	Attributes   [16]byte // Any special Capabilities the Enclave possess
	MREnclave    [32]byte // The value of the enclave's ENCLAVE measurement
	Reserved2    [32]byte // Reserved field 2
	MRSigner     [32]byte // The value of the enclave's SIGNER measurement
	Reserved3    [32]byte // Reserved field 3
	ConfigID     [64]byte // CONFIGID
	ISVProdID    uint16   // Product ID of the Enclave
	ISVSVN       uint16   // Security Version of the Enclave
	ConfigSVN    uint16   // CONFIGSVN
	Reserved4    [42]byte // Reserved field 4
	ISVFamilyID  [16]byte // ISV assigned Family ID
	ReportData   [64]byte // Data provided by the user
}

// SGXQuote represents the complete SGX quote structure
type SGXQuote struct {
	Version       uint16        // Quote version
	SignType      uint16        // Signature type
	EPIDGroupID   [4]byte       // EPID Group ID
	QESVN         uint16        // QE SVN
	PCESVN        uint16        // PCE SVN
	XEID          uint32        // Extended Enclave ID
	Basename      [32]byte      // Basename
	ReportBody    SGXReportBody // Report body (384 bytes)
	SignatureLen  uint32        // Length of signature data
	SignatureData []byte        // Variable-length signature data
}

// SGXECDSASignatureData represents the ECDSA signature data structure for SGX quotes
type SGXECDSASignatureData struct {
	Signature         [64]byte      // ECDSA signature (r=32 bytes, s=32 bytes)
	AttestationPubKey [64]byte      // Attestation public key (x=32 bytes, y=32 bytes)
	QEReport          SGXReportBody // QE report (384 bytes)
	QEReportSignature [64]byte      // QE report signature (64 bytes)
	// Additional authentication data follows...
}

// Quote represents a parsed DCAP quote (version 3, 4 or 5) with its raw data.
//
// Quote holds the legacy SGX view of the quote (header fields interpreted as
// in a v3 quote, and the SGX report body for SGX quotes). For TDX quotes,
// Quote.ReportBody is zero and TDReport holds the TD report.
type Quote struct {
	RawData []byte   // Raw quote data (may include trailing bytes after the signature data)
	Quote   SGXQuote // Legacy SGX view of the quote

	Version            uint16    // Quote version (3, 4 or 5); same as Quote.Version
	AttestationKeyType uint16    // Attestation key type (2 = ECDSA P-256)
	TEEType            uint32    // TEETypeSGX or TEETypeTDX (always TEETypeSGX for v3)
	BodyType           uint16    // BodyTypeSGX, BodyTypeTD10, BodyTypeTD15 or BodyTypeTD15Ex
	QESVN              uint16    // Quoting enclave SVN
	PCESVN             uint16    // Provisioning certification enclave SVN
	QEVendorID         [16]byte  // Quoting enclave vendor ID
	UserData           [20]byte  // Header user data
	TDReport           *TDReport // TD report for TDX quotes, nil for SGX quotes

	signedLen int // length of the signed region (header + body)
}

// ParseQuote parses a raw DCAP quote (version 3, 4 or 5, ECDSA P-256
// attestation key). Bytes after the signature data are ignored. The data is
// copied. Parsing does not verify anything: use Verify or VerifyAt.
func ParseQuote(data []byte) (*Quote, error) {
	return parseQuoteData(append([]byte(nil), data...))
}

// IsTDX reports whether the quote is for a TDX trust domain.
func (q *Quote) IsTDX() bool {
	return q.TDReport != nil
}

// ReportData returns the report data of the quote body: from the SGX report
// for SGX quotes, from the TD report for TDX quotes.
func (q *Quote) ReportData() [64]byte {
	if q.TDReport != nil {
		return q.TDReport.ReportData
	}
	return q.Quote.ReportBody.ReportData
}

// ExtractQuote extracts an SGX quote from an X.509 certificate
func ExtractQuote(cert *x509.Certificate) (*Quote, error) {
	if cert == nil {
		return nil, errors.New("certificate is nil")
	}

	// Look for the SGX quote extension
	var quoteData []byte
	for _, ext := range cert.Extensions {
		if ext.Id.String() == SGXQuoteOID {
			quoteData = ext.Value
			break
		}
	}

	if quoteData == nil {
		return nil, errors.New("SGX quote extension not found in certificate")
	}

	// The quote extension data may be directly the raw bytes or wrapped in ASN.1
	// Try direct parsing first, then ASN.1 if that fails
	var rawQuoteData []byte

	// First try to parse as ASN.1 OCTET STRING
	if _, err := asn1.Unmarshal(quoteData, &rawQuoteData); err != nil {
		// If ASN.1 parsing fails, use the raw extension data directly
		rawQuoteData = quoteData
	}

	// Check if we have at least enough data for the header
	if len(rawQuoteData) < 16 { // sizeof(SGXQuoteHeader)
		return nil, errors.New("SGX quote data too short for header")
	}

	// Parse the header
	header := SGXQuoteHeader{
		Version:  binary.LittleEndian.Uint32(rawQuoteData[0:4]),
		Type:     binary.LittleEndian.Uint32(rawQuoteData[4:8]),
		Size:     binary.LittleEndian.Uint32(rawQuoteData[8:12]),
		Reserved: binary.LittleEndian.Uint32(rawQuoteData[12:16]),
	}

	// Verify the size makes sense
	if header.Size > uint32(len(rawQuoteData)-16) {
		return nil, fmt.Errorf("SGX quote size in header (%d) exceeds available data (%d)", header.Size, len(rawQuoteData)-16)
	}

	// Extract the actual quote data (after the header)
	actualQuoteData := rawQuoteData[16 : 16+header.Size]

	// Parse the quote
	quote, err := parseQuoteData(actualQuoteData)
	if err != nil {
		return nil, fmt.Errorf("failed to parse SGX quote: %w", err)
	}

	return quote, nil
}

// parseQuote parses raw quote data and returns its legacy SGXQuote view.
func parseQuote(data []byte) (*SGXQuote, error) {
	q, err := parseQuoteData(data)
	if err != nil {
		return nil, err
	}
	return &q.Quote, nil
}

// parseReportBody parses the SGX report body structure
func parseReportBody(data []byte, reportBody *SGXReportBody) error {
	if len(data) < 384 {
		return fmt.Errorf("report body data too short: %d bytes, need 384", len(data))
	}

	offset := 0

	copy(reportBody.CPUSVN[:], data[offset:offset+16])
	offset += 16

	reportBody.MiscSelect = binary.LittleEndian.Uint32(data[offset : offset+4])
	offset += 4

	copy(reportBody.Reserved1[:], data[offset:offset+12])
	offset += 12

	copy(reportBody.ISVExtProdID[:], data[offset:offset+16])
	offset += 16

	copy(reportBody.Attributes[:], data[offset:offset+16])
	offset += 16

	copy(reportBody.MREnclave[:], data[offset:offset+32])
	offset += 32

	copy(reportBody.Reserved2[:], data[offset:offset+32])
	offset += 32

	copy(reportBody.MRSigner[:], data[offset:offset+32])
	offset += 32

	copy(reportBody.Reserved3[:], data[offset:offset+32])
	offset += 32

	copy(reportBody.ConfigID[:], data[offset:offset+64])
	offset += 64

	reportBody.ISVProdID = binary.LittleEndian.Uint16(data[offset : offset+2])
	offset += 2

	reportBody.ISVSVN = binary.LittleEndian.Uint16(data[offset : offset+2])
	offset += 2

	reportBody.ConfigSVN = binary.LittleEndian.Uint16(data[offset : offset+2])
	offset += 2

	copy(reportBody.Reserved4[:], data[offset:offset+42])
	offset += 42

	copy(reportBody.ISVFamilyID[:], data[offset:offset+16])
	offset += 16

	copy(reportBody.ReportData[:], data[offset:offset+64])

	return nil
}

// GetQuoteInfo extracts the essential information from a quote. For TDX
// quotes the SGX fields are zero and ReportData comes from the TD report.
func (q *Quote) GetQuoteInfo() QuoteInfo {
	return QuoteInfo{
		MREnclave:  q.Quote.ReportBody.MREnclave,
		MRSigner:   q.Quote.ReportBody.MRSigner,
		ISVProdID:  q.Quote.ReportBody.ISVProdID,
		ISVSVN:     q.Quote.ReportBody.ISVSVN,
		ReportData: q.ReportData(),
	}
}

// VerifyMeasurements verifies a quote against expected MRENCLAVE and MRSIGNER
// values (32 bytes each, nil to skip). Comparisons are constant-time. Always
// returns false for TDX quotes, which have no MRENCLAVE or MRSIGNER.
func (q *Quote) VerifyMeasurements(expectedMREnclave, expectedMRSigner []byte) bool {
	if q.IsTDX() || q.TEEType == TEETypeTDX {
		return false
	}

	if expectedMREnclave != nil {
		if len(expectedMREnclave) != 32 {
			return false
		}
		// Use constant-time comparison to prevent timing attacks
		if subtle.ConstantTimeCompare(q.Quote.ReportBody.MREnclave[:], expectedMREnclave) != 1 {
			return false
		}
	}

	if expectedMRSigner != nil {
		if len(expectedMRSigner) != 32 {
			return false
		}
		// Use constant-time comparison to prevent timing attacks
		if subtle.ConstantTimeCompare(q.Quote.ReportBody.MRSigner[:], expectedMRSigner) != 1 {
			return false
		}
	}

	return true
}

// VerifyTDMeasurements reports whether a TDX quote's MRTD equals expectedMRTD
// (48 bytes), using a constant-time comparison. Always returns false for SGX
// quotes.
func (q *Quote) VerifyTDMeasurements(expectedMRTD []byte) bool {
	if q.TDReport == nil || len(expectedMRTD) != 48 {
		return false
	}
	return subtle.ConstantTimeCompare(q.TDReport.MRTD[:], expectedMRTD) == 1
}

// VerifyECDSASignature verifies the quote's ECDSA signature over the signed
// region (header and body) with the attestation key carried in the quote.
func (q *Quote) VerifyECDSASignature() error {
	if !isSupportedVersion(q.Quote.Version) {
		return ErrUnsupportedQuoteVersion{Version: q.Quote.Version}
	}

	if len(q.Quote.SignatureData) < 64+64 {
		return fmt.Errorf("signature data too short for ECDSA format: %d bytes", len(q.Quote.SignatureData))
	}

	// Extract signature components from signature data
	sigData := q.Quote.SignatureData
	sigR := sigData[0:32]
	sigS := sigData[32:64]

	// Extract attestation public key
	pubKeyX := sigData[64:96]
	pubKeyY := sigData[96:128]

	// Create the attestation public key
	pubKey, err := q.createAttestationPublicKey(pubKeyX, pubKeyY)
	if err != nil {
		return fmt.Errorf("failed to create attestation public key: %v", err)
	}

	// Compute the quote hash for signature verification
	quoteHash, err := q.computeQuoteHash()
	if err != nil {
		return fmt.Errorf("failed to compute quote hash: %v", err)
	}

	// Verify the ECDSA signature
	if err := q.verifyECDSASignature(quoteHash, sigR, sigS, pubKey); err != nil {
		return fmt.Errorf("ECDSA signature verification failed: %v", err)
	}

	return nil
}

// createAttestationPublicKey creates an ECDSA public key from X,Y coordinates
func (q *Quote) createAttestationPublicKey(pubKeyX, pubKeyY []byte) (*ecdsa.PublicKey, error) {
	if len(pubKeyX) != 32 || len(pubKeyY) != 32 {
		return nil, fmt.Errorf("invalid public key coordinate length: x=%d, y=%d", len(pubKeyX), len(pubKeyY))
	}

	// Convert byte arrays to big integers
	x := new(big.Int).SetBytes(pubKeyX)
	y := new(big.Int).SetBytes(pubKeyY)

	// Create the public key using P-256 curve (secp256r1)
	pubKey := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     x,
		Y:     y,
	}

	// Verify the public key is on the curve
	if !pubKey.Curve.IsOnCurve(x, y) {
		return nil, fmt.Errorf("public key coordinates are not on the P-256 curve")
	}

	return pubKey, nil
}

// computeQuoteHash computes the SHA-256 hash of the signed region: the header
// and body, up to (but not including) the signature data length field.
func (q *Quote) computeQuoteHash() ([]byte, error) {
	n := q.signedRegionLen()
	if len(q.RawData) < n {
		return nil, fmt.Errorf("quote data too short for hash computation: %d bytes", len(q.RawData))
	}

	hash := sha256.Sum256(q.RawData[:n])
	return hash[:], nil
}

// verifyECDSASignature verifies the ECDSA signature using the provided parameters
func (q *Quote) verifyECDSASignature(hash, sigR, sigS []byte, pubKey *ecdsa.PublicKey) error {
	if len(sigR) != 32 || len(sigS) != 32 {
		return fmt.Errorf("invalid signature component length: r=%d, s=%d", len(sigR), len(sigS))
	}

	// Convert signature components to big integers
	r := new(big.Int).SetBytes(sigR)
	s := new(big.Int).SetBytes(sigS)

	// Verify the signature
	valid := ecdsa.Verify(pubKey, hash, r, s)
	if !valid {
		return fmt.Errorf("ECDSA signature verification failed")
	}

	return nil
}

// VerifyAttestationKey verifies that the attestation key in the quote can be properly extracted
// and is a valid ECDSA key. This is a basic structural check.
// For full certification verification, use VerifyAttestationKeyCertification with the PCK certificate.
func (q *Quote) VerifyAttestationKey() error {
	if !isSupportedVersion(q.Quote.Version) {
		return ErrUnsupportedQuoteVersion{Version: q.Quote.Version}
	}

	if len(q.Quote.SignatureData) < 64+64 {
		return fmt.Errorf("signature data too short for attestation key extraction: %d bytes", len(q.Quote.SignatureData))
	}

	// Extract attestation public key from quote signature data
	sigData := q.Quote.SignatureData
	pubKeyX := sigData[64:96]
	pubKeyY := sigData[96:128]

	// Create the attestation public key from the quote - this validates it's a proper ECDSA key
	_, err := q.createAttestationPublicKey(pubKeyX, pubKeyY)
	if err != nil {
		return fmt.Errorf("failed to create attestation public key from quote: %v", err)
	}

	// Attestation key is valid and extractable
	return nil
}

// VerifyAttestationKeyCertification performs the critical cryptographic verification that links
// the attestation key to Intel's chain of trust. This verifies:
//
//  1. QE Report Signature: The QE Report is signed by the PCK certificate's private key,
//     proving the QE Report was generated by genuine Intel SGX hardware certified by Intel.
//
//  2. Attestation Key Binding: The QE Report's report_data contains SHA256(attestation_key || auth_data),
//     proving the attestation key is bound to the certified QE Report.
//
// Without these verifications, an attacker could substitute their own attestation key
// and generate fake quotes that would appear valid.
func (q *Quote) VerifyAttestationKeyCertification(pckCert *x509.Certificate) error {
	if !isSupportedVersion(q.Quote.Version) {
		return ErrUnsupportedQuoteVersion{Version: q.Quote.Version}
	}

	if pckCert == nil {
		return errors.New("PCK certificate is nil")
	}

	// Get the PCK public key
	pckPubKey, ok := pckCert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("PCK certificate public key is not an ECDSA key")
	}

	// Verify the curve is P-256
	if pckPubKey.Curve != elliptic.P256() {
		return errors.New("PCK certificate public key is not on the P-256 curve")
	}

	// Step 1: Verify the QE Report signature using the PCK certificate's public key
	if err := q.verifyQEReportSignature(pckPubKey); err != nil {
		return fmt.Errorf("QE Report signature verification failed - attestation key is NOT certified by Intel: %v", err)
	}

	// Step 2: Verify that the attestation key is bound to the QE Report
	if err := q.verifyQEReportData(); err != nil {
		return fmt.Errorf("attestation key binding verification failed - attestation key is NOT bound to the certified QE Report: %v", err)
	}

	return nil
}

// verifyQEReportSignature verifies the QE Report signature using the PCK certificate's public key.
// This proves the QE Report was generated by Intel SGX hardware certified by Intel.
func (q *Quote) verifyQEReportSignature(pckPubKey *ecdsa.PublicKey) error {
	d, err := q.parseQECertData()
	if err != nil {
		return err
	}

	qeReportHash := sha256.Sum256(d.qeReport)
	r := new(big.Int).SetBytes(d.qeReportSig[0:32])
	s := new(big.Int).SetBytes(d.qeReportSig[32:64])

	if !ecdsa.Verify(pckPubKey, qeReportHash[:], r, s) {
		return errors.New("ECDSA signature verification failed")
	}

	return nil
}

// verifyQEReportData verifies that the QE Report's report_data is
// SHA-256(attestation_key || auth_data) followed by 32 zero bytes. This proves
// the attestation key is bound to the QE Report certified by Intel.
func (q *Quote) verifyQEReportData() error {
	d, err := q.parseQECertData()
	if err != nil {
		return err
	}

	attestPubKey := q.Quote.SignatureData[64:128]
	qeReportData := d.qeReport[320:384]

	h := sha256.New()
	h.Write(attestPubKey)
	h.Write(d.authData)
	expectedHash := h.Sum(nil)

	// Use constant-time comparison to prevent timing attacks
	if subtle.ConstantTimeCompare(expectedHash, qeReportData[:32]) != 1 {
		return fmt.Errorf("QE Report report_data does not match expected hash of attestation key")
	}
	for _, b := range qeReportData[32:] {
		if b != 0 {
			return fmt.Errorf("QE Report report_data has non-zero padding")
		}
	}

	return nil
}

// ComputePublicKeyHash computes SHA-256 hash of a public key in DER format
func ComputePublicKeyHash(pubKeyDER []byte) []byte {
	hash := sha256.Sum256(pubKeyDER)
	return hash[:]
}

// VerifyQuote verifies a quote against the certificate it was extracted from,
// at the current time. See VerifyQuoteAt.
func VerifyQuote(cert *x509.Certificate, quote *Quote) error {
	return VerifyQuoteAt(cert, quote, time.Time{})
}

// VerifyQuoteAt verifies a quote against the certificate it was extracted
// from, with the PCK certificate chain checked at time t (the zero time means
// the current time). It checks that the quote's report data is the SHA-256
// hash of the certificate's public key followed by 32 zero bytes, then
// performs the checks of Quote.VerifyAt.
//
// Returns nil if verification succeeds, or a specific error if any check fails.
func VerifyQuoteAt(cert *x509.Certificate, quote *Quote, t time.Time) error {
	if cert == nil || quote == nil {
		return errors.New("certificate or quote is nil")
	}

	// Step 1: Verify that the report data matches the certificate's public key hash
	pubKeyDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return fmt.Errorf("failed to marshal public key: %v", err)
	}

	pubKeyHash := sha256.Sum256(pubKeyDER)
	reportData := quote.ReportData()

	// Check if the first 32 bytes of report data match the public key hash
	// Use constant-time comparison to prevent timing attacks
	if subtle.ConstantTimeCompare(reportData[:32], pubKeyHash[:]) != 1 {
		return ErrReportDataMismatch{
			Expected: pubKeyHash[:],
			Actual:   reportData[:],
		}
	}

	// Verify the remaining bytes (32-63) of report data are zero (padding)
	for i := 32; i < 64; i++ {
		if reportData[i] != 0 {
			return fmt.Errorf("non-zero padding found in report data at position %d: 0x%02x", i, reportData[i])
		}
	}

	return quote.VerifyAt(t)
}

// Verify verifies the quote on its own, at the current time. See VerifyAt.
func (q *Quote) Verify() error {
	return q.VerifyAt(time.Time{})
}

// VerifyAt verifies the quote on its own (without binding it to a
// certificate), with the PCK certificate chain checked at time t (the zero
// time means the current time):
//
//  1. the quote version is supported (3, 4 or 5);
//  2. the ECDSA signature over the header and body verifies with the
//     attestation key;
//  3. the PCK certificate chain verifies up to the Intel SGX Root CA;
//  4. the QE report is signed by the PCK certificate and binds the
//     attestation key.
//
// It does not check the enclave or TD measurements, which the caller must
// compare, nor TCB status or revocation.
func (q *Quote) VerifyAt(t time.Time) error {
	if q == nil {
		return errors.New("quote is nil")
	}

	// Step 1: Basic quote validation
	if !isSupportedVersion(q.Quote.Version) || len(q.RawData) <= q.signedRegionLen() {
		return ErrInvalidQuoteFormat{
			Version: q.Quote.Version,
			Size:    len(q.RawData),
		}
	}

	// Step 2: ECDSA signature verification - proves quote authenticity
	if err := q.VerifyECDSASignature(); err != nil {
		return fmt.Errorf("ECDSA signature verification failed: %v", err)
	}

	// Step 3: PCK certificate chain validation - establishes Intel's authority
	pckChain, err := q.ExtractPCKCertChain()
	if err != nil {
		return ErrCertChainVerification{
			Reason: fmt.Sprintf("failed to extract PCK certificate chain: %v", err),
		}
	}

	if err := pckChain.VerifyWithIntelCAsAt(t); err != nil {
		return ErrCertChainVerification{
			Reason: err.Error(),
		}
	}

	// Step 4: Verify attestation key certification - the QE report is signed
	// by the PCK key and binds the attestation key.
	if err := q.VerifyAttestationKeyCertification(pckChain.PCKCert); err != nil {
		return fmt.Errorf("attestation key certification failed: %v", err)
	}

	return nil
}
