package echeck

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// Intel SGX Root CA certificate embedded in the library
const intelSGXRootCA = `-----BEGIN CERTIFICATE-----
MIICjzCCAjSgAwIBAgIUImUM1lqdNInzg7SVUr9QGzknBqwwCgYIKoZIzj0EAwIw
aDEaMBgGA1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENv
cnBvcmF0aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJ
BgNVBAYTAlVTMB4XDTE4MDUyMTEwNDUxMFoXDTQ5MTIzMTIzNTk1OVowaDEaMBgG
A1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENvcnBvcmF0
aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJBgNVBAYT
AlVTMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEC6nEwMDIYZOj/iPWsCzaEKi7
1OiOSLRFhWGjbnBVJfVnkY4u3IjkDYYL0MxO4mqsyYjlBalTVYxFP2sJBK5zlKOB
uzCBuDAfBgNVHSMEGDAWgBQiZQzWWp00ifODtJVSv1AbOScGrDBSBgNVHR8ESzBJ
MEegRaBDhkFodHRwczovL2NlcnRpZmljYXRlcy50cnVzdGVkc2VydmljZXMuaW50
ZWwuY29tL0ludGVsU0dYUm9vdENBLmRlcjAdBgNVHQ4EFgQUImUM1lqdNInzg7SV
Ur9QGzknBqwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQEwCgYI
KoZIzj0EAwIDSQAwRgIhAOW/5QkR+S9CiSDcNoowLuPRLsWGf/Yi7GSX94BgwTwg
AiEA4J0lrHoMs+Xo5o/sX6O9QWxHRAvZUGOdRQ7cvqRXaqI=
-----END CERTIFICATE-----`

// SGXAuthData represents the authentication data structure in quote signatures
type SGXAuthData struct {
	AuthDataSize uint16   // Size of auth data (typically 0x0020)
	AuthData     [32]byte // 32 bytes of auth data
	CertType     uint16   // Certificate type (typically 0x0005)
	CertDataSize uint32   // Size of certificate data (4 bytes)
	CertData     []byte   // Certificate data (PEM formatted PCK certs)
}

// PCKCertChain represents the extracted PCK certificate chain from a quote
type PCKCertChain struct {
	PCKCert          *x509.Certificate   // Leaf PCK certificate
	IntermediateCert *x509.Certificate   // Intermediate certificate (optional)
	Certificates     []*x509.Certificate // All certificates in the chain
}

// GetIntelSGXCertPool returns a certificate pool pre-initialized with Intel's SGX Root CA
func GetIntelSGXCertPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()

	// Parse the Intel SGX Root CA certificate
	block, _ := pem.Decode([]byte(intelSGXRootCA))
	if block == nil {
		return nil, errors.New("failed to decode Intel SGX Root CA certificate")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("unexpected PEM block type: %s (expected CERTIFICATE)", block.Type)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse Intel SGX Root CA certificate: %v", err)
	}

	pool.AddCert(cert)
	return pool, nil
}

// ExtractPCKCertChain extracts the PCK certificate chain from the quote's
// signature data (QE certification data, nested in certification data of
// type 6 for version 4 and 5 quotes).
func (q *Quote) ExtractPCKCertChain() (*PCKCertChain, error) {
	if !isSupportedVersion(q.Quote.Version) {
		return nil, ErrUnsupportedQuoteVersion{Version: q.Quote.Version}
	}

	// Parse the signature data to find the authentication data
	authData, err := q.parseAuthData()
	if err != nil {
		return nil, fmt.Errorf("failed to parse authentication data: %v", err)
	}

	// Extract certificates from the PEM data
	certs, err := parsePEMCertificates(authData.CertData)
	if err != nil {
		return nil, fmt.Errorf("failed to parse PEM certificates: %v", err)
	}

	if len(certs) == 0 {
		return nil, errors.New("no certificates found in authentication data")
	}

	chain := &PCKCertChain{
		Certificates: certs,
		PCKCert:      certs[0], // First certificate is the leaf (PCK) certificate
	}

	// Second certificate is the intermediate certificate (if present)
	if len(certs) > 1 {
		chain.IntermediateCert = certs[1]
	}

	return chain, nil
}

// parseAuthData parses the authentication data and PCK certificate chain from
// the quote signature. AuthData holds the first 32 bytes of the QE
// authentication data; AuthDataSize gives its actual length.
func (q *Quote) parseAuthData() (*SGXAuthData, error) {
	d, err := q.parseQECertData()
	if err != nil {
		return nil, err
	}

	authData := &SGXAuthData{
		AuthDataSize: uint16(len(d.authData)),
		CertType:     certDataTypePCKChain,
		CertDataSize: uint32(len(d.certData)),
		CertData:     append([]byte(nil), d.certData...),
	}
	copy(authData.AuthData[:], d.authData)
	return authData, nil
}

// parsePEMCertificates parses multiple PEM certificates from data
func parsePEMCertificates(data []byte) ([]*x509.Certificate, error) {
	// Limit certificate chain depth to prevent resource exhaustion
	// SGX chains are typically: PCK -> Intermediate -> Root (3 certs)
	const maxCertChainLength = 10

	var certs []*x509.Certificate
	remaining := data

	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil {
			break
		}

		if block.Type != "CERTIFICATE" {
			remaining = rest
			continue
		}

		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse certificate: %v", err)
		}

		certs = append(certs, cert)
		remaining = rest

		// Enforce chain depth limit
		if len(certs) >= maxCertChainLength {
			break
		}
	}

	return certs, nil
}

// VerifyCertificateChain verifies the PCK certificate chain against trusted
// CAs at the current time.
func (chain *PCKCertChain) VerifyCertificateChain(trustedCAs *x509.CertPool) error {
	return chain.VerifyCertificateChainAt(trustedCAs, time.Time{})
}

// VerifyCertificateChainAt verifies the PCK certificate chain against trusted
// CAs at time t (the zero time means the current time).
func (chain *PCKCertChain) VerifyCertificateChainAt(trustedCAs *x509.CertPool, t time.Time) error {
	if chain.PCKCert == nil {
		return errors.New("no PCK certificate to verify")
	}

	if trustedCAs == nil {
		return errors.New("no trusted CA certificate pool provided")
	}

	// Create intermediate certificate pool if we have intermediate certificates
	intermediates := x509.NewCertPool()
	if chain.IntermediateCert != nil {
		intermediates.AddCert(chain.IntermediateCert)
	}

	// Add any additional intermediate certificates
	for i, cert := range chain.Certificates {
		if i > 0 && i < len(chain.Certificates)-1 { // Skip leaf (index 0) and potential root (last)
			intermediates.AddCert(cert)
		}
	}

	// Verify the certificate chain
	opts := x509.VerifyOptions{
		Roots:         trustedCAs,
		Intermediates: intermediates,
		CurrentTime:   t,
	}

	_, err := chain.PCKCert.Verify(opts)
	if err != nil {
		return fmt.Errorf("PCK certificate chain verification failed: %v", err)
	}

	return nil
}

// VerifyWithIntelCAs verifies the PCK certificate chain against the Intel SGX
// Root CA at the current time.
func (chain *PCKCertChain) VerifyWithIntelCAs() error {
	return chain.VerifyWithIntelCAsAt(time.Time{})
}

// VerifyWithIntelCAsAt verifies the PCK certificate chain against the Intel
// SGX Root CA at time t (the zero time means the current time).
func (chain *PCKCertChain) VerifyWithIntelCAsAt(t time.Time) error {
	pool, err := GetIntelSGXCertPool()
	if err != nil {
		return fmt.Errorf("failed to get Intel SGX certificate pool: %v", err)
	}

	return chain.VerifyCertificateChainAt(pool, t)
}
