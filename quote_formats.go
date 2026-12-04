package echeck

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// TEE types found in the header of version 4 and 5 quotes.
const (
	// TEETypeSGX identifies a quote produced for an Intel SGX enclave.
	TEETypeSGX uint32 = 0x00000000
	// TEETypeTDX identifies a quote produced for an Intel TDX trust domain.
	TEETypeTDX uint32 = 0x00000081
)

// Quote body types. Version 5 quotes carry the body type explicitly; for
// versions 3 and 4 it is derived from the quote version and TEE type.
const (
	// BodyTypeSGX is an SGX enclave report (384 bytes).
	BodyTypeSGX uint16 = 1
	// BodyTypeTD10 is a TD report 1.0 (584 bytes).
	BodyTypeTD10 uint16 = 2
	// BodyTypeTD15 is a TD report 1.5 (648 bytes).
	BodyTypeTD15 uint16 = 3
	// BodyTypeTD15Ex is a TD report 1.5 extended (885 bytes).
	BodyTypeTD15Ex uint16 = 4
)

// AttestationKeyTypeECDSAP256 is the only supported attestation key type
// (ECDSA-256 with the P-256 curve).
const AttestationKeyTypeECDSAP256 uint16 = 2

const (
	quoteHeaderSize      = 48
	bodyDescriptorSize   = 6
	sgxReportSize        = 384
	tdReport10Size       = 584
	tdReport15Size       = 648
	tdReport15ExSize     = 885
	maxCertDataSize      = 64 * 1024
	certDataTypePCKChain = 5
	certDataTypeQEReport = 6
)

// ErrUnsupportedQuoteVersion indicates a quote version other than 3, 4 or 5.
// Versions 1 and 2 are EPID quotes, which can only be verified by Intel's
// retired attestation service.
type ErrUnsupportedQuoteVersion struct {
	Version uint16
}

func (e ErrUnsupportedQuoteVersion) Error() string {
	return fmt.Sprintf("unsupported quote version %d (only ECDSA quote versions 3, 4 and 5 are supported)", e.Version)
}

// TDReport holds the fields of a TD report (the body of a TDX quote).
// TD report 1.0 fields are always set; TEETCBSVN2 and MRServiceTD are only
// meaningful when TD15 is true.
type TDReport struct {
	TEETCBSVN      [16]byte    // TEE TCB SVN
	MRSEAM         [48]byte    // Measurement of the TDX module
	MRSignerSEAM   [48]byte    // Signer of the TDX module
	SEAMAttributes [8]byte     // TDX module attributes
	TDAttributes   [8]byte     // TD attributes
	XFAM           [8]byte     // Extended features available mask
	MRTD           [48]byte    // Measurement of the initial TD contents
	MRConfigID     [48]byte    // Software-defined ID for the TD configuration
	MROwner        [48]byte    // Software-defined ID for the TD owner
	MROwnerConfig  [48]byte    // Software-defined ID for owner-defined configuration
	RTMR           [4][48]byte // Runtime extendable measurement registers 0-3
	ReportData     [64]byte    // Data provided by the TD

	// TD15 is true for TD report 1.5 and 1.5 extended bodies.
	TD15        bool
	TEETCBSVN2  [16]byte // TEE TCB SVN 2 (TD 1.5 only)
	MRServiceTD [48]byte // Measurement of the service TDs (TD 1.5 only)

	// Extension holds the 237 bytes that follow the TD 1.5 fields in a TD
	// report 1.5 extended body (body type 4), uninterpreted. Nil otherwise.
	Extension []byte
}

func parseTDReport(data []byte, bodyType uint16) *TDReport {
	r := &TDReport{}
	off := 0
	take := func(dst []byte) {
		copy(dst, data[off:off+len(dst)])
		off += len(dst)
	}
	take(r.TEETCBSVN[:])
	take(r.MRSEAM[:])
	take(r.MRSignerSEAM[:])
	take(r.SEAMAttributes[:])
	take(r.TDAttributes[:])
	take(r.XFAM[:])
	take(r.MRTD[:])
	take(r.MRConfigID[:])
	take(r.MROwner[:])
	take(r.MROwnerConfig[:])
	for i := range r.RTMR {
		take(r.RTMR[i][:])
	}
	take(r.ReportData[:])
	if bodyType == BodyTypeTD15 || bodyType == BodyTypeTD15Ex {
		r.TD15 = true
		take(r.TEETCBSVN2[:])
		take(r.MRServiceTD[:])
	}
	if bodyType == BodyTypeTD15Ex {
		r.Extension = append([]byte(nil), data[off:tdReport15ExSize]...)
	}
	return r
}

// parseQuoteData parses a raw DCAP quote (version 3, 4 or 5) as described in
// docs/QUOTE_FORMATS.md. Bytes after the signature data are ignored. The
// returned Quote references data in RawData.
func parseQuoteData(data []byte) (*Quote, error) {
	if len(data) < quoteHeaderSize {
		return nil, fmt.Errorf("quote data too short: %d bytes, need at least %d", len(data), quoteHeaderSize)
	}

	q := &Quote{RawData: data}
	q.Version = binary.LittleEndian.Uint16(data[0:2])
	q.AttestationKeyType = binary.LittleEndian.Uint16(data[2:4])
	q.TEEType = binary.LittleEndian.Uint32(data[4:8])
	q.QESVN = binary.LittleEndian.Uint16(data[8:10])
	q.PCESVN = binary.LittleEndian.Uint16(data[10:12])
	copy(q.QEVendorID[:], data[12:28])
	copy(q.UserData[:], data[28:48])

	if q.Version < 3 || q.Version > 5 {
		return nil, ErrUnsupportedQuoteVersion{Version: q.Version}
	}
	if q.AttestationKeyType != AttestationKeyTypeECDSAP256 {
		return nil, fmt.Errorf("unsupported attestation key type %d (only ECDSA P-256, type 2, is supported)", q.AttestationKeyType)
	}

	bodyOffset := quoteHeaderSize
	var bodySize int
	switch q.Version {
	case 3:
		// Bytes 4-7 are reserved in v3 quotes, which are always SGX.
		q.TEEType = TEETypeSGX
		q.BodyType, bodySize = BodyTypeSGX, sgxReportSize
	case 4:
		switch q.TEEType {
		case TEETypeSGX:
			q.BodyType, bodySize = BodyTypeSGX, sgxReportSize
		case TEETypeTDX:
			q.BodyType, bodySize = BodyTypeTD10, tdReport10Size
		default:
			return nil, fmt.Errorf("unsupported TEE type 0x%08x", q.TEEType)
		}
	case 5:
		if len(data) < quoteHeaderSize+bodyDescriptorSize {
			return nil, fmt.Errorf("quote data too short for body descriptor: %d bytes", len(data))
		}
		q.BodyType = binary.LittleEndian.Uint16(data[48:50])
		declared := binary.LittleEndian.Uint32(data[50:54])
		var wantTEE uint32
		switch q.BodyType {
		case BodyTypeSGX:
			bodySize, wantTEE = sgxReportSize, TEETypeSGX
		case BodyTypeTD10:
			bodySize, wantTEE = tdReport10Size, TEETypeTDX
		case BodyTypeTD15:
			bodySize, wantTEE = tdReport15Size, TEETypeTDX
		case BodyTypeTD15Ex:
			bodySize, wantTEE = tdReport15ExSize, TEETypeTDX
		default:
			return nil, fmt.Errorf("unsupported quote body type %d", q.BodyType)
		}
		if uint64(declared) != uint64(bodySize) {
			return nil, fmt.Errorf("quote body size %d does not match body type %d (expected %d)", declared, q.BodyType, bodySize)
		}
		if q.TEEType != wantTEE {
			return nil, fmt.Errorf("TEE type 0x%08x does not match quote body type %d", q.TEEType, q.BodyType)
		}
		bodyOffset += bodyDescriptorSize
	}

	bodyEnd := bodyOffset + bodySize
	if len(data) < bodyEnd+4 {
		return nil, fmt.Errorf("quote data too short: %d bytes, need at least %d", len(data), bodyEnd+4)
	}
	body := data[bodyOffset:bodyEnd]
	sigLen := binary.LittleEndian.Uint32(data[bodyEnd : bodyEnd+4])
	if uint64(sigLen) > uint64(len(data)-bodyEnd-4) {
		return nil, fmt.Errorf("signature length (%d) exceeds remaining data (%d)", sigLen, len(data)-bodyEnd-4)
	}
	q.signedLen = bodyEnd

	// Legacy SGXQuote view: same bytes, original v3 field interpretation.
	sq := &q.Quote
	sq.Version = q.Version
	sq.SignType = q.AttestationKeyType
	copy(sq.EPIDGroupID[:], data[4:8])
	sq.QESVN = q.QESVN
	sq.PCESVN = q.PCESVN
	sq.XEID = binary.LittleEndian.Uint32(data[12:16])
	copy(sq.Basename[:], data[16:48])
	if q.BodyType == BodyTypeSGX {
		if err := parseReportBody(body, &sq.ReportBody); err != nil {
			return nil, err
		}
	} else {
		q.TDReport = parseTDReport(body, q.BodyType)
	}
	sq.SignatureLen = sigLen
	sq.SignatureData = make([]byte, sigLen)
	copy(sq.SignatureData, data[bodyEnd+4:bodyEnd+4+int(sigLen)])

	return q, nil
}

// qeCertData is the QE certification data block of the signature data.
type qeCertData struct {
	qeReport    []byte // 384-byte QE report
	qeReportSig []byte // 64-byte signature of the QE report by the PCK key
	authData    []byte // QE authentication data (variable length)
	certData    []byte // PCK certificate chain (PEM)
}

// parseQECertData locates and parses the QE certification data block: directly
// after the attestation key in v3 quotes, nested in certification data of type
// 6 in v4/v5 quotes.
func (q *Quote) parseQECertData() (*qeCertData, error) {
	sigData := q.Quote.SignatureData
	if len(sigData) < 128 {
		return nil, fmt.Errorf("signature data too short: %d bytes", len(sigData))
	}
	block := sigData[128:]

	switch q.Quote.Version {
	case 3:
	case 4, 5:
		if len(block) < 6 {
			return nil, errors.New("signature data too short for QE certification data header")
		}
		certType := binary.LittleEndian.Uint16(block[0:2])
		size := binary.LittleEndian.Uint32(block[2:6])
		if certType != certDataTypeQEReport {
			return nil, fmt.Errorf("unexpected certification data type: %d (expected %d)", certType, certDataTypeQEReport)
		}
		if uint64(size) > uint64(len(block)-6) {
			return nil, fmt.Errorf("QE certification data size (%d) exceeds signature data (%d)", size, len(block)-6)
		}
		block = block[6 : 6+int(size)]
	default:
		return nil, ErrUnsupportedQuoteVersion{Version: q.Quote.Version}
	}

	if len(block) < sgxReportSize+64+2 {
		return nil, fmt.Errorf("QE certification data too short: %d bytes", len(block))
	}
	d := &qeCertData{
		qeReport:    block[0:sgxReportSize],
		qeReportSig: block[sgxReportSize : sgxReportSize+64],
	}
	rest := block[sgxReportSize+64:]
	authSize := int(binary.LittleEndian.Uint16(rest[0:2]))
	rest = rest[2:]
	if authSize > len(rest) {
		return nil, fmt.Errorf("QE authentication data size (%d) exceeds remaining data (%d)", authSize, len(rest))
	}
	d.authData = rest[:authSize]
	rest = rest[authSize:]

	if len(rest) < 6 {
		return nil, errors.New("signature data too short for certification data type and size")
	}
	certType := binary.LittleEndian.Uint16(rest[0:2])
	certSize := binary.LittleEndian.Uint32(rest[2:6])
	if certSize > maxCertDataSize {
		return nil, fmt.Errorf("certificate data size too large: %d (max %d)", certSize, maxCertDataSize)
	}
	if certType != certDataTypePCKChain {
		return nil, fmt.Errorf("unexpected certificate type: 0x%04x (expected 0x0005)", certType)
	}
	if int(certSize) > len(rest)-6 {
		return nil, fmt.Errorf("signature data too short for certificate data: need %d bytes, have %d", certSize, len(rest)-6)
	}
	d.certData = rest[6 : 6+int(certSize)]
	return d, nil
}

// isSupportedVersion reports whether the quote version is 3, 4 or 5.
func isSupportedVersion(v uint16) bool {
	return v >= 3 && v <= 5
}

// signedRegionLen returns the length of the data covered by the quote
// signature. Quotes built by hand (not parsed) fall back to the v3 SGX layout.
func (q *Quote) signedRegionLen() int {
	if q.signedLen > 0 {
		return q.signedLen
	}
	return quoteHeaderSize + sgxReportSize
}
