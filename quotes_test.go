package echeck

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type expectedQuotes struct {
	ValidAt int64                      `json:"valid_at"`
	Quotes  map[string]json.RawMessage `json:"quotes"`
}

type expectedQuote struct {
	Version            uint16 `json:"version"`
	AttestationKeyType uint16 `json:"attestation_key_type"`
	TEEType            uint32 `json:"tee_type"`
	BodyType           uint16 `json:"body_type"`
	QESVN              uint16 `json:"qe_svn"`
	PCESVN             uint16 `json:"pce_svn"`
	ReportData         string `json:"report_data"`
	// SGX
	MREnclave string `json:"mr_enclave"`
	MRSigner  string `json:"mr_signer"`
	ISVProdID uint16 `json:"isv_prod_id"`
	ISVSVN    uint16 `json:"isv_svn"`
	// TDX
	MRTD        string `json:"mr_td"`
	MRSEAM      string `json:"mr_seam"`
	MRConfigID  string `json:"mr_config_id"`
	RTMR0       string `json:"rtmr0"`
	RTMR1       string `json:"rtmr1"`
	RTMR2       string `json:"rtmr2"`
	RTMR3       string `json:"rtmr3"`
	TEETCBSVN2  string `json:"tee_tcb_svn2"`
	MRServiceTD string `json:"mr_service_td"`
}

const quoteDir = "test/quotes"

func loadExpectedQuotes(t *testing.T) (map[string]expectedQuote, time.Time) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(quoteDir, "expected.json"))
	if err != nil {
		t.Fatalf("reading expected.json: %v", err)
	}
	var exp expectedQuotes
	if err := json.Unmarshal(data, &exp); err != nil {
		t.Fatalf("parsing expected.json: %v", err)
	}
	out := make(map[string]expectedQuote, len(exp.Quotes))
	for name, raw := range exp.Quotes {
		var q expectedQuote
		if err := json.Unmarshal(raw, &q); err != nil {
			t.Fatalf("parsing expected.json entry %s: %v", name, err)
		}
		out[name] = q
	}
	if len(out) == 0 {
		t.Fatal("no quotes in expected.json")
	}
	return out, time.Unix(exp.ValidAt, 0)
}

func readQuote(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(quoteDir, name))
	if err != nil {
		t.Fatalf("reading %s: %v", name, err)
	}
	return data
}

func checkHex(t *testing.T, field string, got []byte, want string) {
	t.Helper()
	if want == "" {
		return
	}
	if hex.EncodeToString(got) != want {
		t.Errorf("%s = %x, want %s", field, got, want)
	}
}

func TestQuoteVectors(t *testing.T) {
	expected, validAt := loadExpectedQuotes(t)
	for name, exp := range expected {
		t.Run(name, func(t *testing.T) {
			q, err := ParseQuote(readQuote(t, name))
			if err != nil {
				t.Fatalf("ParseQuote: %v", err)
			}

			if q.Version != exp.Version || q.Quote.Version != exp.Version {
				t.Errorf("version = %d/%d, want %d", q.Version, q.Quote.Version, exp.Version)
			}
			if q.AttestationKeyType != exp.AttestationKeyType {
				t.Errorf("attestation key type = %d, want %d", q.AttestationKeyType, exp.AttestationKeyType)
			}
			if q.TEEType != exp.TEEType {
				t.Errorf("TEE type = %#x, want %#x", q.TEEType, exp.TEEType)
			}
			if q.BodyType != exp.BodyType {
				t.Errorf("body type = %d, want %d", q.BodyType, exp.BodyType)
			}
			if q.QESVN != exp.QESVN || q.PCESVN != exp.PCESVN {
				t.Errorf("QE/PCE SVN = %d/%d, want %d/%d", q.QESVN, q.PCESVN, exp.QESVN, exp.PCESVN)
			}
			rd := q.ReportData()
			checkHex(t, "report data", rd[:], exp.ReportData)

			if exp.TEEType == TEETypeSGX {
				if q.IsTDX() || q.TDReport != nil {
					t.Fatal("SGX quote has a TD report")
				}
				body := q.Quote.ReportBody
				checkHex(t, "MRENCLAVE", body.MREnclave[:], exp.MREnclave)
				checkHex(t, "MRSIGNER", body.MRSigner[:], exp.MRSigner)
				if body.ISVProdID != exp.ISVProdID || body.ISVSVN != exp.ISVSVN {
					t.Errorf("ISV prod ID/SVN = %d/%d, want %d/%d", body.ISVProdID, body.ISVSVN, exp.ISVProdID, exp.ISVSVN)
				}
				mrEnclave, _ := hex.DecodeString(exp.MREnclave)
				if !q.VerifyMeasurements(mrEnclave, nil) {
					t.Error("VerifyMeasurements with the quote's MRENCLAVE failed")
				}
				if q.VerifyTDMeasurements(make([]byte, 48)) {
					t.Error("VerifyTDMeasurements succeeded on an SGX quote")
				}
			} else {
				td := q.TDReport
				if td == nil || !q.IsTDX() {
					t.Fatal("TDX quote has no TD report")
				}
				checkHex(t, "MRTD", td.MRTD[:], exp.MRTD)
				checkHex(t, "MRSEAM", td.MRSEAM[:], exp.MRSEAM)
				checkHex(t, "MRCONFIGID", td.MRConfigID[:], exp.MRConfigID)
				checkHex(t, "RTMR0", td.RTMR[0][:], exp.RTMR0)
				checkHex(t, "RTMR1", td.RTMR[1][:], exp.RTMR1)
				checkHex(t, "RTMR2", td.RTMR[2][:], exp.RTMR2)
				checkHex(t, "RTMR3", td.RTMR[3][:], exp.RTMR3)
				wantTD15 := exp.BodyType == BodyTypeTD15 || exp.BodyType == BodyTypeTD15Ex
				if td.TD15 != wantTD15 {
					t.Errorf("TD15 = %v, want %v", td.TD15, wantTD15)
				}
				if wantTD15 {
					checkHex(t, "TEE_TCB_SVN2", td.TEETCBSVN2[:], exp.TEETCBSVN2)
					checkHex(t, "MRSERVICETD", td.MRServiceTD[:], exp.MRServiceTD)
				}
				if (exp.BodyType == BodyTypeTD15Ex) != (len(td.Extension) == 885-648) {
					t.Errorf("extension length = %d for body type %d", len(td.Extension), exp.BodyType)
				}

				var zero [32]byte
				if q.VerifyMeasurements(zero[:], zero[:]) || q.VerifyMeasurements(nil, nil) {
					t.Error("VerifyMeasurements succeeded on a TDX quote")
				}
				mrtd, _ := hex.DecodeString(exp.MRTD)
				if !q.VerifyTDMeasurements(mrtd) {
					t.Error("VerifyTDMeasurements with the quote's MRTD failed")
				}
				mrtd[0] ^= 1
				if q.VerifyTDMeasurements(mrtd) {
					t.Error("VerifyTDMeasurements with a wrong MRTD succeeded")
				}
				if q.VerifyTDMeasurements(mrtd[:32]) {
					t.Error("VerifyTDMeasurements with a short MRTD succeeded")
				}
			}

			if err := q.VerifyAt(validAt); err != nil {
				t.Fatalf("VerifyAt(valid_at): %v", err)
			}
		})
	}
}

func TestQuoteVectorsTampered(t *testing.T) {
	expected, validAt := loadExpectedQuotes(t)
	for name, exp := range expected {
		t.Run(name, func(t *testing.T) {
			data := readQuote(t, name)
			// A byte in the body's report data: inside the signed region.
			off := 48 + 320
			if exp.TEEType == TEETypeTDX {
				off = 48 + 520
			}
			if exp.Version == 5 {
				off += 6
			}
			data[off] ^= 0x01
			q, err := ParseQuote(data)
			if err != nil {
				t.Fatalf("ParseQuote: %v", err)
			}
			if err := q.VerifyAt(validAt); err == nil {
				t.Fatal("tampered quote verified")
			}
			if err := q.VerifyECDSASignature(); err == nil {
				t.Fatal("tampered quote signature verified")
			}
		})
	}
}

func TestQuoteVectorsInvalidTime(t *testing.T) {
	expected, _ := loadExpectedQuotes(t)
	times := []time.Time{
		time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), // before every PCK certificate
		time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC), // after the Intel root CA
	}
	for name := range expected {
		q, err := ParseQuote(readQuote(t, name))
		if err != nil {
			t.Fatalf("%s: ParseQuote: %v", name, err)
		}
		for _, at := range times {
			err := q.VerifyAt(at)
			var chainErr ErrCertChainVerification
			if !errors.As(err, &chainErr) {
				t.Errorf("%s at %s: expected ErrCertChainVerification, got %v", name, at.Format("2006-01-02"), err)
			}
		}
	}
}

func TestParseQuoteRejectsUnsupported(t *testing.T) {
	expected, _ := loadExpectedQuotes(t)
	for name := range expected {
		orig := readQuote(t, name)

		for _, v := range []uint16{0, 1, 2, 6} {
			data := append([]byte(nil), orig...)
			data[0], data[1] = byte(v), byte(v>>8)
			_, err := ParseQuote(data)
			var verErr ErrUnsupportedQuoteVersion
			if !errors.As(err, &verErr) || verErr.Version != v {
				t.Errorf("%s with version %d: expected ErrUnsupportedQuoteVersion, got %v", name, v, err)
			}
		}

		data := append([]byte(nil), orig...)
		data[2] = 3 // ECDSA P-384 attestation key
		if _, err := ParseQuote(data); err == nil {
			t.Errorf("%s: attestation key type 3 accepted", name)
		}

		if _, err := ParseQuote(orig[:len(orig)/2]); err == nil {
			t.Errorf("%s: truncated quote accepted", name)
		}
	}
}

func TestParseQuoteRejectsBadBody(t *testing.T) {
	data := readQuote(t, "tdx-v4.dat")
	bad := append([]byte(nil), data...)
	bad[4] = 0x42 // unknown TEE type
	if _, err := ParseQuote(bad); err == nil {
		t.Error("v4 quote with unknown TEE type accepted")
	}

	data = readQuote(t, "tdx-v5-td15.dat")
	for _, tc := range []struct {
		name   string
		mutate func(b []byte)
	}{
		{"unknown body type", func(b []byte) { b[48] = 9 }},
		{"body size mismatch", func(b []byte) { b[50]++ }},
		{"TD body with SGX TEE type", func(b []byte) { b[4] = 0 }},
		{"SGX body type with TDX TEE type", func(b []byte) { b[48] = 1 }},
	} {
		bad := append([]byte(nil), data...)
		tc.mutate(bad)
		if _, err := ParseQuote(bad); err == nil {
			t.Errorf("%s accepted", tc.name)
		}
	}
}

func TestParseQuoteTrailingBytes(t *testing.T) {
	expected, validAt := loadExpectedQuotes(t)
	for name := range expected {
		data := append(readQuote(t, name), make([]byte, 100)...)
		q, err := ParseQuote(data)
		if err != nil {
			t.Fatalf("%s: ParseQuote with trailing bytes: %v", name, err)
		}
		if err := q.VerifyAt(validAt); err != nil {
			t.Errorf("%s: VerifyAt with trailing bytes: %v", name, err)
		}
	}
}

func TestVerifyQuoteAtSample(t *testing.T) {
	cert, err := loadTestCertificate("test/sample.pem")
	if err != nil {
		t.Fatalf("loading sample: %v", err)
	}
	q, err := ExtractQuote(cert)
	if err != nil {
		t.Fatalf("ExtractQuote: %v", err)
	}
	if q.Version != 3 || q.TEEType != TEETypeSGX || q.BodyType != BodyTypeSGX {
		t.Errorf("unexpected header: version %d, TEE %#x, body %d", q.Version, q.TEEType, q.BodyType)
	}
	if err := VerifyQuoteAt(cert, q, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Errorf("VerifyQuoteAt: %v", err)
	}
	if err := VerifyQuoteAt(cert, q, time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Error("VerifyQuoteAt after PCK certificate expiry succeeded")
	}
}
