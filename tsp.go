package pqtsa

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
)

// Request is an RFC 3161 TimeStampReq.
type Request struct {
	Hash          crypto.Hash // the hash of HashedMessage
	HashedMessage []byte
	Policy        *x509.OID // optional: the TSA policy asked for
	Nonce         *big.Int  // optional
	CertReq       bool      // ask the TSA to include its certificate
}

type messageImprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

// Marshal returns the DER encoding of the request.
func (r *Request) Marshal() ([]byte, error) {
	if r.Hash.Size() != len(r.HashedMessage) {
		return nil, fmt.Errorf("pqtsa: %v digest of %d bytes", r.Hash, len(r.HashedMessage))
	}
	var parts [][]byte
	parts = append(parts, mustMarshal(1))
	parts = append(parts, mustMarshal(messageImprint{hashAlgorithm(r.Hash), r.HashedMessage}))
	if r.Policy != nil {
		parts = append(parts, oidDER(*r.Policy))
	}
	if r.Nonce != nil {
		parts = append(parts, mustMarshal(r.Nonce))
	}
	if r.CertReq {
		parts = append(parts, mustMarshal(true))
	}
	return tlv(tagSequence, parts...), nil
}

// requestError carries the PKIFailureInfo bit for a refused request.
type requestError struct {
	fail int
	msg  string
}

func (e *requestError) Error() string { return e.msg }

func badRequest(fail int, format string, a ...any) error {
	return &requestError{fail, fmt.Sprintf(format, a...)}
}

// PKIFailureInfo bits (RFC 3161, section 2.4.2).
const (
	failBadAlg              = 0
	failBadRequest          = 2
	failBadDataFormat       = 5
	failTimeNotAvailable    = 14
	failUnacceptedPolicy    = 15
	failUnacceptedExtension = 16
	failSystemFailure       = 25
)

// ParseRequest decodes a DER TimeStampReq. Hashes pqtsa does not accept
// (unknown ones, and SHA-1) are refused here.
func ParseRequest(der []byte) (*Request, error) {
	outer := derReader{der}
	body, _, err := outer.expect(tagSequence)
	if err != nil || !outer.empty() {
		return nil, badRequest(failBadDataFormat, "request is not a DER TimeStampReq")
	}
	r := derReader{body}
	_, ver, err := r.expect(tagInteger)
	if err != nil || !bytes.Equal(ver, []byte{2, 1, 1}) {
		return nil, badRequest(failBadDataFormat, "request version is not 1")
	}
	_, mi, err := r.expect(tagSequence)
	if err != nil {
		return nil, badRequest(failBadDataFormat, "request has no message imprint")
	}
	var imprint messageImprint
	if err := unmarshalAll(mi, &imprint, "message imprint"); err != nil {
		return nil, badRequest(failBadDataFormat, "%v", err)
	}
	h, err := hashFromAlgorithm(imprint.HashAlgorithm)
	if err != nil || weakHash(h) {
		return nil, badRequest(failBadAlg, "hash algorithm %v is not accepted", imprint.HashAlgorithm.Algorithm)
	}
	if len(imprint.HashedMessage) != h.Size() {
		return nil, badRequest(failBadDataFormat, "%v digest of %d bytes", h, len(imprint.HashedMessage))
	}
	req := &Request{Hash: h, HashedMessage: imprint.HashedMessage}
	if r.peek() == tagOID {
		c, _, err := r.expect(tagOID)
		if err != nil {
			return nil, badRequest(failBadDataFormat, "bad policy")
		}
		var o x509.OID
		if err := o.UnmarshalBinary(c); err != nil {
			return nil, badRequest(failBadDataFormat, "bad policy")
		}
		req.Policy = &o
	}
	if r.peek() == tagInteger {
		_, full, err := r.expect(tagInteger)
		if err != nil {
			return nil, badRequest(failBadDataFormat, "bad nonce")
		}
		n := new(big.Int)
		if err := unmarshalAll(full, &n, "nonce"); err != nil {
			return nil, badRequest(failBadDataFormat, "bad nonce")
		}
		// RFC 3161 suggests 64 bits; anything much larger is not a nonce.
		if n.BitLen() > 512 {
			return nil, badRequest(failBadRequest, "nonce longer than 512 bits")
		}
		req.Nonce = n
	}
	if r.peek() == tagBoolean {
		_, full, err := r.expect(tagBoolean)
		if err != nil {
			return nil, badRequest(failBadDataFormat, "bad certReq")
		}
		if err := unmarshalAll(full, &req.CertReq, "certReq"); err != nil {
			return nil, badRequest(failBadDataFormat, "bad certReq")
		}
	}
	if r.peek() == tagContext0 {
		return nil, badRequest(failUnacceptedExtension, "request extensions are not supported")
	}
	if !r.empty() {
		return nil, badRequest(failBadDataFormat, "unexpected data in request")
	}
	return req, nil
}

// Info is the content of a time-stamp token (RFC 3161 TSTInfo): what was
// time-stamped, when, and under which policy.
type Info struct {
	Policy        x509.OID
	Hash          crypto.Hash
	HashedMessage []byte
	SerialNumber  *big.Int
	GenTime       time.Time
	Accuracy      time.Duration // 0 if the token states none
	Ordering      bool
	Nonce         *big.Int // nil if absent
	Raw           []byte   // the DER TSTInfo
}

// Covers reports whether the token time-stamps the digest d made with h.
func (in *Info) Covers(h crypto.Hash, d []byte) bool {
	return in.Hash == h && bytes.Equal(in.HashedMessage, d)
}

func (in *Info) marshal() []byte {
	var parts [][]byte
	parts = append(parts, mustMarshal(1))
	parts = append(parts, oidDER(in.Policy))
	parts = append(parts, mustMarshal(messageImprint{hashAlgorithm(in.Hash), in.HashedMessage}))
	parts = append(parts, mustMarshal(in.SerialNumber))
	parts = append(parts, tlv(tagGenTime, []byte(formatGenTime(in.GenTime))))
	if in.Accuracy > 0 {
		parts = append(parts, marshalAccuracy(in.Accuracy))
	}
	if in.Ordering {
		parts = append(parts, mustMarshal(true))
	}
	if in.Nonce != nil {
		parts = append(parts, mustMarshal(in.Nonce))
	}
	return tlv(tagSequence, parts...)
}

func marshalAccuracy(d time.Duration) []byte {
	sec := int64(d / time.Second)
	ms := int64(d % time.Second / time.Millisecond)
	us := int64(d % time.Millisecond / time.Microsecond)
	var parts [][]byte
	if sec > 0 {
		parts = append(parts, mustMarshal(sec))
	}
	if ms > 0 {
		parts = append(parts, tlv(0x80, mustMarshal(ms)[2:]))
	}
	if us > 0 {
		parts = append(parts, tlv(0x81, mustMarshal(us)[2:]))
	}
	return tlv(tagSequence, parts...)
}

// formatGenTime writes a GeneralizedTime as RFC 3161 wants it: UTC ("Z"),
// fractional seconds without trailing zeros.
func formatGenTime(t time.Time) string {
	s := t.UTC().Format("20060102150405.000000000")
	s = strings.TrimRight(s, "0")
	s = strings.TrimSuffix(s, ".")
	return s + "Z"
}

// derGenTime is GeneralizedTime as DER has it: UTC, seconds, and a fraction
// with no trailing zeros (here at most nanoseconds).
var derGenTime = regexp.MustCompile(`^[0-9]{14}(\.[0-9]{0,8}[1-9])?Z$`)

func parseGenTime(b []byte) (time.Time, error) {
	s := string(b)
	if !derGenTime.MatchString(s) {
		return time.Time{}, errors.New("genTime is not a DER UTC GeneralizedTime")
	}
	t, err := time.Parse("20060102150405.999999999", strings.TrimSuffix(s, "Z"))
	if err != nil {
		return time.Time{}, fmt.Errorf("genTime: %w", err)
	}
	return t, nil
}

// ParseInfo decodes a DER TSTInfo.
func ParseInfo(der []byte) (*Info, error) {
	fail := func(what string) (*Info, error) { return nil, fmt.Errorf("TSTInfo: bad %s", what) }
	outer := derReader{der}
	body, _, err := outer.expect(tagSequence)
	if err != nil || !outer.empty() {
		return fail("encoding")
	}
	r := derReader{body}
	if _, v, err := r.expect(tagInteger); err != nil || !bytes.Equal(v, []byte{2, 1, 1}) {
		return fail("version")
	}
	in := &Info{Raw: der}
	c, _, err := r.expect(tagOID)
	if err != nil || in.Policy.UnmarshalBinary(c) != nil {
		return fail("policy")
	}
	_, mi, err := r.expect(tagSequence)
	if err != nil {
		return fail("message imprint")
	}
	var imprint messageImprint
	if unmarshalAll(mi, &imprint, "imprint") != nil {
		return fail("message imprint")
	}
	if in.Hash, err = hashFromAlgorithm(imprint.HashAlgorithm); err != nil {
		return nil, fmt.Errorf("TSTInfo: %w", err)
	}
	if len(imprint.HashedMessage) != in.Hash.Size() {
		return fail("message imprint length")
	}
	in.HashedMessage = imprint.HashedMessage
	_, sn, err := r.expect(tagInteger)
	if err != nil || unmarshalAll(sn, &in.SerialNumber, "serial") != nil {
		return fail("serial number")
	}
	gt, _, err := r.expect(tagGenTime)
	if err != nil {
		return fail("genTime")
	}
	if in.GenTime, err = parseGenTime(gt); err != nil {
		return nil, fmt.Errorf("TSTInfo: %w", err)
	}
	if r.peek() == tagSequence {
		c, _, _ := r.expect(tagSequence)
		if in.Accuracy, err = parseAccuracy(c); err != nil {
			return fail("accuracy")
		}
	}
	if r.peek() == tagBoolean {
		_, full, _ := r.expect(tagBoolean)
		if unmarshalAll(full, &in.Ordering, "ordering") != nil {
			return fail("ordering")
		}
	}
	if r.peek() == tagInteger {
		_, full, _ := r.expect(tagInteger)
		if unmarshalAll(full, &in.Nonce, "nonce") != nil {
			return fail("nonce")
		}
	}
	// tsa [0] and extensions [1] are allowed and not interpreted.
	if r.peek() == tagContext0 {
		r.next()
	}
	if r.peek() == tagContext1 {
		r.next()
	}
	if !r.empty() {
		return fail("trailing fields")
	}
	return in, nil
}

func parseAccuracy(b []byte) (time.Duration, error) {
	r := derReader{b}
	var d time.Duration
	read := func(tag byte, unit time.Duration, max int64) error {
		if r.peek() != tag {
			return nil
		}
		c, _, err := r.expect(tag)
		if err != nil {
			return err
		}
		var v int64
		if err := unmarshalAll(tlv(tagInteger, c), &v, "accuracy"); err != nil {
			return err
		}
		if v < 0 || v > max || (unit < time.Second && v < 1) {
			return errDER
		}
		d += time.Duration(v) * unit
		return nil
	}
	if err := read(tagInteger, time.Second, 1<<32); err != nil {
		return 0, err
	}
	if err := read(0x80, time.Millisecond, 999); err != nil {
		return 0, err
	}
	if err := read(0x81, time.Microsecond, 999); err != nil {
		return 0, err
	}
	if !r.empty() {
		return 0, errDER
	}
	return d, nil
}

// Response statuses (PKIStatus).
const (
	StatusGranted         = 0
	StatusGrantedWithMods = 1
	StatusRejection       = 2
)

func marshalResponse(status int, failBit int, text string, token []byte) []byte {
	parts := [][]byte{mustMarshal(status)}
	if text != "" {
		parts = append(parts, tlv(tagSequence, tlv(tagUTF8String, []byte(text))))
	}
	if failBit >= 0 {
		// A named-bit BIT STRING in DER has no trailing zero bits.
		nbytes := failBit/8 + 1
		bits := make([]byte, nbytes)
		bits[failBit/8] = 0x80 >> (failBit % 8)
		unused := 7 - failBit%8
		parts = append(parts, tlv(tagBitString, append([]byte{byte(unused)}, bits...)))
	}
	out := [][]byte{tlv(tagSequence, parts...)}
	if token != nil {
		out = append(out, token)
	}
	return tlv(tagSequence, out...)
}

// ResponseError is a TSA's refusal.
type ResponseError struct {
	Status   int
	Text     string
	FailInfo asn1.BitString
}

func (e *ResponseError) Error() string {
	var names []string
	for bit, name := range map[int]string{
		failBadAlg: "badAlg", failBadRequest: "badRequest", failBadDataFormat: "badDataFormat",
		failTimeNotAvailable: "timeNotAvailable", failUnacceptedPolicy: "unacceptedPolicy",
		failUnacceptedExtension: "unacceptedExtension", 17: "addInfoNotAvailable", failSystemFailure: "systemFailure",
	} {
		if e.FailInfo.At(bit) == 1 {
			names = append(names, name)
		}
	}
	msg := fmt.Sprintf("time-stamp refused (status %d)", e.Status)
	if len(names) > 0 {
		msg += " " + strings.Join(names, ",")
	}
	if e.Text != "" {
		msg += ": " + e.Text
	}
	return msg
}

// ParseResponse decodes a DER TimeStampResp and returns its token. A response
// that does not grant a time-stamp is returned as a *ResponseError.
func ParseResponse(der []byte) (token []byte, err error) {
	var resp struct {
		Status struct {
			Status       int
			StatusString []asn1.RawValue `asn1:"optional"`
			FailInfo     asn1.BitString  `asn1:"optional"`
		}
		Token asn1.RawValue `asn1:"optional"`
	}
	if err := unmarshalAll(der, &resp, "TimeStampResp"); err != nil {
		return nil, err
	}
	if s := resp.Status.Status; s != StatusGranted && s != StatusGrantedWithMods {
		e := &ResponseError{Status: s, FailInfo: resp.Status.FailInfo}
		for _, v := range resp.Status.StatusString {
			var t string
			if _, err := asn1.UnmarshalWithParams(v.FullBytes, &t, "utf8"); err == nil {
				e.Text = strings.TrimSpace(e.Text + " " + t)
			}
		}
		return nil, e
	}
	if len(resp.Token.FullBytes) == 0 {
		return nil, errors.New("TimeStampResp: granted without a token")
	}
	return resp.Token.FullBytes, nil
}
