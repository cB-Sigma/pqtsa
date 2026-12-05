package pqtsa

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newTestAuthority(t testing.TB, params mldsa.Parameters, validity time.Duration) *Authority {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := SelfSignedCert(key, "pqtsa test", validity)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAuthority(key, cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func trust(as ...*Authority) VerifyOptions {
	var o VerifyOptions
	for _, a := range as {
		o.Trusted = append(o.Trusted, a.Cert)
	}
	return o
}

func TestRoundTrip(t *testing.T) {
	for _, p := range []mldsa.Parameters{mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(p.String(), func(t *testing.T) {
			a := newTestAuthority(t, p, 24*time.Hour)
			d := digest(crypto.SHA512, []byte("hello"))
			req := &Request{Hash: crypto.SHA512, HashedMessage: d, Nonce: big.NewInt(42), CertReq: true}
			der, _ := req.Marshal()
			tok, err := ParseResponse(a.Respond(der))
			if err != nil {
				t.Fatal(err)
			}
			v, err := VerifyToken(tok, trust(a))
			if err != nil {
				t.Fatal(err)
			}
			if !v.Covers(crypto.SHA512, d) || v.Nonce.Int64() != 42 || !v.PostQuantum || v.Weak {
				t.Fatalf("bad token: %+v", v.Info)
			}
			if time.Since(v.GenTime) > time.Minute || v.Accuracy != time.Second || !v.Policy.Equal(DefaultPolicy) {
				t.Fatalf("bad token fields: %+v", v.Info)
			}
			// Another authority's certificate must not be trusted for it.
			if _, err := VerifyToken(tok, trust(newTestAuthority(t, p, time.Hour))); err == nil {
				t.Fatal("verified against the wrong TSA")
			}
		})
	}
}

func TestRequestRoundTrip(t *testing.T) {
	pol := DefaultPolicy
	in := &Request{Hash: crypto.SHA3_256, HashedMessage: make([]byte, 32), Policy: &pol, Nonce: big.NewInt(7), CertReq: true}
	der, err := in.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	if out.Hash != in.Hash || !out.Policy.Equal(pol) || out.Nonce.Int64() != 7 || !out.CertReq {
		t.Fatalf("got %+v", out)
	}
}

func TestRefusals(t *testing.T) {
	a := newTestAuthority(t, mldsa.MLDSA65(), time.Hour)
	other, _ := x509.ParseOID("1.2.3.4")
	sha1Req := tlv(tagSequence, mustMarshal(1), mustMarshal(messageImprint{hashAlgorithm(crypto.SHA1), make([]byte, 20)}))
	cases := map[string]struct {
		der  []byte
		want string
	}{
		"garbage":      {[]byte("hello"), "badDataFormat"},
		"sha1":         {sha1Req, "badAlg"},
		"policy":       {must(t, &Request{Hash: crypto.SHA256, HashedMessage: make([]byte, 32), Policy: &other}), "unacceptedPolicy"},
		"short digest": {tlv(tagSequence, mustMarshal(1), mustMarshal(messageImprint{hashAlgorithm(crypto.SHA256), make([]byte, 31)})), "badDataFormat"},
		"extensions":   {tlv(tagSequence, mustMarshal(1), mustMarshal(messageImprint{hashAlgorithm(crypto.SHA256), make([]byte, 32)}), tlv(tagContext0)), "unacceptedExtension"},
		"trailing":     {append(must(t, &Request{Hash: crypto.SHA256, HashedMessage: make([]byte, 32)}), 0), "badDataFormat"},
	}
	for name, c := range cases {
		_, err := ParseResponse(a.Respond(c.der))
		var re *ResponseError
		if !errors.As(err, &re) || re.Status != StatusRejection || !strings.Contains(re.Error(), c.want) {
			t.Errorf("%s: got %v, want a %s rejection", name, err, c.want)
		}
	}
	// Outside the certificate's validity, nothing is issued.
	a.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if _, err := ParseResponse(a.Respond(must(t, &Request{Hash: crypto.SHA256, HashedMessage: make([]byte, 32)}))); err == nil ||
		!strings.Contains(err.Error(), "timeNotAvailable") {
		t.Errorf("expired certificate: got %v", err)
	}
}

func must(t *testing.T, r *Request) []byte {
	der, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestTamper(t *testing.T) {
	a := newTestAuthority(t, mldsa.MLDSA65(), time.Hour)
	tok, err := a.Timestamp(context.Background(), crypto.SHA256, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	good, err := VerifyToken(tok, trust(a))
	if err != nil {
		t.Fatal(err)
	}
	// Flipping any single byte must break parsing or verification, unless it
	// is in the unsigned certificate list (a damaged certificate there just
	// fails to match, and the trusted one is used): then what verifies must
	// be exactly what was signed.
	for i := range tok {
		m := bytes.Clone(tok)
		m[i] ^= 0x01
		if v, err := VerifyToken(m, trust(a)); err == nil {
			if !bytes.Equal(v.Raw, good.Raw) || !v.Signer.Equal(a.Cert) {
				t.Fatalf("byte %d flipped: verifies with different content", i)
			}
		}
	}
}

func TestNoCertInToken(t *testing.T) {
	a := newTestAuthority(t, mldsa.MLDSA65(), time.Hour)
	der := must(t, &Request{Hash: crypto.SHA256, HashedMessage: make([]byte, 32)})
	tok, err := ParseResponse(a.Respond(der))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyToken(tok, VerifyOptions{SkipChain: true}); err == nil {
		t.Fatal("verified without any certificate")
	}
	if _, err := VerifyToken(tok, trust(a)); err != nil {
		t.Fatal(err)
	}
}

func TestHTTP(t *testing.T) {
	a := newTestAuthority(t, mldsa.MLDSA65(), time.Hour)
	srv := httptest.NewServer(a)
	defer srv.Close()
	c := &Client{URL: srv.URL}
	d := digest(crypto.SHA384, []byte("x"))
	tok, err := c.Timestamp(context.Background(), crypto.SHA384, d)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := VerifyToken(tok, trust(a)); err != nil || !v.Covers(crypto.SHA384, d) {
		t.Fatal(err)
	}
	// Wrong content type, GET of the certificate.
	resp, _ := http.Post(srv.URL, "text/plain", strings.NewReader("x"))
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain: HTTP %d", resp.StatusCode)
	}
	resp, _ = http.Get(srv.URL + "/tsa.pem")
	var buf bytes.Buffer
	buf.ReadFrom(resp.Body)
	if !strings.Contains(buf.String(), "BEGIN CERTIFICATE") {
		t.Error("no certificate at /tsa.pem")
	}
	resp, _ = http.Post(srv.URL, "application/timestamp-query", bytes.NewReader(make([]byte, MaxRequestSize+1)))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized: HTTP %d", resp.StatusCode)
	}
}

// replayTSA answers every request with the same token, as a broken or
// malicious TSA might.
type replayTSA struct{ tok []byte }

func (r replayTSA) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Write(marshalResponse(StatusGranted, -1, "", r.tok))
}

func TestClientChecksAnswer(t *testing.T) {
	a := newTestAuthority(t, mldsa.MLDSA65(), time.Hour)
	tok, _, err := a.Issue(&Request{Hash: crypto.SHA256, HashedMessage: make([]byte, 32), Nonce: big.NewInt(1), CertReq: true})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(replayTSA{tok})
	defer srv.Close()
	c := &Client{URL: srv.URL}
	if _, err := c.Timestamp(context.Background(), crypto.SHA256, make([]byte, 32)); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Errorf("replayed nonce: %v", err)
	}
	if _, err := c.Timestamp(context.Background(), crypto.SHA256, bytes.Repeat([]byte{1}, 32)); err == nil || !strings.Contains(err.Error(), "another digest") {
		t.Errorf("other digest: %v", err)
	}
}

func TestGenTime(t *testing.T) {
	for in, want := range map[string]string{
		"2026-12-05T10:00:00Z":       "20261205100000Z",
		"2026-12-05T10:00:00.5Z":     "20261205100000.5Z",
		"2026-12-05T10:00:00.120Z":   "20261205100000.12Z",
		"2026-12-05T10:00:00.00001Z": "20261205100000.00001Z",
	} {
		tm, _ := time.Parse(time.RFC3339Nano, in)
		got := formatGenTime(tm)
		if got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
		back, err := parseGenTime([]byte(got))
		if err != nil || !back.Equal(tm) {
			t.Errorf("%s: parse back %v %v", got, back, err)
		}
	}
	for _, bad := range []string{"20261205100000.50Z", "20261205100000.Z", "20261205100000", "20261205100000+0100"} {
		if _, err := parseGenTime([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func digests(n int, h crypto.Hash) ([][]byte, [][]byte) {
	data := make([][]byte, n)
	ds := make([][]byte, n)
	for i := range n {
		data[i] = []byte(fmt.Sprintf("document %d", i))
		ds[i] = digest(h, data[i])
	}
	return data, ds
}

func of(data []byte) func(crypto.Hash) ([]byte, error) {
	return func(h crypto.Hash) ([]byte, error) { return digest(h, data), nil }
}

func TestSealSizes(t *testing.T) {
	a := newTestAuthority(t, mldsa.MLDSA65(), time.Hour)
	for _, n := range []int{1, 2, 3, 4, 5, 7, 8, 9, 33} {
		data, ds := digests(n, crypto.SHA512)
		ers, err := Seal(context.Background(), a, crypto.SHA512, ds)
		if err != nil {
			t.Fatal(err)
		}
		for i, er := range ers {
			back, err := ParseEvidenceRecord(er.Marshal())
			if err != nil {
				t.Fatalf("n=%d i=%d: %v", n, i, err)
			}
			if _, err := back.Verify(of(data[i]), RecordOptions{VerifyOptions: trust(a)}); err != nil {
				t.Fatalf("n=%d i=%d: %v", n, i, err)
			}
			if _, err := back.Verify(of([]byte("not sealed")), RecordOptions{VerifyOptions: trust(a)}); err == nil {
				t.Fatalf("n=%d i=%d: proves anything", n, i)
			}
		}
	}
}

func TestRenewals(t *testing.T) {
	ctx := context.Background()
	old := newTestAuthority(t, mldsa.MLDSA65(), time.Hour)
	data, ds := digests(3, crypto.SHA256)
	ers, err := Seal(ctx, old, crypto.SHA256, ds)
	if err != nil {
		t.Fatal(err)
	}
	// Time-stamp renewal under a second TSA, then hash-tree renewal under a
	// third with a new hash.
	mid := newTestAuthority(t, mldsa.MLDSA87(), 2*time.Hour)
	mid.Now = func() time.Time { return time.Now().Add(30 * time.Minute) }
	if err := RenewTimestamps(ctx, mid, ers); err != nil {
		t.Fatal(err)
	}
	late := newTestAuthority(t, mldsa.MLDSA65(), 10*time.Hour)
	late.Now = func() time.Time { return time.Now().Add(90 * time.Minute) }
	var items []HashTreeRenewal
	for i, er := range ers {
		items = append(items, HashTreeRenewal{er, digest(crypto.SHA3_512, data[i])})
	}
	if err := RenewHashTree(ctx, late, crypto.SHA3_512, items); err != nil {
		t.Fatal(err)
	}
	opts := RecordOptions{VerifyOptions: trust(old, mid, late), Now: time.Now().Add(3 * time.Hour)}
	for i, er := range ers {
		back, err := ParseEvidenceRecord(er.Marshal())
		if err != nil {
			t.Fatal(err)
		}
		steps, err := back.Verify(of(data[i]), opts)
		if err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
		if len(steps) != 3 || steps[2].Chain != 1 || steps[2].Hash != crypto.SHA3_512 {
			t.Fatalf("record %d: steps %+v", i, steps)
		}
		if _, err := back.Verify(of([]byte("not sealed")), opts); err == nil {
			t.Fatalf("record %d proves a document that was never sealed", i)
		}
	}

	// Without the renewals, the record is dead three hours on: the first
	// TSA certificate has expired and nothing renewed it.
	ers2, _ := Seal(ctx, old, crypto.SHA256, ds)
	if _, err := ers2[0].Verify(of(data[0]), opts); err == nil || !strings.Contains(err.Error(), "not renewed in time") {
		t.Fatalf("unrenewed record: %v", err)
	}
	// A renewal made after the previous certificate expired proves nothing.
	tooLate := newTestAuthority(t, mldsa.MLDSA65(), 10*time.Hour)
	tooLate.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if err := RenewTimestamps(ctx, tooLate, ers2); err != nil {
		t.Fatal(err)
	}
	if _, err := ers2[0].Verify(of(data[0]), RecordOptions{VerifyOptions: trust(old, tooLate), Now: time.Now().Add(3 * time.Hour)}); err == nil ||
		!strings.Contains(err.Error(), "too late") {
		t.Fatalf("late renewal: %v", err)
	}
}

func TestFromToken(t *testing.T) {
	a := newTestAuthority(t, mldsa.MLDSA65(), time.Hour)
	data := []byte("old contract")
	tok, err := a.Timestamp(context.Background(), crypto.SHA256, digest(crypto.SHA256, data))
	if err != nil {
		t.Fatal(err)
	}
	er, err := FromToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	b := newTestAuthority(t, mldsa.MLDSA87(), time.Hour)
	if err := RenewTimestamps(context.Background(), b, []*EvidenceRecord{er}); err != nil {
		t.Fatal(err)
	}
	back, err := ParseEvidenceRecord(er.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if steps, err := back.Verify(of(data), RecordOptions{VerifyOptions: trust(a, b)}); err != nil || len(steps) != 2 {
		t.Fatal(steps, err)
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	a := newTestAuthority(t, mldsa.MLDSA65(), time.Hour)
	_, ds := digests(4, crypto.SHA256)
	ers, _ := Seal(context.Background(), a, crypto.SHA256, ds)
	der := ers[0].Marshal()
	for i := range der {
		for _, cut := range []int{i} {
			ParseEvidenceRecord(der[:cut]) // must not panic
		}
	}
	buf := make([]byte, 64)
	for range 2000 {
		rand.Read(buf)
		ParseEvidenceRecord(buf)
		VerifyToken(buf, trust(a))
		ParseRequest(buf)
	}
}
