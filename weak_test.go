package pqtsa

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"
)

// craftToken builds a time-stamp token by hand, with whatever digest and
// signature the test wants, so that the verifier's view of weak algorithms
// can be checked against tokens pqtsa itself would never make.
func craftToken(t *testing.T, cert *x509.Certificate, digestHash crypto.Hash, sigAlg pkix.AlgorithmIdentifier,
	sign func(msg []byte) []byte, data []byte, genTime time.Time) []byte {
	t.Helper()
	in := &Info{Policy: DefaultPolicy, Hash: crypto.SHA256, HashedMessage: digest(crypto.SHA256, data),
		SerialNumber: big.NewInt(1), GenTime: genTime}
	in.Raw = in.marshal()
	digestAlg := mustMarshal(hashAlgorithm(digestHash))
	attr := func(oid asn1.ObjectIdentifier, v []byte) []byte {
		return tlv(tagSequence, mustMarshal(oid), tlv(tagSet, v))
	}
	attrs := sortedSetContents([][]byte{
		attr(oidContentType, mustMarshal(oidTSTInfo)),
		attr(oidMessageDigest, mustMarshal(digest(digestHash, in.Raw))),
		attr(oidSigningCertV2, tlv(tagSequence, tlv(tagSequence, tlv(tagSequence, mustMarshal(digest(crypto.SHA256, cert.Raw)))))),
	})
	sig := sign(tlv(tagSet, attrs))
	sid := tlv(tagSequence, cert.RawIssuer, mustMarshal(cert.SerialNumber))
	si := tlv(tagSequence, mustMarshal(1), sid, digestAlg, tlv(tagContext0, attrs), mustMarshal(sigAlg), tlv(tagOctetString, sig))
	return tlv(tagSequence, mustMarshal(oidSignedData), tlv(tagContext0, tlv(tagSequence, mustMarshal(3), tlv(tagSet, digestAlg),
		tlv(tagSequence, mustMarshal(oidTSTInfo), tlv(tagContext0, tlv(tagOctetString, in.Raw))),
		tlv(tagContext0, cert.Raw), tlv(tagSet, si))))
}

// classicalToken is an RSA time-stamp from an old TSA whose certificate has
// been valid since long before genTime and still is.
func classicalToken(t *testing.T, bits int, h crypto.Hash, sigOID asn1.ObjectIdentifier, data []byte, genTime time.Time) ([]byte, *x509.Certificate) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "old RSA TSA"},
		NotBefore: genTime.AddDate(-1, 0, 0), NotAfter: time.Now().Add(24 * time.Hour),
		ExtraExtensions: tsaExtensions(), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	tok := craftToken(t, cert, h, pkix.AlgorithmIdentifier{Algorithm: sigOID, Parameters: asn1.NullRawValue},
		func(msg []byte) []byte {
			sig, err := rsa.SignPKCS1v15(rand.Reader, k, h, digest(h, msg))
			if err != nil {
				t.Fatal(err)
			}
			return sig
		}, data, genTime)
	return tok, cert
}

// A weak time-stamp (RSA-1024, SHA-1) counts only if it was renewed before
// such signatures became forgeable. One renewed today proves nothing about
// 2010: anyone could have made it since.
func TestWeakEarlierStep(t *testing.T) {
	data := []byte("back-dated contract")
	tok, old := classicalToken(t, 1024, crypto.SHA1, oidSHA1WithRSA, data, time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC))
	v, err := VerifyToken(tok, VerifyOptions{Trusted: []*x509.Certificate{old}})
	if err != nil || !v.Weak {
		t.Fatalf("old token: err=%v weak=%v", err, v != nil && v.Weak)
	}
	er, err := FromToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	pq := newTestAuthority(t, mldsa.MLDSA65(), time.Hour)
	if err := RenewTimestamps(context.Background(), pq, []*EvidenceRecord{er}); err != nil {
		t.Fatal(err)
	}
	_, err = er.Verify(of(data), RecordOptions{VerifyOptions: VerifyOptions{Trusted: []*x509.Certificate{old, pq.Cert}}})
	if err == nil || !strings.Contains(err.Error(), "unsafe since 2014") {
		t.Fatalf("a weak time-stamp renewed in %d was accepted: %v", time.Now().Year(), err)
	}
}

// RecordOptions.ClassicalUntil: a classical time-stamp counts only if a
// later one covered it before the cut-off.
func TestClassicalUntil(t *testing.T) {
	data := []byte("minutes")
	tok, old := classicalToken(t, 2048, crypto.SHA256, oidSHA256RSA, data, time.Date(2019, 6, 1, 0, 0, 0, 0, time.UTC))
	er, err := FromToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	trusted := VerifyOptions{Trusted: []*x509.Certificate{old}}
	day := 24 * time.Hour
	verify := func(until time.Time) error {
		_, err := er.Verify(of(data), RecordOptions{VerifyOptions: trusted, ClassicalUntil: until})
		return err
	}
	if err := verify(time.Time{}); err != nil {
		t.Fatalf("classical record, no cut-off: %v", err)
	}
	if err := verify(time.Now().Add(-day)); err == nil {
		t.Fatal("classical record accepted after the cut-off")
	}
	pq := newTestAuthority(t, mldsa.MLDSA65(), time.Hour)
	if err := RenewTimestamps(context.Background(), pq, []*EvidenceRecord{er}); err != nil {
		t.Fatal(err)
	}
	trusted.Trusted = append(trusted.Trusted, pq.Cert)
	if err := verify(time.Now().Add(day)); err != nil {
		t.Fatalf("renewed before the cut-off: %v", err)
	}
	if err := verify(time.Now().Add(-day)); err == nil || !strings.Contains(err.Error(), "trusted only until") {
		t.Fatalf("renewed after the cut-off: %v", err)
	}
}

// The message digest binds the TSTInfo, so a post-quantum signature over a
// SHA-1 digest is only as strong as SHA-1.
func TestWeakDigestUnderMLDSA(t *testing.T) {
	a := newTestAuthority(t, mldsa.MLDSA87(), time.Hour)
	for _, c := range []struct {
		h    crypto.Hash
		weak bool
	}{{crypto.SHA1, true}, {crypto.SHA512, false}} {
		tok := craftToken(t, a.Cert, c.h, pkix.AlgorithmIdentifier{Algorithm: oidMLDSA87},
			func(msg []byte) []byte {
				sig, err := a.Key.Sign(nil, msg, &mldsa.Options{})
				if err != nil {
					t.Fatal(err)
				}
				return sig
			}, []byte("x"), time.Now().Add(-time.Minute))
		v, err := VerifyToken(tok, trust(a))
		if err != nil {
			t.Fatalf("%v: %v", c.h, err)
		}
		if v.Weak != c.weak || !v.PostQuantum {
			t.Errorf("%v digest: weak=%v post-quantum=%v, want weak=%v", c.h, v.Weak, v.PostQuantum, c.weak)
		}
	}
}

// One signature, one encoding: bytes the signature does not cover cannot be
// added, so the hash of a token, which renewals cover, is unique.
func TestTokenIsDER(t *testing.T) {
	a := newTestAuthority(t, mldsa.MLDSA65(), time.Hour)
	tok, err := a.Timestamp(context.Background(), crypto.SHA256, digest(crypto.SHA256, []byte("x")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyToken(tok, trust(a)); err != nil {
		t.Fatal(err)
	}
	// ContentInfo SEQUENCE { OID, [0] { SignedData, junk } }
	r := derReader{tok}
	body, _, _ := r.expect(tagSequence)
	br := derReader{body}
	oid, _, _ := br.expect(tagOID)
	content, _, _ := br.expect(tagContext0)
	junk := tlv(tagSequence, tlv(tagOID, oid), tlv(tagContext0, content, tlv(tagOctetString, []byte("junk"))))
	if _, err := VerifyToken(junk, trust(a)); err == nil {
		t.Error("junk after the SignedData was accepted")
	}
	for _, s := range []string{"20240101000000,5Z", "20240101000000.1234567891Z", "20240101000000.50Z", "20240101000000.Z", "202401010000Z"} {
		if _, err := parseGenTime([]byte(s)); err == nil {
			t.Errorf("genTime %q accepted", s)
		}
	}
	if _, err := parseAccuracy(mustMarshal(int64(9223372037))); err == nil {
		t.Error("an accuracy of 292 years was accepted")
	}
	if _, err := (&EvidenceRecord{Chains: [][]*ArchiveTimeStamp{{}}}).Verify(of(nil), RecordOptions{}); err == nil {
		t.Error("a record with an empty chain was accepted")
	}
}
