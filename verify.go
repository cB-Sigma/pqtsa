package pqtsa

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"time"
)

// VerifyOptions says which time-stamp authorities to trust.
type VerifyOptions struct {
	// Trusted holds the trust anchors: root certificates, or the TSA
	// certificates themselves.
	Trusted []*x509.Certificate
	// Intermediates holds extra certificates that may be needed to build a
	// chain or to find a signer the token does not carry.
	Intermediates []*x509.Certificate
	// SkipChain checks only that the token is intact: the signature is
	// verified with the certificate the token carries, which is not checked
	// against any trust anchor. This proves nothing about who made it.
	SkipChain bool
}

// Verified is a time-stamp token whose signature has been checked.
type Verified struct {
	*Info
	Token  []byte
	Signer *x509.Certificate
	// Chain runs from Signer to a trust anchor. It is nil with SkipChain.
	Chain []*x509.Certificate
	// Weak reports a valid signature made with an algorithm no longer safe
	// to rely on (SHA-1, RSA below 2048 bits). Such a time-stamp needs to
	// have been renewed while the algorithm was still sound.
	Weak bool
	// PostQuantum reports an ML-DSA signature.
	PostQuantum bool
	// Algorithm names the token's signature algorithm, e.g. "ML-DSA-65".
	Algorithm string
}

// VerifyToken checks a DER RFC 3161 time-stamp token (a CMS ContentInfo): the
// signed attributes, the signature and, unless opts.SkipChain, the chain of
// the TSA certificate to a trust anchor at the token's genTime. It does not
// check revocation. Use Info.Covers to check what the token time-stamps.
func VerifyToken(der []byte, opts VerifyOptions) (*Verified, error) {
	t, err := parseToken(der)
	if err != nil {
		return nil, err
	}
	pool := slices.Concat(t.certs, opts.Intermediates, opts.Trusted)
	signer, err := t.findSigner(pool)
	if err != nil {
		return nil, err
	}
	h, err := t.checkSignedAttrs(signer)
	if err != nil {
		return nil, fmt.Errorf("time-stamp token: %w", err)
	}
	weak, err := t.checkSignature(signer, h)
	if err != nil {
		return nil, fmt.Errorf("time-stamp token: signature: %w", err)
	}
	v := &Verified{Info: t.info, Token: der, Signer: signer, Weak: weak || weakHash(t.info.Hash)}
	alg := t.si.SignatureAlgorithm.Algorithm
	v.PostQuantum = alg.Equal(oidMLDSA44) || alg.Equal(oidMLDSA65) || alg.Equal(oidMLDSA87)
	v.Algorithm = signatureName(alg, signer)
	if err := checkTSACert(signer); err != nil {
		return nil, err
	}
	if opts.SkipChain {
		return v, nil
	}
	if len(opts.Trusted) == 0 {
		return nil, errors.New("time-stamp token: no trusted certificates given")
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	for _, c := range opts.Trusted {
		roots.AddCert(c)
	}
	for _, c := range slices.Concat(t.certs, opts.Intermediates) {
		inter.AddCert(c)
	}
	chains, err := signer.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   t.info.GenTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	})
	if err != nil {
		return nil, fmt.Errorf("time-stamp token: TSA certificate at %s: %w", t.info.GenTime.Format(time.RFC3339), err)
	}
	v.Chain = chains[0]
	return v, nil
}

// checkTSACert applies RFC 3161 section 2.3: the TSA certificate carries one
// extended key usage, id-kp-timeStamping, in a critical extension.
func checkTSACert(c *x509.Certificate) error {
	for _, e := range c.Extensions {
		if !e.Id.Equal(oidExtKeyUsage) {
			continue
		}
		var usages []asn1.ObjectIdentifier
		if unmarshalAll(e.Value, &usages, "extended key usage") != nil ||
			len(usages) != 1 || !usages[0].Equal(oidKPTimeStamp) {
			return errors.New("TSA certificate: extended key usage must be id-kp-timeStamping only")
		}
		if !e.Critical {
			return errors.New("TSA certificate: extended key usage extension is not critical")
		}
		return nil
	}
	return errors.New("TSA certificate: no extended key usage extension")
}

// ValidAt reports whether every certificate in the chain was within its
// validity period at t. (Revocation is not checked.)
func (v *Verified) ValidAt(t time.Time) bool {
	chain := v.Chain
	if chain == nil {
		chain = []*x509.Certificate{v.Signer}
	}
	for _, c := range chain {
		if t.Before(c.NotBefore) || t.After(c.NotAfter) {
			return false
		}
	}
	return true
}

// Expires returns the earliest NotAfter in the chain: the time by which the
// time-stamp must be renewed.
func (v *Verified) Expires() time.Time {
	chain := v.Chain
	if chain == nil {
		chain = []*x509.Certificate{v.Signer}
	}
	e := chain[0].NotAfter
	for _, c := range chain[1:] {
		if c.NotAfter.Before(e) {
			e = c.NotAfter
		}
	}
	return e
}

// CertFingerprint returns the SHA-256 of a certificate, in hex, as shown by
// pqtsa and by common tools.
func CertFingerprint(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return fmt.Sprintf("%X", s[:])
}

func signatureName(alg asn1.ObjectIdentifier, signer *x509.Certificate) string {
	for _, e := range []struct {
		oid  asn1.ObjectIdentifier
		name string
	}{
		{oidMLDSA44, "ML-DSA-44"}, {oidMLDSA65, "ML-DSA-65"}, {oidMLDSA87, "ML-DSA-87"},
		{oidEd25519, "Ed25519"}, {oidECDSASHA256, "ECDSA"}, {oidECDSASHA384, "ECDSA"}, {oidECDSASHA512, "ECDSA"},
	} {
		if e.oid.Equal(alg) {
			return e.name
		}
	}
	if pub, ok := signer.PublicKey.(interface{ Size() int }); ok {
		return fmt.Sprintf("RSA-%d", pub.Size()*8)
	}
	return alg.String()
}
