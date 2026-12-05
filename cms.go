package pqtsa

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
)

// cmsDigest is the digest used in signed attributes. RFC 9882 makes SHA-512
// mandatory to support with every ML-DSA parameter set.
const cmsDigest = crypto.SHA512

// signToken wraps a DER TSTInfo in a CMS SignedData (RFC 5652) signed with
// ML-DSA as RFC 9882 specifies: pure mode, empty context, signed attributes.
// The certificates are included when certs is non-empty.
func signToken(key *mldsa.PrivateKey, signer *x509.Certificate, certs []*x509.Certificate, tstInfo []byte) ([]byte, error) {
	digestAlg := mustMarshal(hashAlgorithm(cmsDigest))
	sigOID := mldsaOID(key.PublicKey().Parameters())
	sigAlg := mustMarshal(pkix.AlgorithmIdentifier{Algorithm: sigOID})

	attr := func(oid asn1.ObjectIdentifier, value []byte) []byte {
		return tlv(tagSequence, mustMarshal(oid), tlv(tagSet, value))
	}
	certHash := sha256.Sum256(signer.Raw)
	// ESSCertIDv2 with the default hash (SHA-256) and an IssuerSerial.
	issuerSerial := tlv(tagSequence,
		tlv(tagSequence, tlv(0xa4, signer.RawIssuer)), // GeneralNames { directoryName }
		mustMarshal(signer.SerialNumber))
	essCertID := tlv(tagSequence, mustMarshal(certHash[:]), issuerSerial)
	attrs := [][]byte{
		attr(oidContentType, mustMarshal(oidTSTInfo)),
		attr(oidMessageDigest, mustMarshal(digest(cmsDigest, tstInfo))),
		attr(oidSigningCertV2, tlv(tagSequence, tlv(tagSequence, essCertID))),
		// CMSAlgorithmProtection (RFC 6211), which RFC 9882 recommends.
		attr(oidAlgProtection, tlv(tagSequence, digestAlg, tlv(tagContext1, sigAlg[2:]))),
	}
	attrContents := sortedSetContents(attrs)

	// The signature covers the attributes encoded as a SET OF, with that tag.
	sig, err := key.Sign(nil, tlv(tagSet, attrContents), &mldsa.Options{})
	if err != nil {
		return nil, err
	}
	sid := tlv(tagSequence, signer.RawIssuer, mustMarshal(signer.SerialNumber))
	signerInfo := tlv(tagSequence,
		mustMarshal(1), sid, digestAlg,
		tlv(tagContext0, attrContents),
		sigAlg,
		tlv(tagOctetString, sig))

	parts := [][]byte{
		mustMarshal(3),
		tlv(tagSet, digestAlg),
		tlv(tagSequence, mustMarshal(oidTSTInfo), tlv(tagContext0, tlv(tagOctetString, tstInfo))),
	}
	if len(certs) > 0 {
		raw := make([][]byte, len(certs))
		for i, c := range certs {
			raw[i] = c.Raw
		}
		parts = append(parts, tlv(tagContext0, sortedSetContents(raw)))
	}
	parts = append(parts, tlv(tagSet, signerInfo))
	return tlv(tagSequence, mustMarshal(oidSignedData), tlv(tagContext0, tlv(tagSequence, parts...))), nil
}

type rawSignerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

// token is a parsed, not yet verified, time-stamp token.
type token struct {
	raw    []byte
	info   *Info
	certs  []*x509.Certificate
	si     rawSignerInfo
	signed []byte // the signed attributes as a DER SET OF: what was signed
	attrs  map[string][]byte
}

func parseToken(der []byte) (*token, error) {
	outer := derReader{der}
	body, _, err := outer.expect(tagSequence)
	if err != nil || !outer.empty() {
		return nil, errors.New("time-stamp token: not a DER ContentInfo")
	}
	r := derReader{body}
	ct, _, err1 := r.expect(tagOID)
	content, _, err2 := r.expect(tagContext0)
	if err1 != nil || err2 != nil || !r.empty() {
		return nil, errors.New("time-stamp token: not a DER ContentInfo")
	}
	if !bytes.Equal(ct, mustMarshal(oidSignedData)[2:]) {
		return nil, errors.New("time-stamp token: not a CMS SignedData")
	}
	// SignedData, read strictly: every length must match exactly.
	cr := derReader{content}
	sdBody, _, err := cr.expect(tagSequence)
	if err != nil || !cr.empty() {
		return nil, errors.New("time-stamp token: malformed SignedData")
	}
	sr := derReader{sdBody}
	_, verFull, err1 := sr.expect(tagInteger)
	algsBody, _, err2 := sr.expect(tagSet)
	encapBody, _, err3 := sr.expect(tagSequence)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, errors.New("time-stamp token: malformed SignedData")
	}
	var certsBody []byte
	if sr.peek() == tagContext0 {
		certsBody, _, _ = sr.expect(tagContext0)
	}
	if sr.peek() == tagContext1 {
		sr.next() // CRLs: kept in the token, not used here
	}
	sisBody, _, err := sr.expect(tagSet)
	if err != nil || !sr.empty() {
		return nil, errors.New("time-stamp token: malformed SignedData")
	}
	var version int
	if unmarshalAll(verFull, &version, "SignedData version") != nil || version != 3 {
		// RFC 5652 section 5.1: version 3 for any content other than id-data.
		return nil, errors.New("time-stamp token: SignedData version is not 3")
	}
	er := derReader{encapBody}
	ect, _, err1 := er.expect(tagOID)
	econt, _, err2 := er.expect(tagContext0)
	if err1 != nil || err2 != nil || !er.empty() || !bytes.Equal(ect, mustMarshal(oidTSTInfo)[2:]) {
		return nil, errors.New("time-stamp token: content is not a TSTInfo")
	}
	ocr := derReader{econt}
	tstInfo, _, err := ocr.expect(tagOctetString)
	if err != nil || !ocr.empty() || len(tstInfo) == 0 {
		return nil, errors.New("time-stamp token: content is not a TSTInfo")
	}
	sisr := derReader{sisBody}
	_, siFull, err := sisr.expect(tagSequence)
	if err != nil || !sisr.empty() {
		return nil, errors.New("time-stamp token: there must be exactly one SignerInfo")
	}
	var si rawSignerInfo
	if err := unmarshalAll(siFull, &si, "SignerInfo"); err != nil {
		return nil, err
	}
	if len(si.SignedAttrs.FullBytes) > 0 && !si.SignedAttrs.IsCompound {
		return nil, errors.New("time-stamp token: malformed signed attributes")
	}
	// The SignerInfo version follows the form of its signer identifier.
	if want := map[bool]int{true: 1, false: 3}[si.SID.Tag == asn1.TagSequence && si.SID.Class == asn1.ClassUniversal]; si.Version != want {
		return nil, fmt.Errorf("time-stamp token: SignerInfo version %d, want %d", si.Version, want)
	}
	listed := false
	ar := derReader{algsBody}
	for !ar.empty() {
		_, full, err := ar.expect(tagSequence)
		var ai pkix.AlgorithmIdentifier
		if err != nil || unmarshalAll(full, &ai, "digest algorithm") != nil {
			return nil, errors.New("time-stamp token: malformed digestAlgorithms")
		}
		listed = listed || ai.Algorithm.Equal(si.DigestAlgorithm.Algorithm)
	}
	if !listed {
		return nil, errors.New("time-stamp token: the signer's digest algorithm is not in digestAlgorithms")
	}
	info, err := ParseInfo(tstInfo)
	if err != nil {
		return nil, err
	}
	t := &token{raw: der, info: info, si: si}
	if len(certsBody) > 0 {
		// Only plain certificates are understood; other CertificateChoices
		// (attribute certificates and the like) are skipped.
		r := derReader{certsBody}
		for !r.empty() {
			tag, _, full, err := r.next()
			if err != nil {
				return nil, errors.New("time-stamp token: malformed certificates")
			}
			if tag != tagSequence {
				continue
			}
			c, err := x509.ParseCertificate(full)
			if err != nil {
				return nil, fmt.Errorf("time-stamp token: %w", err)
			}
			t.certs = append(t.certs, c)
		}
	}
	sa := t.si.SignedAttrs
	if len(sa.FullBytes) == 0 {
		return nil, errors.New("time-stamp token: no signed attributes")
	}
	t.signed = tlv(tagSet, sa.Bytes)
	t.attrs = map[string][]byte{}
	r = derReader{sa.Bytes}
	for !r.empty() {
		c, _, err := r.expect(tagSequence)
		if err != nil {
			return nil, errors.New("time-stamp token: malformed signed attributes")
		}
		ar := derReader{c}
		oidBytes, _, err1 := ar.expect(tagOID)
		values, _, err2 := ar.expect(tagSet)
		if err1 != nil || err2 != nil || !ar.empty() {
			return nil, errors.New("time-stamp token: malformed signed attribute")
		}
		key := string(oidBytes)
		if _, dup := t.attrs[key]; dup {
			return nil, errors.New("time-stamp token: repeated signed attribute")
		}
		t.attrs[key] = values
	}
	return t, nil
}

// singleAttr returns the one value of a signed attribute, or nil if absent.
func (t *token) singleAttr(oid asn1.ObjectIdentifier) ([]byte, error) {
	values, ok := t.attrs[string(mustMarshal(oid)[2:])]
	if !ok {
		return nil, nil
	}
	r := derReader{values}
	_, _, full, err := r.next()
	if err != nil || !r.empty() {
		return nil, fmt.Errorf("signed attribute %v must have exactly one value", oid)
	}
	return full, nil
}

// findSigner returns the certificate that the SignerInfo names.
func (t *token) findSigner(pool []*x509.Certificate) (*x509.Certificate, error) {
	sid := t.si.SID
	for _, c := range pool {
		switch {
		case sid.Class == asn1.ClassUniversal && sid.Tag == asn1.TagSequence:
			var ias struct {
				Issuer asn1.RawValue
				Serial *big.Int
			}
			if unmarshalAll(sid.FullBytes, &ias, "sid") == nil &&
				bytes.Equal(ias.Issuer.FullBytes, c.RawIssuer) && ias.Serial.Cmp(c.SerialNumber) == 0 {
				return c, nil
			}
		case sid.Class == asn1.ClassContextSpecific && sid.Tag == 0 && !sid.IsCompound:
			if len(c.SubjectKeyId) > 0 && bytes.Equal(sid.Bytes, c.SubjectKeyId) {
				return c, nil
			}
		}
	}
	return nil, errors.New("time-stamp token: the signing certificate is not in the token or the given certificates")
}

// checkSignedAttrs applies RFC 5652 section 5.6 and RFC 3161/5816 to the
// signed attributes, for the given signer.
func (t *token) checkSignedAttrs(signer *x509.Certificate) (digestHash crypto.Hash, err error) {
	h, err := hashFromAlgorithm(t.si.DigestAlgorithm)
	if err != nil {
		return 0, err
	}
	ct, err := t.singleAttr(oidContentType)
	if err != nil {
		return 0, err
	}
	if !bytes.Equal(ct, mustMarshal(oidTSTInfo)) {
		return 0, errors.New("content-type attribute is not TSTInfo")
	}
	md, err := t.singleAttr(oidMessageDigest)
	if err != nil {
		return 0, err
	}
	if md == nil || !bytes.Equal(md, mustMarshal(digest(h, t.info.Raw))) {
		return 0, errors.New("message-digest attribute does not match the TSTInfo")
	}
	if err := t.checkSigningCert(signer); err != nil {
		return 0, err
	}
	if ap, err := t.singleAttr(oidAlgProtection); err != nil {
		return 0, err
	} else if ap != nil {
		sigAlg := mustMarshal(pkix.AlgorithmIdentifier{Algorithm: t.si.SignatureAlgorithm.Algorithm, Parameters: t.si.SignatureAlgorithm.Parameters})
		want := tlv(tagSequence, mustMarshal(t.si.DigestAlgorithm), tlv(tagContext1, sigAlg[2:]))
		if !bytes.Equal(ap, want) {
			return 0, errors.New("CMSAlgorithmProtection attribute does not match the algorithms used")
		}
	}
	return h, nil
}

// checkSigningCert checks the signing-certificate(-v2) attribute, which binds
// the signature to one certificate (RFC 3161 section 2.4.1, RFC 5816).
func (t *token) checkSigningCert(signer *x509.Certificate) error {
	if v, err := t.singleAttr(oidSigningCertV2); err != nil {
		return err
	} else if v != nil {
		var sc struct {
			Certs []struct {
				HashAlgorithm pkix.AlgorithmIdentifier `asn1:"optional"`
				CertHash      []byte
				IssuerSerial  asn1.RawValue `asn1:"optional"`
			}
			Policies asn1.RawValue `asn1:"optional"`
		}
		if err := unmarshalAll(v, &sc, "signing-certificate-v2"); err != nil || len(sc.Certs) == 0 {
			return errors.New("malformed signing-certificate-v2 attribute")
		}
		h := crypto.SHA256
		if len(sc.Certs[0].HashAlgorithm.Algorithm) > 0 {
			if h, err = hashFromAlgorithm(sc.Certs[0].HashAlgorithm); err != nil {
				return err
			}
		}
		if !bytes.Equal(sc.Certs[0].CertHash, digest(h, signer.Raw)) {
			return errors.New("signing-certificate-v2 attribute names another certificate")
		}
		return nil
	}
	if v, err := t.singleAttr(oidSigningCert); err != nil {
		return err
	} else if v != nil {
		var sc struct {
			Certs []struct {
				CertHash     []byte
				IssuerSerial asn1.RawValue `asn1:"optional"`
			}
			Policies asn1.RawValue `asn1:"optional"`
		}
		if err := unmarshalAll(v, &sc, "signing-certificate"); err != nil || len(sc.Certs) == 0 {
			return errors.New("malformed signing-certificate attribute")
		}
		if !bytes.Equal(sc.Certs[0].CertHash, digest(crypto.SHA1, signer.Raw)) {
			return errors.New("signing-certificate attribute names another certificate")
		}
		return nil
	}
	return errors.New("no signing-certificate attribute")
}

// checkSignature verifies the SignerInfo's signature over the signed
// attributes. weak reports a signature that is valid but made with an
// algorithm no longer considered safe.
func (t *token) checkSignature(signer *x509.Certificate, digestHash crypto.Hash) (weak bool, err error) {
	alg := t.si.SignatureAlgorithm.Algorithm
	msg, sig := t.signed, t.si.Signature
	switch {
	case alg.Equal(oidMLDSA44) || alg.Equal(oidMLDSA65) || alg.Equal(oidMLDSA87):
		pub, ok := signer.PublicKey.(*mldsa.PublicKey)
		if !ok || !mldsaOID(pub.Parameters()).Equal(alg) {
			return false, errors.New("signature algorithm does not match the certificate's key")
		}
		if len(t.si.SignatureAlgorithm.Parameters.FullBytes) != 0 {
			return false, errors.New("ML-DSA algorithm identifier has parameters")
		}
		// The message digest binds the TSTInfo: a weak one makes the whole
		// time-stamp weak, whatever signs it.
		return weakHash(digestHash), mldsa.Verify(pub, msg, sig, &mldsa.Options{})
	case alg.Equal(oidEd25519):
		pub, ok := signer.PublicKey.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(pub, msg, sig) {
			return false, errors.New("bad Ed25519 signature")
		}
		return weakHash(digestHash), nil
	}
	h := digestHash
	switch {
	case alg.Equal(oidSHA1WithRSA):
		h = crypto.SHA1
	case alg.Equal(oidSHA256RSA), alg.Equal(oidECDSASHA256):
		h = crypto.SHA256
	case alg.Equal(oidSHA384RSA), alg.Equal(oidECDSASHA384):
		h = crypto.SHA384
	case alg.Equal(oidSHA512RSA), alg.Equal(oidECDSASHA512):
		h = crypto.SHA512
	case alg.Equal(oidRSA):
	default:
		return false, fmt.Errorf("unsupported signature algorithm %v", alg)
	}
	d := digest(h, msg)
	weak = weakHash(h) || weakHash(digestHash)
	switch pub := signer.PublicKey.(type) {
	case *rsa.PublicKey:
		if alg.Equal(oidECDSASHA256) || alg.Equal(oidECDSASHA384) || alg.Equal(oidECDSASHA512) {
			return false, errors.New("signature algorithm does not match the certificate's key")
		}
		if pub.N.BitLen() < 2048 {
			weak = true
		}
		return weak, rsa.VerifyPKCS1v15(pub, h, d, sig)
	case *ecdsa.PublicKey:
		if !(alg.Equal(oidECDSASHA256) || alg.Equal(oidECDSASHA384) || alg.Equal(oidECDSASHA512)) {
			return false, errors.New("signature algorithm does not match the certificate's key")
		}
		if !ecdsa.VerifyASN1(pub, d, sig) {
			return false, errors.New("bad ECDSA signature")
		}
		return weak, nil
	}
	return false, errors.New("signature algorithm does not match the certificate's key")
}
