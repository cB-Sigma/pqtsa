package pqtsa

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"

	_ "crypto/sha1" // only to read legacy time-stamps; never used to make one
	_ "crypto/sha256"
	_ "crypto/sha3"
	_ "crypto/sha512"
)

var (
	errTrailing = errors.New("trailing data")

	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigningCert   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	oidSigningCertV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidAlgProtection = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 52}
	oidExtKeyUsage   = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidKPTimeStamp   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}

	oidMLDSA44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}

	// Classical signature algorithms, accepted only when verifying
	// time-stamps that already exist.
	oidRSA         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidSHA1WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	oidSHA256RSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384RSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512RSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidECDSASHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSASHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSASHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidEd25519     = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidSHA1        = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidSHA3_256    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 8}
	oidSHA3_384    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 9}
	oidSHA3_512    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 10}
)

// DefaultPolicy is the TSA policy pqtsa puts in time-stamps unless told
// otherwise: a UUID-derived OID (ITU-T X.667), which needs no registration.
// Operators with their own policy should set Authority.Policy.
var DefaultPolicy = mustParseOID("2.25.221396190988498450579602772048518268047")

func mustParseOID(s string) x509.OID {
	o, err := x509.ParseOID(s)
	if err != nil {
		panic(err)
	}
	return o
}

// oidDER is the full DER encoding (tag included) of an OID.
func oidDER(o x509.OID) []byte {
	b, err := o.MarshalBinary()
	if err != nil {
		panic("pqtsa: " + err.Error())
	}
	return tlv(tagOID, b)
}

var hashes = []struct {
	h    crypto.Hash
	oid  asn1.ObjectIdentifier
	name string
}{
	{crypto.SHA256, oidSHA256, "sha256"},
	{crypto.SHA384, oidSHA384, "sha384"},
	{crypto.SHA512, oidSHA512, "sha512"},
	{crypto.SHA3_256, oidSHA3_256, "sha3-256"},
	{crypto.SHA3_384, oidSHA3_384, "sha3-384"},
	{crypto.SHA3_512, oidSHA3_512, "sha3-512"},
	{crypto.SHA1, oidSHA1, "sha1"},
}

// ParseHash returns the hash named s: sha256, sha384, sha512, sha3-256,
// sha3-384 or sha3-512.
func ParseHash(s string) (crypto.Hash, error) {
	for _, e := range hashes {
		if e.name == strings.ToLower(s) && !weakHash(e.h) {
			return e.h, nil
		}
	}
	return 0, fmt.Errorf("unknown or unsafe hash %q (use sha256, sha384, sha512, sha3-256, sha3-384 or sha3-512)", s)
}

func hashFromOID(oid asn1.ObjectIdentifier) (crypto.Hash, bool) {
	for _, e := range hashes {
		if e.oid.Equal(oid) {
			return e.h, true
		}
	}
	return 0, false
}

func hashAlgorithm(h crypto.Hash) pkix.AlgorithmIdentifier {
	for _, e := range hashes {
		if e.h == h {
			return pkix.AlgorithmIdentifier{Algorithm: e.oid}
		}
	}
	panic(fmt.Sprintf("pqtsa: unsupported hash %v", h))
}

// hashFromAlgorithm reads a digest AlgorithmIdentifier. Parameters must be
// absent or NULL.
func hashFromAlgorithm(ai pkix.AlgorithmIdentifier) (crypto.Hash, error) {
	h, ok := hashFromOID(ai.Algorithm)
	if !ok {
		return 0, fmt.Errorf("unsupported digest algorithm %v", ai.Algorithm)
	}
	if len(ai.Parameters.FullBytes) != 0 && !bytes2(ai.Parameters.FullBytes, 0x05, 0x00) {
		return 0, fmt.Errorf("digest algorithm %v has parameters", ai.Algorithm)
	}
	return h, nil
}

func bytes2(b []byte, x, y byte) bool { return len(b) == 2 && b[0] == x && b[1] == y }

// weakHash reports hashes that no longer give second-preimage or collision
// resistance worth relying on. They are read in old time-stamps only.
func weakHash(h crypto.Hash) bool { return h == crypto.SHA1 }

func digest(h crypto.Hash, parts ...[]byte) []byte {
	w := h.New()
	for _, p := range parts {
		w.Write(p)
	}
	return w.Sum(nil)
}

func mldsaOID(p mldsa.Parameters) asn1.ObjectIdentifier {
	switch p {
	case mldsa.MLDSA44():
		return oidMLDSA44
	case mldsa.MLDSA65():
		return oidMLDSA65
	case mldsa.MLDSA87():
		return oidMLDSA87
	}
	panic("pqtsa: unknown ML-DSA parameters")
}

// ParseAlgorithm returns the ML-DSA parameter set for a TSA key: ml-dsa-65
// (the default) or ml-dsa-87. ML-DSA-44 is refused: a time-stamp key is long
// lived and its signatures are meant to stand for decades.
func ParseAlgorithm(s string) (mldsa.Parameters, error) {
	switch strings.ToLower(s) {
	case "ml-dsa-65", "mldsa65":
		return mldsa.MLDSA65(), nil
	case "ml-dsa-87", "mldsa87":
		return mldsa.MLDSA87(), nil
	}
	return mldsa.Parameters{}, fmt.Errorf("unknown algorithm %q (use ml-dsa-65 or ml-dsa-87)", s)
}

func formatErr(what string, err error) error { return fmt.Errorf("%s: %w", what, err) }
