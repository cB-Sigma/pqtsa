package pqtsa

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"
)

// GenerateKeyFile writes a new ML-DSA private key (PKCS #8, PEM) to path,
// readable by its owner only. It never overwrites a file.
func GenerateKeyFile(path string, params mldsa.Parameters) (*mldsa.PrivateKey, error) {
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	err = pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	return key, nil
}

// LoadKeyFile reads an ML-DSA-65 or ML-DSA-87 private key (PKCS #8, PEM).
func LoadKeyFile(path string) (*mldsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: no PRIVATE KEY PEM block", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	key, ok := k.(*mldsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: a %T key; pqtsa signs with ML-DSA", path, k)
	}
	if p := key.PublicKey().Parameters(); p != mldsa.MLDSA65() && p != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%s: %v key; use ML-DSA-65 or ML-DSA-87", path, p)
	}
	return key, nil
}

// LoadCertsFile reads one or more PEM certificates.
func LoadCertsFile(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%s: no CERTIFICATE PEM blocks", path)
	}
	return certs, nil
}

// EncodeCerts returns certificates as PEM.
func EncodeCerts(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// tsaExtensions are the extensions RFC 3161 requires of a TSA certificate:
// a critical extended key usage of id-kp-timeStamping alone.
func tsaExtensions() []pkix.Extension {
	return []pkix.Extension{{Id: oidExtKeyUsage, Critical: true, Value: mustMarshal([]asn1.ObjectIdentifier{oidKPTimeStamp})}}
}

// SelfSignedCert makes a self-signed TSA certificate for key, valid from now
// for the given duration. Verifiers then trust this certificate directly.
func SelfSignedCert(key *mldsa.PrivateKey, name string, validity time.Duration) (*x509.Certificate, error) {
	if name == "" {
		return nil, errors.New("pqtsa: the TSA needs a name")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	if err != nil {
		return nil, err
	}
	ski := sha256.Sum256(spki)
	now := time.Now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber:    serial.Add(serial, big.NewInt(1)),
		Subject:         pkix.Name{CommonName: name},
		NotBefore:       now.Add(-time.Hour),
		NotAfter:        now.Add(validity),
		KeyUsage:        x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		SubjectKeyId:    ski[:20],
		ExtraExtensions: tsaExtensions(),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// CertificateRequest makes a PKCS #10 request for a CA to issue a TSA
// certificate for key. It asks for the extensions RFC 3161 requires.
func CertificateRequest(key *mldsa.PrivateKey, name string) ([]byte, error) {
	if name == "" {
		return nil, errors.New("pqtsa: the TSA needs a name")
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: name},
		ExtraExtensions: tsaExtensions(),
	}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}
