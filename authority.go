package pqtsa

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"mime"
	"net/http"
	"sync"
	"time"
)

// MaxRequestSize bounds a time-stamp request. A real one is a few hundred bytes.
const MaxRequestSize = 64 << 10

// Authority issues RFC 3161 time-stamps signed with ML-DSA.
type Authority struct {
	Key   *mldsa.PrivateKey
	Cert  *x509.Certificate   // the TSA certificate, for Key
	Chain []*x509.Certificate // intermediates to include after Cert, if any

	// Policy is the TSA policy OID put in every time-stamp. Requests asking
	// for another policy are refused. Zero means DefaultPolicy.
	Policy x509.OID
	// Accuracy is stated in every time-stamp. Zero means one second.
	Accuracy time.Duration
	// Now returns the current time. Nil means time.Now.
	Now func() time.Time
	// Logger receives one line per request. Nil means no logging. Refusals
	// are logged at most ten a second, so bad requests cannot flood the log.
	Logger *slog.Logger
	// ClockCheck, if set, is asked before each time-stamp whether the clock
	// can be trusted (for example, that NTP has synchronised it). If it
	// returns an error, the request is refused with timeNotAvailable.
	ClockCheck func() error

	logMu      sync.Mutex
	logSecond  int64
	logCount   int
	suppressed int
}

// NewAuthority checks that key and cert belong together and that cert is a
// TSA certificate as RFC 3161 requires.
func NewAuthority(key *mldsa.PrivateKey, cert *x509.Certificate, chain []*x509.Certificate) (*Authority, error) {
	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || !pub.Equal(key.PublicKey()) {
		return nil, errors.New("pqtsa: the certificate is not for this key")
	}
	if err := checkTSACert(cert); err != nil {
		return nil, err
	}
	return &Authority{Key: key, Cert: cert, Chain: chain}, nil
}

func (a *Authority) policy() x509.OID {
	if a.Policy.Equal(x509.OID{}) {
		return DefaultPolicy
	}
	return a.Policy
}

func (a *Authority) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// Issue time-stamps a parsed request and returns the token.
func (a *Authority) Issue(req *Request) ([]byte, *Info, error) {
	if req.Policy != nil && !req.Policy.Equal(a.policy()) {
		return nil, nil, badRequest(failUnacceptedPolicy, "policy %v is not offered (this TSA uses %v)", req.Policy, a.policy())
	}
	if weakHash(req.Hash) || req.Hash.Size() != len(req.HashedMessage) {
		return nil, nil, badRequest(failBadAlg, "hash algorithm not accepted")
	}
	if a.ClockCheck != nil {
		if err := a.ClockCheck(); err != nil {
			return nil, nil, &requestError{failTimeNotAvailable, "the TSA's clock is not synchronised"}
		}
	}
	now := a.now().UTC().Truncate(time.Millisecond)
	if now.Before(a.Cert.NotBefore) || now.After(a.Cert.NotAfter) {
		return nil, nil, &requestError{failTimeNotAvailable, "the TSA certificate is not valid now"}
	}
	// Serial numbers must be unique for the TSA (RFC 3161 allows 160 bits).
	// 128 random bits make a collision negligible and need no state.
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, &requestError{failSystemFailure, "no randomness"}
	}
	accuracy := a.Accuracy
	if accuracy == 0 {
		accuracy = time.Second
	}
	info := &Info{
		Policy:        a.policy(),
		Hash:          req.Hash,
		HashedMessage: req.HashedMessage,
		SerialNumber:  serial.Add(serial, big.NewInt(1)),
		GenTime:       now,
		Accuracy:      accuracy,
		Nonce:         req.Nonce,
	}
	info.Raw = info.marshal()
	var certs []*x509.Certificate
	if req.CertReq {
		certs = append([]*x509.Certificate{a.Cert}, a.Chain...)
	}
	tok, err := signToken(a.Key, a.Cert, certs, info.Raw)
	if err != nil {
		return nil, nil, &requestError{failSystemFailure, "signing failed"}
	}
	return tok, info, nil
}

// Respond answers a DER TimeStampReq with a DER TimeStampResp. It never
// fails: a bad request gets a rejection response.
func (a *Authority) Respond(der []byte) []byte { return a.respond(der, "") }

func (a *Authority) respond(der []byte, client string) []byte {
	req, err := ParseRequest(der)
	var tok []byte
	var info *Info
	if err == nil {
		tok, info, err = a.Issue(req)
	}
	if err != nil {
		var re *requestError
		fail := failSystemFailure
		if errors.As(err, &re) {
			fail = re.fail
		}
		a.logRefusal(client, err)
		return marshalResponse(StatusRejection, fail, err.Error(), nil)
	}
	a.log(slog.LevelInfo, "issued", "client", client, "serial", info.SerialNumber.Text(16), "hash", info.Hash.String())
	return marshalResponse(StatusGranted, -1, "", tok)
}

func (a *Authority) log(level slog.Level, msg string, args ...any) {
	if a.Logger != nil {
		a.Logger.Log(context.Background(), level, msg, args...)
	}
}

// logRefusal logs at most ten refusals a second and counts the rest.
func (a *Authority) logRefusal(client string, err error) {
	if a.Logger == nil {
		return
	}
	a.logMu.Lock()
	sec := time.Now().Unix()
	if sec != a.logSecond {
		if a.suppressed > 0 {
			a.log(slog.LevelWarn, "refusals not logged", "count", a.suppressed)
		}
		a.logSecond, a.logCount, a.suppressed = sec, 0, 0
	}
	a.logCount++
	show := a.logCount <= 10
	if !show {
		a.suppressed++
	}
	a.logMu.Unlock()
	if show {
		a.log(slog.LevelWarn, "refused", "client", client, "err", err.Error())
	}
}

// Timestamp issues a time-stamp in-process, without HTTP. It implements
// Timestamper, so an Authority can seal and renew evidence records directly.
func (a *Authority) Timestamp(_ context.Context, h crypto.Hash, d []byte) ([]byte, error) {
	tok, _, err := a.Issue(&Request{Hash: h, HashedMessage: d, CertReq: true})
	return tok, err
}

// ServeHTTP implements the RFC 3161 HTTP transport: POST a TimeStampReq
// (application/timestamp-query), get a TimeStampResp back
// (application/timestamp-reply). GET /tsa.pem returns the certificates.
func (a *Authority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/tsa.pem":
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Write(EncodeCerts(append([]*x509.Certificate{a.Cert}, a.Chain...)...))
		return
	case r.Method == http.MethodGet && r.URL.Path == "/":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "pqtsa: RFC 3161 time-stamp authority (ML-DSA)\n\nPOST application/timestamp-query here.\nTSA certificate: /tsa.pem (SHA-256 %s)\nPolicy: %v\n",
			CertFingerprint(a.Cert), a.policy())
		return
	case r.Method != http.MethodPost:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		if mt, _, err := mime.ParseMediaType(ct); err != nil || mt != "application/timestamp-query" {
			http.Error(w, "Content-Type must be application/timestamp-query", http.StatusUnsupportedMediaType)
			return
		}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRequestSize))
	if err != nil {
		http.Error(w, "request too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	w.Header().Set("Content-Type", "application/timestamp-reply")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(a.respond(body, r.RemoteAddr))
}
