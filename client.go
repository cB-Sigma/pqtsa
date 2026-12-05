package pqtsa

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"
)

// Timestamper gets RFC 3161 time-stamp tokens: a Client over HTTP, or an
// Authority in-process.
type Timestamper interface {
	// Timestamp returns a DER time-stamp token (a CMS ContentInfo) for the
	// digest d made with h.
	Timestamp(ctx context.Context, h crypto.Hash, d []byte) ([]byte, error)
}

// Client asks a time-stamp authority for time-stamps over HTTP (RFC 3161
// section 3.4). It works with any RFC 3161 TSA, post-quantum or not.
type Client struct {
	URL        string
	HTTPClient *http.Client // nil means a client with a 30 second timeout
	Policy     *x509.OID    // policy to ask for, if any
	UserAgent  string
}

const maxResponseSize = 1 << 20

// Timestamp sends a request with a fresh nonce, asking for the TSA's
// certificate, and checks that the token answers it: same digest, same nonce
// and, if one was asked for, same policy. It does not check who signed the
// token: use VerifyToken for that.
func (c *Client) Timestamp(ctx context.Context, h crypto.Hash, d []byte) ([]byte, error) {
	nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return nil, err
	}
	req := &Request{Hash: h, HashedMessage: d, Nonce: nonce, CertReq: true, Policy: c.Policy}
	der, err := req.Marshal()
	if err != nil {
		return nil, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(der))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/timestamp-query")
	if c.UserAgent != "" {
		hr.Header.Set("User-Agent", c.UserAgent)
	}
	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout: 30 * time.Second,
			// A TSA answers where it is asked; a redirect is an error.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	resp, err := hc.Do(hr)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %s", c.URL, resp.Status)
	}
	if len(body) > maxResponseSize {
		return nil, fmt.Errorf("%s: response too large", c.URL)
	}
	tok, err := ParseResponse(body)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", c.URL, err)
	}
	t, err := parseToken(tok)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", c.URL, err)
	}
	switch {
	case !t.info.Covers(h, d):
		return nil, fmt.Errorf("%s: the time-stamp is for another digest", c.URL)
	case t.info.Nonce == nil || t.info.Nonce.Cmp(nonce) != 0:
		return nil, fmt.Errorf("%s: the time-stamp does not carry our nonce", c.URL)
	case c.Policy != nil && !t.info.Policy.Equal(*c.Policy):
		return nil, fmt.Errorf("%s: the time-stamp is under policy %v, not %v", c.URL, t.info.Policy, *c.Policy)
	}
	return tok, nil
}

var errNoTimestamper = errors.New("pqtsa: no time-stamp authority given")
