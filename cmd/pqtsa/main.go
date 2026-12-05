// Command pqtsa is a post-quantum time-stamp authority and its client.
//
//	pqtsa init  -name "Example TSA"                  make a TSA key and certificate
//	pqtsa serve -listen :3161                        run the TSA
//	pqtsa stamp -tsa URL FILE...                     get a time-stamp for each file
//	pqtsa seal  -tsa URL FILE...                     one time-stamp for many files, as evidence records
//	pqtsa renew -tsa URL FILE...                     keep evidence records alive; turn old time-stamps into records
//	pqtsa verify -trust tsa.pem FILE                 check a file against its .ers or .tst
package main

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/cB-Sigma/pqtsa"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = ""

const usage = `pqtsa: post-quantum time-stamps (RFC 3161, signed with ML-DSA) and
evidence records that keep them valid for decades (RFC 4998).

Run a time-stamp authority:
  pqtsa init  -name NAME [-alg ml-dsa-65|ml-dsa-87] [-years 10]
                                     make tsa.key and a self-signed tsa.pem
  pqtsa csr   -name NAME             print a certificate request for tsa.key, for a CA
  pqtsa serve [-listen :3161] [-key tsa.key] [-cert tsa.pem]
                                     answer RFC 3161 requests over HTTP

Use one (pqtsa or any other RFC 3161 TSA):
  pqtsa stamp  -tsa URL FILE...      write FILE.tst, a time-stamp of FILE
  pqtsa seal   -tsa URL FILE...      write FILE.ers, evidence records, one time-stamp for all
  pqtsa renew  -tsa URL FILE...      add a new time-stamp to FILE.ers (or turn FILE.tst or
                                     FILE.tsr, from any TSA, into FILE.ers); -rehash HASH
                                     also moves the records to a new hash
  pqtsa verify -trust PEM FILE [PROOF]
                                     check FILE against PROOF (default FILE.ers or FILE.tst)
  pqtsa info   PROOF                 show what a .tst, .tsr or .ers holds, unverified
  pqtsa version

Exit status: 0 done, 1 error (or, for renew, some files failed), 2 usage,
3 verify: the proof does not hold.

The TSA URL can also be given in $PQTSA_URL. Run "pqtsa COMMAND -h" for the flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	commands := map[string]func([]string) error{
		"init": cmdInit, "csr": cmdCSR, "serve": cmdServe,
		"stamp": cmdStamp, "seal": cmdSeal, "renew": cmdRenew, "verify": cmdVerify, "info": cmdInfo,
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "version", "-version", "--version":
		fmt.Println("pqtsa", versionString())
		return
	case "help", "-h", "-help", "--help":
		fmt.Print(usage)
		return
	}
	f, ok := commands[cmd]
	if !ok {
		fmt.Fprintf(os.Stderr, "pqtsa: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err := f(args); err != nil {
		switch {
		case errors.Is(err, flag.ErrHelp):
			os.Exit(2)
		case errors.Is(err, errNotVerified):
			fmt.Fprintln(os.Stderr, "pqtsa:", clean(err.Error()))
			os.Exit(3)
		}
		fmt.Fprintln(os.Stderr, "pqtsa:", clean(err.Error()))
		os.Exit(1)
	}
}

func newFlags(name string) *flag.FlagSet { return flag.NewFlagSet(name, flag.ContinueOnError) }

func cmdInit(args []string) error {
	fs := newFlags("init")
	name := fs.String("name", "", "the TSA's name, put in its certificate (required)")
	alg := fs.String("alg", "ml-dsa-65", "signature algorithm: ml-dsa-65 or ml-dsa-87")
	years := fs.Int("years", 10, "certificate validity in years: time-stamps must be renewed before it ends")
	keyPath := fs.String("key", "tsa.key", "private key file to write (never overwritten)")
	certPath := fs.String("cert", "tsa.pem", "certificate file to write")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("init: -name is required")
	}
	if *years < 1 || *years > 30 {
		return errors.New("init: -years must be between 1 and 30")
	}
	params, err := pqtsa.ParseAlgorithm(*alg)
	if err != nil {
		return err
	}
	if _, err := os.Stat(*certPath); err == nil {
		return fmt.Errorf("init: %s already exists", *certPath)
	}
	key, err := pqtsa.GenerateKeyFile(*keyPath, params)
	if err != nil {
		return err
	}
	cert, err := pqtsa.SelfSignedCert(key, *name, time.Duration(*years)*365*24*time.Hour)
	if err == nil {
		err = writeNew(*certPath, pqtsa.EncodeCerts(cert), 0o644)
	}
	if err != nil {
		os.Remove(*keyPath) // nothing uses it yet: let init run again
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %s (%s, keep it private) and %s (self-signed, valid until %s)\n",
		*keyPath, params, *certPath, cert.NotAfter.Format("2006-01-02"))
	fmt.Fprintf(os.Stderr, "give %s to whoever verifies your time-stamps; its SHA-256 is\n", *certPath)
	fmt.Println(pqtsa.CertFingerprint(cert))
	return nil
}

func cmdCSR(args []string) error {
	fs := newFlags("csr")
	name := fs.String("name", "", "the TSA's name (required)")
	keyPath := fs.String("key", "tsa.key", "private key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, err := pqtsa.LoadKeyFile(*keyPath)
	if err != nil {
		return err
	}
	csr, err := pqtsa.CertificateRequest(key, *name)
	if err != nil {
		return err
	}
	os.Stdout.Write(csr)
	return nil
}

func cmdServe(args []string) error {
	fs := newFlags("serve")
	listen := fs.String("listen", ":3161", "address to listen on")
	keyPath := fs.String("key", "", "private key file (default $PQTSA_KEY, else $CREDENTIALS_DIRECTORY/tsa.key, else tsa.key)")
	certPath := fs.String("cert", "tsa.pem", "TSA certificate, then any intermediates, PEM")
	policy := fs.String("policy", "", "TSA policy OID to put in time-stamps (default: pqtsa's own UUID OID)")
	accuracy := fs.Duration("accuracy", time.Second, "accuracy to state: how far the clock may be off")
	logFormat := fs.String("log", "text", "log format: text or json")
	syncedClock := fs.Bool("require-synced-clock", false, "refuse to time-stamp while the kernel reports the clock unsynchronised (Linux)")
	maxConns := fs.Int("max-connections", 1024, "most client connections open at once")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var h slog.Handler
	switch *logFormat {
	case "text":
		h = slog.NewTextHandler(os.Stderr, nil)
	case "json":
		h = slog.NewJSONHandler(os.Stderr, nil)
	default:
		return fmt.Errorf("-log: %q is not text or json", *logFormat)
	}
	log := slog.New(h)
	key, err := pqtsa.LoadKeyFile(keyFile(*keyPath))
	if err != nil {
		return err
	}
	certs, err := pqtsa.LoadCertsFile(*certPath)
	if err != nil {
		return err
	}
	a, err := pqtsa.NewAuthority(key, certs[0], certs[1:])
	if err != nil {
		return err
	}
	if *policy != "" {
		if a.Policy, err = x509.ParseOID(*policy); err != nil {
			return fmt.Errorf("-policy: %w", err)
		}
	}
	if *accuracy <= 0 {
		return errors.New("-accuracy must be positive")
	}
	a.Accuracy, a.Logger = *accuracy, log
	if *syncedClock {
		// Fail now, not on every request, if the status cannot be read at
		// all (another OS, or a sandbox that blocks adjtimex).
		if err := clockSynced(); err != nil && !errors.Is(err, errClockUnsynced) {
			return fmt.Errorf("-require-synced-clock: %w", err)
		}
		a.ClockCheck = clockSynced
	}
	if *maxConns < 1 {
		return errors.New("-max-connections must be at least 1")
	}
	if left := time.Until(a.Cert.NotAfter); left < 90*24*time.Hour {
		log.Warn("the TSA certificate expires soon: time-stamps made now must be renewed before then", "expires", a.Cert.NotAfter)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	ln = limitListener(ln, *maxConns)
	srv := &http.Server{
		Handler:           a,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shut)
	}()
	log.Info("pqtsa serving", "version", versionString(), "listen", ln.Addr().String(),
		"tsa", a.Cert.Subject.String(), "cert_sha256", pqtsa.CertFingerprint(a.Cert), "expires", a.Cert.NotAfter)
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// limitListener accepts at most n connections at once; further clients wait
// in the kernel's backlog.
func limitListener(l net.Listener, n int) net.Listener {
	return &limited{Listener: l, sem: make(chan struct{}, n)}
}

type limited struct {
	net.Listener
	sem chan struct{}
}

func (l *limited) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitedConn{Conn: c, release: func() { <-l.sem }}, nil
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// keyFile picks the key: the flag, else $PQTSA_KEY, else the systemd
// credential (never a working-directory file under systemd), else tsa.key.
func keyFile(flagPath string) string {
	switch {
	case flagPath != "":
		return flagPath
	case os.Getenv("PQTSA_KEY") != "":
		return os.Getenv("PQTSA_KEY")
	case os.Getenv("CREDENTIALS_DIRECTORY") != "":
		return filepath.Join(os.Getenv("CREDENTIALS_DIRECTORY"), "tsa.key")
	}
	return "tsa.key"
}

// clientFlags are shared by the commands that talk to a TSA.
type clientFlags struct {
	fs      *flag.FlagSet
	url     *string
	hash    *string
	trust   certFiles
	noTrust *bool
	policy  *string
}

type certFiles []string

func (c *certFiles) String() string     { return strings.Join(*c, ",") }
func (c *certFiles) Set(s string) error { *c = append(*c, s); return nil }

func newClientFlags(name string, withHash bool) *clientFlags {
	c := &clientFlags{fs: newFlags(name)}
	c.url = c.fs.String("tsa", os.Getenv("PQTSA_URL"), "time-stamp authority URL (default $PQTSA_URL)")
	if withHash {
		c.hash = c.fs.String("hash", "sha512", "hash: sha256, sha384, sha512, sha3-256, sha3-384 or sha3-512")
	}
	c.policy = c.fs.String("policy", "", "TSA policy OID to ask for")
	c.fs.Var(&c.trust, "trust", "PEM file of trusted TSA or root certificates: what the TSA returns must verify against them (repeatable)")
	c.noTrust = c.fs.Bool("no-trust", false, "accept a time-stamp from whoever answers, unchecked (not recommended: anyone on the network path can answer)")
	return c
}

func (c *clientFlags) parse(args []string) (*pqtsa.Client, crypto.Hash, pqtsa.VerifyOptions, error) {
	var opts pqtsa.VerifyOptions
	if err := c.fs.Parse(args); err != nil {
		return nil, 0, opts, err
	}
	if *c.url == "" {
		return nil, 0, opts, fmt.Errorf("%s: -tsa or $PQTSA_URL is required", c.fs.Name())
	}
	var h crypto.Hash
	if c.hash != nil {
		var err error
		if h, err = pqtsa.ParseHash(*c.hash); err != nil {
			return nil, 0, opts, err
		}
	}
	cl := &pqtsa.Client{URL: *c.url, UserAgent: "pqtsa/" + versionString()}
	if *c.policy != "" {
		p, err := x509.ParseOID(*c.policy)
		if err != nil {
			return nil, 0, opts, fmt.Errorf("-policy: %w", err)
		}
		cl.Policy = &p
	}
	switch {
	case len(c.trust) > 0 && *c.noTrust:
		return nil, 0, opts, errors.New("-trust and -no-trust contradict each other")
	case len(c.trust) == 0 && !*c.noTrust:
		return nil, 0, opts, fmt.Errorf("%s: -trust is required, to check who made the time-stamps (or -no-trust to accept anyone's)", c.fs.Name())
	}
	opts, err := loadTrust(c.trust)
	if err != nil {
		return nil, 0, opts, err
	}
	if *c.noTrust {
		fmt.Fprintln(os.Stderr, "warning: -no-trust: whoever answered at the TSA address is accepted as the TSA")
	}
	return cl, h, opts, nil
}

func loadTrust(files []string) (pqtsa.VerifyOptions, error) {
	var opts pqtsa.VerifyOptions
	for _, f := range files {
		certs, err := pqtsa.LoadCertsFile(f)
		if err != nil {
			return opts, err
		}
		opts.Trusted = append(opts.Trusted, certs...)
	}
	opts.SkipChain = len(opts.Trusted) == 0
	return opts, nil
}

// describe says, on stderr, what kind of time-stamp a TSA gave.
func describe(v *pqtsa.Verified) {
	if !v.PostQuantum {
		fmt.Fprintf(os.Stderr, "note: this TSA signs with %s, which a quantum computer could forge; use a post-quantum TSA to renew\n", v.Algorithm)
	}
}

func cmdStamp(args []string) error {
	c := newClientFlags("stamp", true)
	force := c.fs.Bool("f", false, "overwrite existing .tst files")
	cl, h, opts, err := c.parse(args)
	if err != nil {
		return err
	}
	if c.fs.NArg() == 0 {
		return errors.New("stamp: name the files to time-stamp")
	}
	ctx := context.Background()
	for _, path := range c.fs.Args() {
		d, err := pqtsa.HashFile(h, path)
		if err != nil {
			return err
		}
		tok, err := cl.Timestamp(ctx, h, d)
		if err != nil {
			return err
		}
		v, err := pqtsa.VerifyToken(tok, opts)
		if err != nil {
			return fmt.Errorf("%s: the TSA's answer does not verify, nothing written: %w", path, err)
		}
		if !v.Covers(h, d) {
			return fmt.Errorf("%s: the TSA time-stamped another digest", path)
		}
		describe(v)
		if err := writeOut(path+".tst", tok, *force); err != nil {
			return err
		}
		fmt.Printf("%s.tst: %s, %s\n", path, v.GenTime.Format(time.RFC3339Nano), v.Algorithm)
	}
	return nil
}

func cmdSeal(args []string) error {
	c := newClientFlags("seal", true)
	force := c.fs.Bool("f", false, "overwrite existing .ers files")
	cl, h, opts, err := c.parse(args)
	if err != nil {
		return err
	}
	files := c.fs.Args()
	if len(files) == 0 {
		return errors.New("seal: name the files to seal")
	}
	if !*force {
		for _, f := range files {
			if _, err := os.Stat(f + ".ers"); err == nil {
				return fmt.Errorf("%s.ers exists (use -f to replace it)", f)
			}
		}
	}
	ds := make([][]byte, len(files))
	for i, f := range files {
		if ds[i], err = pqtsa.HashFile(h, f); err != nil {
			return err
		}
	}
	ers, err := pqtsa.Seal(context.Background(), cl, h, ds)
	if err != nil {
		return err
	}
	// Every record must verify, as a verifier will check it, before any is written.
	var first pqtsa.Step
	for i, er := range ers {
		steps, err := er.Verify(knownDigest(h, ds[i], files[i]), pqtsa.RecordOptions{VerifyOptions: opts})
		if err != nil {
			return fmt.Errorf("%s: the new record does not verify, nothing written: %w", files[i], err)
		}
		first = steps[0]
	}
	describe(first.Verified)
	for i, f := range files {
		if err := writeOut(f+".ers", ers[i].Marshal(), *force); err != nil {
			return err
		}
	}
	fmt.Printf("sealed %d file(s) at %s with %s: wrote FILE.ers for each\n", len(files), first.GenTime.Format(time.RFC3339Nano), first.Algorithm)
	return nil
}

// knownDigest returns the digest already computed for h, and hashes the file
// for any other hash.
func knownDigest(h crypto.Hash, d []byte, file string) func(crypto.Hash) ([]byte, error) {
	return func(hh crypto.Hash) ([]byte, error) {
		if hh == h {
			return d, nil
		}
		return pqtsa.HashFile(hh, file)
	}
}

// loadProof reads a .ers, or a .tst/.tsr token (or response), as a record.
func loadProof(path string) (*pqtsa.EvidenceRecord, bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	if er, err := pqtsa.ParseEvidenceRecord(b); err == nil {
		return er, true, nil
	}
	if tok, err := pqtsa.ParseResponse(b); err == nil {
		b = tok
	}
	er, err := pqtsa.FromToken(b)
	if err != nil {
		return nil, false, fmt.Errorf("%s: neither an evidence record nor a time-stamp: %w", path, err)
	}
	return er, false, nil
}

// findProof returns the proof next to a data file.
func findProof(file string) (string, error) {
	for _, ext := range []string{".ers", ".tst", ".tsr"} {
		if _, err := os.Stat(file + ext); err == nil {
			return file + ext, nil
		}
	}
	return "", fmt.Errorf("%s: no %s.ers, .tst or .tsr found", file, filepath.Base(file))
}

// errSome reports that a command did part of its work: it exits non-zero so
// that cron mail and scripts notice.
var errSome = errors.New("some files failed (see above)")

func cmdRenew(args []string) error {
	c := newClientFlags("renew", false)
	rehash := c.fs.String("rehash", "", "also renew the hash trees under this hash (needs the files; do this before the current hash weakens)")
	cl, _, opts, err := c.parse(args)
	if err != nil {
		return err
	}
	files := c.fs.Args()
	if len(files) == 0 {
		return errors.New("renew: name the files whose records to renew (FILE, with FILE.ers or FILE.tst beside it)")
	}
	ropts := pqtsa.RecordOptions{VerifyOptions: opts}
	// Renewing only helps a record that still holds. A record that does not
	// is reported and left alone; the others are renewed.
	failed := 0
	var good []string
	var ers []*pqtsa.EvidenceRecord
	for _, f := range files {
		proof, err := findProof(f)
		if err == nil {
			var er *pqtsa.EvidenceRecord
			if er, _, err = loadProof(proof); err == nil {
				if _, err = er.Verify(pqtsa.FileDigest(f), ropts); err == nil {
					good, ers = append(good, f), append(ers, er)
					continue
				}
				err = fmt.Errorf("%s: %w: not renewed", proof, err)
			}
		}
		fmt.Fprintln(os.Stderr, "pqtsa:", clean(err.Error()))
		failed++
	}
	if len(ers) == 0 {
		return errSome
	}
	ctx := context.Background()
	if *rehash != "" {
		h, err := pqtsa.ParseHash(*rehash)
		if err != nil {
			return err
		}
		items := make([]pqtsa.HashTreeRenewal, len(good))
		for i, f := range good {
			d, err := pqtsa.HashFile(h, f)
			if err != nil {
				return err
			}
			items[i] = pqtsa.HashTreeRenewal{Record: ers[i], Digest: d}
		}
		if err := pqtsa.RenewHashTree(ctx, cl, h, items); err != nil {
			return err
		}
	} else if err := pqtsa.RenewTimestamps(ctx, cl, ers); err != nil {
		return err
	}
	// Each renewed record must verify in full before it replaces the old one:
	// a renewal may have brought several new time-stamps (one per hash).
	var last pqtsa.Step
	renewed := 0
	for i, f := range good {
		steps, err := ers[i].Verify(pqtsa.FileDigest(f), ropts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pqtsa: %s: the renewed record does not verify, the old one is kept: %s\n", f, clean(err.Error()))
			failed++
			continue
		}
		if err := writeOut(f+".ers", ers[i].Marshal(), true); err != nil {
			fmt.Fprintln(os.Stderr, "pqtsa:", clean(err.Error()))
			failed++
			continue
		}
		last = steps[len(steps)-1]
		renewed++
	}
	if renewed > 0 {
		describe(last.Verified)
		fmt.Printf("renewed %d record(s) at %s with %s; renew again before %s\n",
			renewed, last.GenTime.Format(time.RFC3339), last.Algorithm, last.Expires().Format("2006-01-02"))
	}
	if failed > 0 {
		return errSome
	}
	return nil
}

func cmdVerify(args []string) error {
	fs := newFlags("verify")
	var trust certFiles
	fs.Var(&trust, "trust", "PEM file of trusted TSA or root certificates (repeatable, required)")
	classicalUntil := fs.String("classical-until", "", "stop trusting RSA, ECDSA and Ed25519 from this date (YYYY-MM-DD): a classical time-stamp then counts only if renewed before it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var until time.Time
	if *classicalUntil != "" {
		var err error
		if until, err = time.Parse(time.DateOnly, *classicalUntil); err != nil {
			return fmt.Errorf("verify: -classical-until: want YYYY-MM-DD: %w", err)
		}
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		return errors.New("verify: give FILE, and optionally its PROOF")
	}
	if len(trust) == 0 {
		return errors.New("verify: -trust is required: say which time-stamp authorities you trust")
	}
	opts, err := loadTrust(trust)
	if err != nil {
		return err
	}
	file := fs.Arg(0)
	proof := fs.Arg(1)
	if proof == "" {
		if proof, err = findProof(file); err != nil {
			return err
		}
	}
	er, _, err := loadProof(proof)
	if err != nil {
		return err
	}
	if _, err := os.Stat(file); err != nil {
		return err
	}
	steps, err := er.Verify(pqtsa.FileDigest(file), pqtsa.RecordOptions{VerifyOptions: opts, ClassicalUntil: until})
	for _, s := range steps {
		printStep(s)
	}
	if err != nil {
		return fmt.Errorf("%s: NOT VERIFIED: %w: %w", file, err, errNotVerified)
	}
	last := steps[len(steps)-1]
	when := steps[0].GenTime.UTC().Format(time.RFC3339Nano)
	if acc := steps[0].Accuracy; acc > 0 {
		when += fmt.Sprintf(" (±%v)", acc)
	}
	fmt.Printf("%s: VERIFIED: existed at %s; renew before %s\n", file, when, last.Expires().Format("2006-01-02"))
	if !last.PostQuantum {
		fmt.Fprintf(os.Stderr, "note: the latest time-stamp is %s, which a quantum computer could forge: renew it with a post-quantum TSA\n", last.Algorithm)
	}
	return nil
}

func printStep(s pqtsa.Step) {
	kind := "time-stamp"
	switch {
	case s.Chain == 0 && s.Index == 0:
		kind = "initial"
	case s.Index == 0:
		kind = "hash renewal"
	default:
		kind = "renewal"
	}
	weak := ""
	if s.Weak {
		weak = " (weak algorithm)"
	}
	fmt.Printf("  %-13s %s  %-9s %-8s %s%s\n", kind, s.GenTime.UTC().Format("2006-01-02T15:04:05.000Z"),
		s.Algorithm, s.Hash, clean(s.Signer.Subject.String()), weak)
}

func cmdInfo(args []string) error {
	fs := newFlags("info")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("info: give one .tst, .tsr or .ers file")
	}
	er, isRecord, err := loadProof(fs.Arg(0))
	if err != nil {
		return err
	}
	if isRecord {
		fmt.Printf("evidence record, %d chain(s)\n", len(er.Chains))
	} else {
		fmt.Println("time-stamp token")
	}
	for c, chain := range er.Chains {
		for j, a := range chain {
			v, err := pqtsa.VerifyToken(a.Token, pqtsa.VerifyOptions{SkipChain: true})
			if err != nil {
				fmt.Printf("chain %d, time-stamp %d: %s\n", c+1, j+1, clean(err.Error()))
				continue
			}
			fmt.Printf("chain %d, time-stamp %d:\n", c+1, j+1)
			fmt.Printf("  time      %s (accuracy %v)\n", v.GenTime.UTC().Format(time.RFC3339Nano), v.Accuracy)
			fmt.Printf("  imprint   %v %x\n", v.Hash, v.HashedMessage)
			if a.Tree != nil {
				fmt.Printf("  tree      %v, %d levels\n", a.Hash, len(a.Tree))
			}
			fmt.Printf("  signature %s by %s\n", v.Algorithm, clean(v.Signer.Subject.String()))
			fmt.Printf("  TSA cert  SHA-256 %s, valid until %s\n", pqtsa.CertFingerprint(v.Signer), v.Signer.NotAfter.Format("2006-01-02"))
			fmt.Printf("  policy    %v, serial %x\n", v.Policy, v.SerialNumber)
		}
	}
	fmt.Println("(not verified: use pqtsa verify)")
	return nil
}

// writeNew creates a file that must not exist yet.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// writeOut writes a file atomically: a crash leaves the old file or the new
// one, never half of one. Without replace, it never overwrites a file, even
// one created meanwhile; with replace, the file keeps its permissions.
func writeOut(path string, data []byte, replace bool) error {
	mode := os.FileMode(0o644)
	if st, err := os.Stat(path); err == nil {
		if !replace {
			return fmt.Errorf("%s exists (use -f to replace it)", path)
		}
		mode = st.Mode().Perm()
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if replace {
		err = os.Rename(tmp.Name(), path)
	} else if err = os.Link(tmp.Name(), path); errors.Is(err, os.ErrExist) {
		err = fmt.Errorf("%s exists (use -f to replace it)", path)
	}
	if err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync() // make the rename durable; not supported everywhere
		d.Close()
	}
	return nil
}

// errNotVerified marks a proof that does not hold (exit status 3).
var errNotVerified = errors.New("not verified")

// clean makes text from a TSA or a proof file safe to print: control
// characters (terminal escapes) become "?".
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' {
			return '?'
		}
		return r
	}, s)
}

func versionString() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}
