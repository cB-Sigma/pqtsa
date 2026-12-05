package main

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestCLI builds pqtsa and drives it end to end: a TSA, a client, sealing,
// renewal, verification, and turning an OpenSSL RSA time-stamp into a
// post-quantum evidence record.
func TestCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "pqtsa")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	run := func(wantOK bool, args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PQTSA_URL=")
		out, err := cmd.CombinedOutput()
		if (err == nil) != wantOK {
			t.Fatalf("pqtsa %s: err=%v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	run(true, "init", "-name", "CLI test TSA", "-years", "1")
	runCode := func(want int, args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		out, _ := cmd.CombinedOutput()
		if got := cmd.ProcessState.ExitCode(); got != want {
			t.Fatalf("pqtsa %s: exit %d, want %d\n%s", strings.Join(args, " "), got, want, out)
		}
		return string(out)
	}
	run(false, "init", "-name", "again") // never overwrites the key
	if st, _ := os.Stat(filepath.Join(dir, "tsa.key")); st.Mode().Perm() != 0o600 {
		t.Errorf("tsa.key mode %v", st.Mode().Perm())
	}

	url := serve(t, bin, dir)

	// A single time-stamp.
	write("a.txt", "alpha")
	run(true, "stamp", "-tsa", url, "-trust", "tsa.pem", "a.txt")
	if out := run(true, "verify", "-trust", "tsa.pem", "a.txt"); !strings.Contains(out, "VERIFIED") || !strings.Contains(out, "ML-DSA-65") {
		t.Fatalf("verify a.txt:\n%s", out)
	}
	run(false, "stamp", "-tsa", url, "-trust", "tsa.pem", "a.txt") // refuses to overwrite
	run(false, "verify", "a.txt")                                  // no -trust
	write("a2.txt", "alpha 2")
	run(false, "stamp", "-tsa", url, "a2.txt") // no -trust and no -no-trust
	run(true, "stamp", "-tsa", url, "-no-trust", "a2.txt")

	// Sealing several files, and tampering.
	write("b.txt", "bravo")
	write("c.txt", "charlie")
	write("d.txt", "delta")
	run(true, "seal", "-tsa", url, "-trust", "tsa.pem", "b.txt", "c.txt", "d.txt")
	for _, f := range []string{"b.txt", "c.txt", "d.txt"} {
		run(true, "verify", "-trust", "tsa.pem", f)
	}
	write("c.txt", "charlie, edited")
	if out := runCode(3, "verify", "-trust", "tsa.pem", "c.txt"); !strings.Contains(out, "NOT VERIFIED") {
		t.Fatalf("tampered c.txt:\n%s", out)
	}
	runCode(1, "verify", "-trust", "tsa.pem", "missing.txt", "b.txt.ers")

	// Renewals: a new time-stamp, then a new hash.
	run(true, "renew", "-tsa", url, "-trust", "tsa.pem", "b.txt", "d.txt")
	run(true, "renew", "-tsa", url, "-trust", "tsa.pem", "-rehash", "sha3-512", "b.txt")
	out := run(true, "verify", "-trust", "tsa.pem", "b.txt")
	if strings.Count(out, "ML-DSA-65") < 3 || !strings.Contains(out, "hash renewal") {
		t.Fatalf("renewed b.txt:\n%s", out)
	}
	// A broken record is reported and left alone; the others in the batch
	// are still renewed, and the exit status says something failed.
	before, _ := os.ReadFile(filepath.Join(dir, "d.txt.ers"))
	runCode(1, "renew", "-tsa", url, "-trust", "tsa.pem", "c.txt", "d.txt")
	if after, _ := os.ReadFile(filepath.Join(dir, "d.txt.ers")); string(after) == string(before) {
		t.Fatal("d.txt.ers was not renewed alongside the broken c.txt.ers")
	}
	run(false, "renew", "-tsa", url, "-trust", "tsa.pem", "-hash", "sha256", "d.txt") // -hash means nothing here

	// A TSA we do not trust (a man in the middle, say) answers: nothing is
	// written, and the good record survives.
	rogueDir := filepath.Join(dir, "rogue")
	os.Mkdir(rogueDir, 0o755)
	cmd := exec.Command(bin, "init", "-name", "CLI test TSA", "-years", "1")
	cmd.Dir = rogueDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	rogue := serve(t, bin, rogueDir)
	before, _ = os.ReadFile(filepath.Join(dir, "d.txt.ers"))
	runCode(1, "renew", "-tsa", rogue, "-trust", "tsa.pem", "d.txt")
	if after, _ := os.ReadFile(filepath.Join(dir, "d.txt.ers")); string(after) != string(before) {
		t.Fatal("a rogue TSA's renewal replaced d.txt.ers")
	}
	run(false, "seal", "-tsa", rogue, "-trust", "tsa.pem", "z.txt")
	run(true, "verify", "-trust", "tsa.pem", "d.txt")

	// Records under different hashes get one new time-stamp per hash, and
	// every one is checked.
	write("f.txt", "foxtrot")
	run(true, "seal", "-tsa", url, "-trust", "tsa.pem", "-hash", "sha256", "f.txt")
	run(true, "renew", "-tsa", url, "-trust", "tsa.pem", "d.txt", "f.txt")
	run(true, "verify", "-trust", "tsa.pem", "f.txt")
	run(true, "verify", "-trust", "tsa.pem", "d.txt")
	if out := run(true, "info", "b.txt.ers"); !strings.Contains(out, "2 chain(s)") {
		t.Fatalf("info:\n%s", out)
	}

	// Rescue: an RSA time-stamp made by OpenSSL becomes a record kept alive
	// by the post-quantum TSA.
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Log("openssl not found: skipping the RSA rescue")
		return
	}
	write("e.txt", "echo")
	write("ts.cnf", `[ tsa ]
default_tsa = tsa1
[ tsa1 ]
serial = ./serial
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256, sha512
accuracy = secs:1
ess_cert_id_alg = sha256
certs = rsa.pem
`)
	write("serial", "01\n")
	ossl := func(args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "rsa.key", "-out", "rsa.pem", "-days", "2",
		"-subj", "/CN=Classical RSA TSA", "-addext", "extendedKeyUsage=critical,timeStamping")
	ossl("ts", "-query", "-data", "e.txt", "-sha256", "-cert", "-out", "e.tsq")
	ossl("ts", "-reply", "-config", "ts.cnf", "-queryfile", "e.tsq", "-signer", "rsa.pem", "-inkey", "rsa.key", "-out", "e.txt.tsr")
	if out := run(true, "verify", "-trust", "rsa.pem", "e.txt"); !strings.Contains(out, "RSA-2048") {
		t.Fatalf("verify RSA token:\n%s", out)
	}
	run(true, "renew", "-tsa", url, "-trust", "rsa.pem", "-trust", "tsa.pem", "e.txt")
	out = run(true, "verify", "-trust", "rsa.pem", "-trust", "tsa.pem", "e.txt")
	if !strings.Contains(out, "RSA-2048") || !strings.Contains(out, "ML-DSA-65") || !strings.Contains(out, "e.txt.ers") && !strings.Contains(out, "VERIFIED") {
		t.Fatalf("rescued e.txt:\n%s", out)
	}
	run(false, "verify", "-trust", "tsa.pem", "e.txt") // the RSA TSA must be trusted too
	tomorrow := time.Now().AddDate(0, 0, 1).Format(time.DateOnly)
	yesterday := time.Now().AddDate(0, 0, -1).Format(time.DateOnly)
	run(true, "verify", "-trust", "rsa.pem", "-trust", "tsa.pem", "-classical-until", tomorrow, "e.txt")
	runCode(3, "verify", "-trust", "rsa.pem", "-trust", "tsa.pem", "-classical-until", yesterday, "e.txt")
}

// serve starts "pqtsa serve" in dir and returns its URL.
func serve(t *testing.T, bin, dir string) string {
	t.Helper()
	srv := exec.Command(bin, "serve", "-listen", "127.0.0.1:0", "-log", "json")
	srv.Dir = dir
	stderr, _ := srv.StderrPipe()
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Signal(os.Interrupt); srv.Wait() })
	addr := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		re := regexp.MustCompile(`"listen":"([^"]+)"`)
		for sc.Scan() {
			if m := re.FindStringSubmatch(sc.Text()); m != nil {
				addr <- m[1]
				break
			}
		}
		io.Copy(io.Discard, stderr)
	}()
	select {
	case a := <-addr:
		return "http://" + a
	case <-time.After(30 * time.Second):
		t.Fatal("server did not start")
	}
	return ""
}
