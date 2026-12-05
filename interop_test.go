package pqtsa

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestBouncyCastle checks pqtsa against BouncyCastle, both ways. It runs when
// PQTSA_BC_CLASSPATH names the bcprov, bcpkix and bcutil jars (see
// interop/bc/README.md) and a JDK is installed.
func TestBouncyCastle(t *testing.T) {
	cp := os.Getenv("PQTSA_BC_CLASSPATH")
	if cp == "" {
		t.Skip("PQTSA_BC_CLASSPATH not set")
	}
	classes := t.TempDir()
	run(t, "javac", "-d", classes, "-cp", cp, "interop/bc/Interop.java")
	cp += string(os.PathListSeparator) + classes
	java := func(args ...string) string { return run(t, "java", append([]string{"-cp", cp, "Interop"}, args...)...) }

	t.Run("pqtsa verifies BouncyCastle", func(t *testing.T) {
		dir := t.TempDir()
		java("make", dir)
		load := func(name string) []byte {
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		bc1, err := LoadCertsFile(filepath.Join(dir, "bc-tsa.pem"))
		if err != nil {
			t.Fatal(err)
		}
		bc2, err := LoadCertsFile(filepath.Join(dir, "bc-tsa2.pem"))
		if err != nil {
			t.Fatal(err)
		}
		opts := VerifyOptions{Trusted: append(bc1, bc2...)}

		v, err := VerifyToken(load("bc-doc.tst"), opts)
		if err != nil {
			t.Fatal(err)
		}
		if !v.Covers(crypto.SHA512, digest(crypto.SHA512, load("bc-doc"))) || !v.PostQuantum {
			t.Fatal("BouncyCastle token: wrong imprint or not ML-DSA")
		}
		for i := range 5 {
			name := fmt.Sprintf("bc-sealed-%d", i)
			er, err := ParseEvidenceRecord(load(name + ".ers"))
			if err != nil {
				t.Fatal(name, err)
			}
			if _, err := er.Verify(of(load(name)), RecordOptions{VerifyOptions: opts}); err != nil {
				t.Fatal(name, err)
			}
		}
		er, err := ParseEvidenceRecord(load("bc-renewed.ers"))
		if err != nil {
			t.Fatal(err)
		}
		steps, err := er.Verify(of(load("bc-renewed")), RecordOptions{VerifyOptions: opts})
		if err != nil {
			t.Fatal(err)
		}
		if len(er.Chains) != 2 || len(steps) != 3 || steps[2].Hash != crypto.SHA3_512 {
			t.Fatalf("BouncyCastle renewals: %d chains, %d steps", len(er.Chains), len(steps))
		}
		if _, err := er.Verify(of([]byte("something else")), RecordOptions{VerifyOptions: opts}); err == nil {
			t.Fatal("BouncyCastle record verified for other data")
		}
		// And the round trip: pqtsa re-encodes a BouncyCastle record unchanged.
		if string(er.Marshal()) != string(load("bc-renewed.ers")) {
			t.Error("re-encoding a BouncyCastle record changed it")
		}
	})

	t.Run("BouncyCastle verifies pqtsa", func(t *testing.T) {
		dir := t.TempDir()
		write := func(name string, b []byte) string {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
			return p
		}
		ctx := context.Background()
		for _, params := range []mldsa.Parameters{mldsa.MLDSA65(), mldsa.MLDSA87()} {
			a := newTestAuthority(t, params, time.Hour)
			cert := write("tsa.pem", EncodeCerts(a.Cert))
			doc := []byte("a document time-stamped by pqtsa")
			for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA512, crypto.SHA3_512} {
				tok, err := a.Timestamp(ctx, h, digest(h, doc))
				if err != nil {
					t.Fatal(err)
				}
				out := java("verify-token", write("doc.tst", tok), cert)
				if !strings.Contains(out, fmt.Sprintf("%x", digest(h, doc))) {
					t.Fatalf("%v %v: %s", params, h, out)
				}
			}
			// Records over 1..9 documents, then renewals by a second TSA.
			b := newTestAuthority(t, mldsa.MLDSA87(), time.Hour)
			certs := []string{cert, write("tsa2.pem", EncodeCerts(b.Cert))}
			for _, n := range []int{1, 2, 3, 5, 9} {
				data, ds := digests(n, crypto.SHA512)
				ers, err := Seal(ctx, a, crypto.SHA512, ds)
				if err != nil {
					t.Fatal(err)
				}
				for i, er := range ers {
					java(append([]string{"verify-er", write("r.ers", er.Marshal()), write("d", data[i])}, certs...)...)
				}
				if err := RenewTimestamps(ctx, b, ers); err != nil {
					t.Fatal(err)
				}
				var items []HashTreeRenewal
				for i, er := range ers {
					items = append(items, HashTreeRenewal{er, digest(crypto.SHA3_512, data[i])})
				}
				if err := RenewHashTree(ctx, b, crypto.SHA3_512, items); err != nil {
					t.Fatal(err)
				}
				if err := RenewTimestamps(ctx, a, ers); err != nil {
					t.Fatal(err)
				}
				for i, er := range ers {
					out := java(append([]string{"verify-er", write("r.ers", er.Marshal()), write("d", data[i])}, certs...)...)
					if !strings.Contains(out, "4 time-stamps") {
						t.Fatalf("n=%d: %s", n, out)
					}
				}
			}
		}
	})
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}
