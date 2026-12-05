# pqtsa

**Post-quantum time-stamps that stay valid for decades.** A time-stamp
authority (RFC 3161) that signs with ML-DSA, and evidence records (RFC 4998)
that keep any time-stamp — yours or an old RSA one — provable after quantum
computers arrive. One Go binary, no dependencies beyond Go's standard library.

```sh
pqtsa seal   -tsa https://tsa.example -trust tsa.pem contract.pdf invoice.xml   # one time-stamp, a .ers proof per file
pqtsa verify -trust tsa.pem contract.pdf                                         # VERIFIED: existed at 2026-12-05T10:41:07Z
pqtsa renew  -tsa https://tsa.example -trust tsa.pem contract.pdf                # keep the proof alive, years from now
```

## Why

A time-stamp proves a document existed at a time, which is what makes a
signature, an invoice or a patent filing still worth something in twenty
years. Today almost every time-stamp is signed with RSA or ECDSA. A
cryptographically relevant quantum computer forges those: anyone holding one
can back-date anything. Archives that must prove what they held in 2026 need
time-stamps that a quantum computer cannot forge, made *before* one exists.

Two pieces do that:

- **A post-quantum time-stamp authority.** Standard RFC 3161 time-stamps,
  signed with ML-DSA-65 or ML-DSA-87 (FIPS 204) as RFC 9882 specifies. Any
  RFC 3161 client can ask for one.
- **Evidence records.** An RFC 4998 evidence record wraps a time-stamp and
  is *renewed* before its certificate expires or its algorithms weaken: each
  new time-stamp covers the old one, so the chain proves the original date
  for as long as someone keeps renewing it. That also rescues the time-stamps
  you already have: put an existing RSA time-stamp at the start of a record,
  renew it with pqtsa today, and it stays provable after RSA falls.

Commercial TSAs have started to offer ML-DSA. pqtsa is an open-source one,
plus the evidence-record tooling that makes long-term proof practical.

## What it does

| | |
|---|---|
| **Time-stamp authority** | RFC 3161 over HTTP. ML-DSA-65 (default) or ML-DSA-87, SHA-512 in CMS, signing-certificate-v2 and CMSAlgorithmProtection attributes (RFC 9882, RFC 5816, RFC 6211). Accepts SHA-2 and SHA-3 imprints, refuses SHA-1. Stateless: 128-bit random serial numbers. |
| **Client** | `pqtsa stamp` gets a time-stamp from any RFC 3161 TSA, checks the nonce and the imprint, and verifies the signature and certificate against the TSAs you trust (`-trust`) before writing anything. |
| **Sealing in bulk** | `pqtsa seal` builds a Merkle tree over any number of files and gets **one** time-stamp for all of them; each file gets its own small `.ers` proof. |
| **Renewal** | `pqtsa renew` adds a time-stamp over the previous one, batched across records. `-rehash sha3-512` moves records to a new hash (hash-tree renewal). |
| **Rescue** | `pqtsa renew` on a file with a `.tst` or `.tsr` from *any* TSA (OpenSSL, a commercial TSA, RSA or ECDSA) turns it into an evidence record secured by a post-quantum time-stamp. |
| **Verification** | `pqtsa verify` checks every time-stamp in the chain, that each covers the one before, that each renewal came before the previous certificate expired *and* before the previous algorithm weakened, and that the latest is valid now. Classical RSA, ECDSA and Ed25519 time-stamps are verified too; `-classical-until DATE` stops trusting them from the day you decide they are forgeable. |
| **Interoperable** | Tested both ways against [BouncyCastle](https://www.bouncycastle.org/) 1.87, an independent implementation of RFC 3161, RFC 9882 and RFC 4998: each verifies the other's time-stamps and evidence records, renewals included. |

## Quick start

Install (Linux, macOS, FreeBSD; checks the release signature when `cosign` or `gh` is installed):

```sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/pqtsa/main/install.sh | sh
```

### Run a time-stamp authority

```sh
pqtsa init -name "Example TSA"      # writes tsa.key (private) and tsa.pem (self-signed, 10 years)
pqtsa serve -listen :3161           # RFC 3161 over HTTP; GET /tsa.pem serves the certificate
```

Give `tsa.pem` to whoever will verify your time-stamps: it is what they trust.
To have a CA issue the certificate instead, `pqtsa csr -name "Example TSA"`
prints a request with the extension RFC 3161 requires (a critical extended key
usage of `timeStamping` alone).

The TSA states the time from the system clock: keep it synchronised with NTP.
On Linux, `-require-synced-clock` refuses to time-stamp while the kernel says
the clock is not synchronised.

### Time-stamp files

```sh
export PQTSA_URL=https://tsa.example

pqtsa stamp -trust tsa.pem report.pdf                 # writes report.pdf.tst, once it verifies
pqtsa seal  -trust tsa.pem contracts/*.pdf            # one time-stamp, writes FILE.ers for each
pqtsa verify -trust tsa.pem contracts/lease.pdf
```

```
  initial       2026-12-05T10:41:07.586Z  ML-DSA-65 SHA-512  CN=Example TSA
contracts/lease.pdf: VERIFIED: existed at 2026-12-05T10:41:07Z; renew before 2036-12-03
```

`stamp`, `seal` and `renew` need `-trust`: what comes back is verified
against it before anything is written, so whoever sits on the network path
cannot slip in a time-stamp of their own. `-no-trust` skips that, if you
must. `verify` exits 0 when verified, 3 when not, 1 on any other error.

Change one byte of the file and it fails:

```
pqtsa: contracts/lease.pdf: NOT VERIFIED: chain 1, time-stamp 1: does not cover this data
```

### Keep proofs alive

An evidence record is good until the latest TSA certificate expires, or until
its signature algorithm or hash weakens. Renew before then: run `renew`
yearly, from cron, over everything.

```sh
pqtsa renew -trust tsa.pem contracts/*.pdf                    # a new time-stamp over each record
pqtsa renew -trust tsa.pem -rehash sha3-512 contracts/*.pdf   # also move to a new hash (needs the files)
```

```
  initial       2026-12-05T10:41:07.586Z  ML-DSA-65 SHA-512  CN=Example TSA
  renewal       2035-11-02T09:00:12.603Z  ML-DSA-65 SHA-512  CN=Example TSA 2035
  hash renewal  2041-03-18T09:00:44.609Z  ML-DSA-87 SHA3-512 CN=Example TSA 2041
contracts/lease.pdf: VERIFIED: existed at 2026-12-05T10:41:07Z; renew before 2051-03-16
```

### Rescue existing time-stamps

Have documents time-stamped with RSA, by OpenSSL or a commercial TSA? Put the
`.tsr` or `.tst` beside the file and renew it:

```sh
pqtsa renew -trust old-tsa.pem -trust tsa.pem minutes-2019.pdf   # reads minutes-2019.pdf.tsr, writes .ers
pqtsa verify -trust old-tsa.pem -trust tsa.pem minutes-2019.pdf
```

```
  initial       2019-06-01T08:12:40.000Z  RSA-2048  SHA-256  CN=Old Commercial TSA
  renewal       2026-12-05T10:45:36.867Z  ML-DSA-65 SHA-256  CN=Example TSA
minutes-2019.pdf: VERIFIED: existed at 2019-06-01T08:12:40Z; renew before 2036-12-03
```

The old time-stamp must still verify when you renew it: its certificate must
not have expired, and RSA must not yet be broken. That is why to do it now.
Time-stamps that are already weak (SHA-1, or RSA under 2048 bits) cannot be
rescued: those became unsafe in 2014 (NIST SP 800-131A), so a renewal made
since proves nothing about them, and `verify` says so.

The day you decide RSA and ECDSA are forgeable, say so:

```sh
pqtsa verify -trust old-tsa.pem -trust tsa.pem -classical-until 2031-01-01 minutes-2019.pdf
```

A classical time-stamp then counts only if a post-quantum one covered it
before that date. Records rescued today pass; an RSA time-stamp first
"renewed" after the cut-off, which a forger could have made, does not.
The document's own signatures are untouched: the record proves the signed
file, signatures and all, existed at the original date.

### Look inside a proof

```sh
pqtsa info minutes-2019.pdf.ers
```

## How it works

```
 minutes.pdf ──hash──┐
 invoice.xml ──hash──┼── Merkle tree ── root ──► time-stamp 1 (TSA A, 2026)
 lease.pdf ────hash──┘                               │
                                          hash of it ▼
                                         time-stamp 2 (TSA B, 2035)   time-stamp renewal
                                                     │
               lease.pdf + whole record ──SHA3-512──►▼
                                         time-stamp 3 (TSA C, 2041)   hash-tree renewal
```

Each `.ers` holds the file's path through the tree (one sibling hash per
level, so a proof for one file in a batch of a million is about 20 hashes)
and every time-stamp since. Verification recomputes the path from the file,
checks each time-stamp's signature and certificate at the time it was made,
and checks that each renewal happened while the one before was still valid.
pqtsa writes trees that read the same under the letter of RFC 4998 and under
BouncyCastle's reading of it.

## Run it in production

**systemd** (from the `.deb`, `.rpm` or `.apk` package):

```sh
cd /etc/pqtsa && sudo pqtsa init -name "Example TSA"
sudo systemctl enable --now pqtsa          # listens on :3161; settings in /etc/pqtsa/pqtsa.env
```

The unit runs as a dynamic user under a hardened sandbox, and systemd passes
the key in as a credential, so it stays root-only on disk.

**Docker:**

```sh
docker run -d -p 3161:3161 -v /etc/pqtsa:/etc/pqtsa:ro ghcr.io/cb-sigma/pqtsa
```

The image is `scratch` plus the binary, running as UID 65532: make
`tsa.key` readable by that user (for example `chgrp 65532 tsa.key; chmod 0440 tsa.key`).

Put TLS in front of it (Caddy, nginx) for a public endpoint. TLS is not what
makes a time-stamp trustworthy — the signature is — but it keeps request
contents private. The server caps request size (64 KiB), connections
(`-max-connections`, 1024) and how long a client may take, and rate-limits
its log of refused requests; for heavier abuse, rate-limit in the proxy.

## Use it as a Go library

```go
import "github.com/cB-Sigma/pqtsa"

client := &pqtsa.Client{URL: "https://tsa.example"}
d, _ := pqtsa.HashFile(crypto.SHA512, "contract.pdf")
records, err := pqtsa.Seal(ctx, client, crypto.SHA512, [][]byte{d})
os.WriteFile("contract.pdf.ers", records[0].Marshal(), 0o644)

trusted, _ := pqtsa.LoadCertsFile("tsa.pem")
steps, err := records[0].Verify(pqtsa.FileDigest("contract.pdf"),
	pqtsa.RecordOptions{VerifyOptions: pqtsa.VerifyOptions{Trusted: trusted}})
```

`pqtsa.Authority` is the TSA itself (an `http.Handler`, or call `Timestamp`
in-process); `pqtsa.VerifyToken` verifies any RFC 3161 token.

## Limits

Be clear about what this is and is not:

- **No revocation checking.** Certificates are checked for validity periods,
  not against CRLs or OCSP. If a TSA key may have been compromised, stop
  trusting its certificate.
- **ML-DSA only, for signing.** Go's standard library has no SLH-DSA yet, so
  there is no hash-based option. Verification also accepts RSA, ECDSA and
  Ed25519, for old time-stamps.
- **Detached proofs.** `.ers` files sit beside the documents. pqtsa does not
  embed time-stamps in PDFs: Adobe Acrobat does not verify ML-DSA yet, so an
  embedded one would show as invalid there.
- **Not a qualified TSA.** pqtsa is software. Being a qualified trust service
  under eIDAS, or accredited elsewhere, is about operating it: audits, key
  ceremonies, HSMs, clock traceability.
- **Keys are files.** No HSM support yet.
- **Batch privacy.** A record reveals the hashes of the other files sealed in
  the same batch (one per tree level). Hashes do not reveal content, unless
  the content is guessable; seal guessable data in separate batches.
- **Data groups.** RFC 4998 lets one record cover a document and its
  signatures as a group; pqtsa seals each file on its own.
- **What `PostQuantum` means.** A time-stamp is reported post-quantum when
  its own signature is ML-DSA. If the TSA's certificate was issued by an RSA
  or ECDSA CA, a forger of that CA's signature could mint a TSA certificate:
  trust a post-quantum root, or the TSA certificate itself, as `pqtsa init`
  sets up.
- **A TSA key is trusted for its certificate's life.** A time-stamp checks
  against the certificate at the time it states. Someone who steals a TSA key,
  even after the certificate expires, can make back-dated time-stamps that
  verify on their own; only an evidence record renewed before the theft is
  safe from that. Keep keys safe, and without revocation checking, stop
  trusting a certificate whose key may have leaked.
- **Some RFC 3161 checks are not made.** The TSTInfo `tsa` name is not
  compared with the certificate, and TSTInfo extensions are not interpreted.
  A SHA-1 `signingCertificate` (v1, as OpenSSL writes by default) is not
  counted as weak: the certificate hash does not bind the time-stamp's
  content. SHAKE256 and RSA-PSS are not supported.
- **OpenSSL 3.5+ interop is untested.** BouncyCastle is tested both ways in
  CI; OpenSSL RSA time-stamps are tested as input.

## Standards

RFC 3161 (time-stamp protocol), RFC 5816 (ESSCertIDv2), RFC 5652 (CMS),
RFC 9882 (ML-DSA in CMS), RFC 6211 (CMSAlgorithmProtection), RFC 4998
(evidence records), FIPS 204 (ML-DSA).

## Security

See [SECURITY.md](SECURITY.md) to report a problem and for the review log.

## License

Apache-2.0
