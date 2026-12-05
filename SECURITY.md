# Security

## Reporting a vulnerability

Please report it privately through GitHub's
[security advisories](https://github.com/cB-Sigma/pqtsa/security/advisories/new),
not in a public issue. We aim to answer within three working days.

## What pqtsa promises

- `VerifyToken` accepts a time-stamp token only if its signed attributes bind
  the TSTInfo it reports (message-digest), name the certificate that signed
  it (signing-certificate-v2 or v1), and carry a valid signature by that
  certificate's key; and, unless told to skip it, only if that certificate
  chains to a trusted certificate at the time-stamp's genTime, with the
  critical `timeStamping`-only extended key usage RFC 3161 requires.
- `EvidenceRecord.Verify` accepts a record only if every time-stamp in it
  verifies, the first covers the data, each later one covers the one before
  (or, at the start of a chain, the data and every earlier chain), each was
  made while the certificate of the one before was still valid and before
  its algorithms weakened (SHA-1 and RSA under 2048 bits: before 2014;
  classical signatures: before `ClassicalUntil`, if set), and the latest is
  valid now and uses no weak algorithm.
- Tokens and records are read as DER only: one signature has one encoding,
  so the hash of a token, which renewals cover, is unique.
- The command line writes nothing it has not verified against the TSAs you
  trust, unless told `-no-trust`.
- The TSA signs only what it was asked to (the request's imprint, under its
  own policy), with ML-DSA-65 or ML-DSA-87, and refuses SHA-1 imprints.

Everything cryptographic is Go's standard library (`crypto/mldsa`,
`crypto/x509`, `crypto/sha256`, `crypto/sha512`, `crypto/sha3`). pqtsa's own
code is the ASN.1, CMS and RFC 4998 handling around it, which is where the
review effort goes.

What it does not promise: revocation checking (CRL, OCSP), and anything
about a TSA's operation (its clock, its key custody). See "Limits" in the
README.

## Review log

pqtsa has had no outside audit. These are our own passes.

### December 2026: before v0.1.0

- Interoperability with BouncyCastle 1.87, both ways, in CI: BouncyCastle
  verifies pqtsa's ML-DSA-65 and ML-DSA-87 tokens (SHA-256, SHA-512 and
  SHA3-512 imprints) and evidence records over batches of 1 to 9 documents
  after time-stamp and hash-tree renewal; pqtsa verifies BouncyCastle's
  tokens and records, renewals included, and re-encodes them byte for byte.
  OpenSSL RSA time-stamps are tested as input to renewal.
- Every single-byte change to a token either fails verification or leaves
  the verified TSTInfo and signer unchanged (only the unsigned certificate
  list can change that way); a test checks this byte by byte.
- RFC 4998 leaves the hashing of one-element hash lists, and the order of
  concatenation in hash-tree renewal, open to reading. pqtsa reads them as
  BouncyCastle does, and writes trees whose every list reads the same either
  way. A record that follows the RFC's text literally where it differs from
  BouncyCastle (hashing a one-element list) would not verify.
- Two internal reviews, one of the server and command line, one of
  verification and parsing. Fixed from them:
  - an evidence record accepted an early weak time-stamp (RSA-1024 with
    SHA-1) however late it was renewed, so a forged back-dated token could
    be laundered by renewing it today; renewals of weak time-stamps now
    count only before 2014, and `ClassicalUntil` / `-classical-until` does
    the same for RSA and ECDSA when the time comes;
  - an ML-DSA signature over a SHA-1 message digest was reported as strong;
  - tokens with bytes the signature does not cover (junk after the
    SignedData, extra SEQUENCE elements, a primitive signed-attributes tag),
    non-DER genTime, and an accuracy that overflowed were accepted;
  - `renew` without `-trust` wrote whatever answered, checked only the first
    of several new time-stamps, and let one bad record stop a batch; `stamp`,
    `seal` and `renew` now verify everything before writing anything, and
    need `-trust` or an explicit `-no-trust`;
  - files are written atomically and never clobbered unasked; error output is
    stripped of control characters; refusal logging is rate-limited, and
    connections and timeouts are capped.
