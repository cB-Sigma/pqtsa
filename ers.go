package pqtsa

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"
)

// EvidenceRecord is an RFC 4998 evidence record: proof that one data object
// existed at a time, kept valid for as long as it is renewed.
//
// Chains[0][0], the initial archive time-stamp, covers the object's digest.
// Each later time-stamp in a chain covers the one before it (time-stamp
// renewal: before a TSA certificate expires or its signature algorithm
// weakens). Each later chain starts with a time-stamp over the object's
// digest under a new hash together with all earlier chains (hash-tree
// renewal: before the hash weakens).
type EvidenceRecord struct {
	Chains [][]*ArchiveTimeStamp

	cryptoInfos    []byte // kept as read; pqtsa does not use them
	encryptionInfo []byte
}

// ArchiveTimeStamp is one time-stamp of an evidence record, with the part of
// a Merkle tree that links what it covers to the digest it time-stamps.
type ArchiveTimeStamp struct {
	// Hash is the hash of the tree and of the time-stamped digest.
	Hash crypto.Hash
	// Tree is the reduced hash tree: Tree[0] holds the covered digest and
	// its sibling, each later list the sibling one level up. Nil when the
	// time-stamp covers a single digest directly.
	Tree [][][]byte
	// Token is the RFC 3161 time-stamp token (a DER CMS ContentInfo).
	Token []byte

	raw []byte // the encoding as read: renewals hash these exact bytes
}

func (a *ArchiveTimeStamp) marshal() []byte {
	if a.raw != nil {
		return a.raw
	}
	parts := [][]byte{tlv(tagContext0, mustMarshal(hashAlgorithm(a.Hash))[2:])}
	if a.Tree != nil {
		var lists [][]byte
		for _, l := range a.Tree {
			var hs [][]byte
			for _, h := range l {
				hs = append(hs, tlv(tagOctetString, h))
			}
			lists = append(lists, tlv(tagSequence, hs...))
		}
		parts = append(parts, tlv(tagContext2, lists...))
	}
	parts = append(parts, a.Token)
	a.raw = tlv(tagSequence, parts...)
	return a.raw
}

func marshalChains(chains [][]*ArchiveTimeStamp) []byte {
	var cs [][]byte
	for _, chain := range chains {
		var as [][]byte
		for _, a := range chain {
			as = append(as, a.marshal())
		}
		cs = append(cs, tlv(tagSequence, as...))
	}
	return tlv(tagSequence, cs...)
}

// Marshal returns the DER encoding of the evidence record.
func (er *EvidenceRecord) Marshal() []byte {
	var algs [][]byte
	for _, chain := range er.Chains {
		for _, a := range chain {
			if alg := mustMarshal(hashAlgorithm(a.Hash)); !slices.ContainsFunc(algs, func(b []byte) bool { return bytes.Equal(b, alg) }) {
				algs = append(algs, alg)
			}
		}
	}
	parts := [][]byte{mustMarshal(1), tlv(tagSequence, algs...)}
	if er.cryptoInfos != nil {
		parts = append(parts, er.cryptoInfos)
	}
	if er.encryptionInfo != nil {
		parts = append(parts, er.encryptionInfo)
	}
	parts = append(parts, marshalChains(er.Chains))
	return tlv(tagSequence, parts...)
}

// ParseEvidenceRecord decodes a DER RFC 4998 EvidenceRecord.
func ParseEvidenceRecord(der []byte) (*EvidenceRecord, error) {
	bad := func(what string) (*EvidenceRecord, error) {
		return nil, fmt.Errorf("evidence record: bad %s", what)
	}
	outer := derReader{der}
	body, _, err := outer.expect(tagSequence)
	if err != nil || !outer.empty() {
		return bad("encoding")
	}
	r := derReader{body}
	if _, v, err := r.expect(tagInteger); err != nil || !bytes.Equal(v, []byte{2, 1, 1}) {
		return bad("version")
	}
	if _, _, err := r.expect(tagSequence); err != nil {
		return bad("digestAlgorithms")
	}
	er := &EvidenceRecord{}
	if r.peek() == tagContext0 {
		_, _, er.cryptoInfos, _ = r.next()
	}
	if r.peek() == tagContext1 {
		_, _, er.encryptionInfo, _ = r.next()
	}
	seq, _, err := r.expect(tagSequence)
	if err != nil || !r.empty() {
		return bad("archiveTimeStampSequence")
	}
	sr := derReader{seq}
	for !sr.empty() {
		cb, _, err := sr.expect(tagSequence)
		if err != nil {
			return bad("archiveTimeStampChain")
		}
		var chain []*ArchiveTimeStamp
		cr := derReader{cb}
		for !cr.empty() {
			_, _, full, err := cr.next()
			if err != nil {
				return bad("archiveTimeStamp")
			}
			a, err := parseArchiveTimeStamp(full)
			if err != nil {
				return nil, err
			}
			chain = append(chain, a)
		}
		if len(chain) == 0 {
			return bad("archiveTimeStampChain: empty")
		}
		er.Chains = append(er.Chains, chain)
	}
	if len(er.Chains) == 0 {
		return bad("archiveTimeStampSequence: empty")
	}
	return er, nil
}

func parseArchiveTimeStamp(der []byte) (*ArchiveTimeStamp, error) {
	bad := func(what string) (*ArchiveTimeStamp, error) {
		return nil, fmt.Errorf("archive time-stamp: bad %s", what)
	}
	outer := derReader{der}
	body, _, err := outer.expect(tagSequence)
	if err != nil || !outer.empty() {
		return bad("encoding")
	}
	a := &ArchiveTimeStamp{raw: der}
	r := derReader{body}
	explicit := false
	if r.peek() == tagContext0 {
		c, _, _ := r.expect(tagContext0)
		var ai pkix.AlgorithmIdentifier
		if unmarshalAll(tlv(tagSequence, c), &ai, "digestAlgorithm") != nil {
			return bad("digestAlgorithm")
		}
		if a.Hash, err = hashFromAlgorithm(ai); err != nil {
			return nil, fmt.Errorf("archive time-stamp: %w", err)
		}
		explicit = true
	}
	if r.peek() == tagContext1 {
		r.next() // attributes: allowed, not interpreted
	}
	if r.peek() == tagContext2 {
		c, _, _ := r.expect(tagContext2)
		lr := derReader{c}
		for !lr.empty() {
			lc, _, err := lr.expect(tagSequence)
			if err != nil {
				return bad("reducedHashtree")
			}
			var list [][]byte
			hr := derReader{lc}
			for !hr.empty() {
				h, _, err := hr.expect(tagOctetString)
				if err != nil {
					return bad("reducedHashtree")
				}
				list = append(list, h)
			}
			if len(list) == 0 {
				return bad("reducedHashtree: empty list")
			}
			a.Tree = append(a.Tree, list)
		}
		if len(a.Tree) == 0 {
			return bad("reducedHashtree: empty")
		}
	}
	_, a.Token, err = r.expect(tagSequence)
	if err != nil || !r.empty() {
		return bad("timeStamp")
	}
	t, err := parseToken(a.Token)
	if err != nil {
		return nil, err
	}
	if !explicit {
		a.Hash = t.info.Hash
	}
	for _, l := range a.Tree {
		for _, h := range l {
			if len(h) != a.Hash.Size() {
				return bad("reducedHashtree: digest length")
			}
		}
	}
	return a, nil
}

// branch hashes two nodes in ascending binary order (RFC 4998 section 4.2).
func branch(h crypto.Hash, a, b []byte) []byte {
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	return digest(h, a, b)
}

// nodeHash reduces one list of a reduced hash tree to a node. A list of one
// digest is that digest; a longer list is hashed sorted and concatenated.
// This is how BouncyCastle reads RFC 4998; the trees pqtsa writes put two
// digests in the first list and one in each later list, which every reading
// of RFC 4998 hashes alike.
func nodeHash(h crypto.Hash, list [][]byte) []byte {
	if len(list) == 1 {
		return list[0]
	}
	s := slices.Clone(list)
	slices.SortFunc(s, bytes.Compare)
	return digest(h, s...)
}

// root returns the digest the archive time-stamp should time-stamp if it
// covers d, or nil if it does not cover d.
func (a *ArchiveTimeStamp) root(d []byte) []byte {
	if a.Tree == nil {
		return d
	}
	if !slices.ContainsFunc(a.Tree[0], func(x []byte) bool { return bytes.Equal(x, d) }) {
		return nil
	}
	n := nodeHash(a.Hash, a.Tree[0])
	for _, l := range a.Tree[1:] {
		n = branch(a.Hash, n, nodeHash(a.Hash, l))
	}
	return n
}

// buildTree makes a binary Merkle tree over the leaves and returns its root
// and, for each leaf, its reduced hash tree (nil for a lone leaf).
func buildTree(h crypto.Hash, leaves [][]byte) ([]byte, [][][][]byte) {
	type node struct {
		hash   []byte
		leaves []int
	}
	level := make([]node, len(leaves))
	for i, l := range leaves {
		level[i] = node{l, []int{i}}
	}
	sibs := make([][][]byte, len(leaves))
	for len(level) > 1 {
		var next []node
		for i := 0; i+1 < len(level); i += 2 {
			a, b := level[i], level[i+1]
			for _, l := range a.leaves {
				sibs[l] = append(sibs[l], b.hash)
			}
			for _, l := range b.leaves {
				sibs[l] = append(sibs[l], a.hash)
			}
			next = append(next, node{branch(h, a.hash, b.hash), slices.Concat(a.leaves, b.leaves)})
		}
		if len(level)%2 == 1 {
			next = append(next, level[len(level)-1]) // the odd one moves up as it is
		}
		level = next
	}
	paths := make([][][][]byte, len(leaves))
	for i, l := range leaves {
		if len(sibs[i]) == 0 {
			continue
		}
		first := [][]byte{l, sibs[i][0]}
		slices.SortFunc(first, bytes.Compare)
		p := [][][]byte{first}
		for _, s := range sibs[i][1:] {
			p = append(p, [][]byte{s})
		}
		paths[i] = p
	}
	return level[0].hash, paths
}

// stampTree time-stamps the root of a tree over leaves and returns one
// archive time-stamp per leaf.
func stampTree(ctx context.Context, ts Timestamper, h crypto.Hash, leaves [][]byte) ([]*ArchiveTimeStamp, error) {
	if ts == nil {
		return nil, errNoTimestamper
	}
	if len(leaves) == 0 {
		return nil, errors.New("pqtsa: nothing to time-stamp")
	}
	root, paths := buildTree(h, leaves)
	tok, err := ts.Timestamp(ctx, h, root)
	if err != nil {
		return nil, err
	}
	t, err := parseToken(tok)
	if err != nil {
		return nil, err
	}
	if !t.info.Covers(h, root) {
		return nil, errors.New("pqtsa: the TSA time-stamped another digest")
	}
	out := make([]*ArchiveTimeStamp, len(leaves))
	for i := range leaves {
		out[i] = &ArchiveTimeStamp{Hash: h, Tree: paths[i], Token: tok}
	}
	return out, nil
}

// Seal makes one evidence record per digest (each made with h) under a
// single time-stamp over all of them.
func Seal(ctx context.Context, ts Timestamper, h crypto.Hash, digests [][]byte) ([]*EvidenceRecord, error) {
	for _, d := range digests {
		if len(d) != h.Size() {
			return nil, fmt.Errorf("pqtsa: %v digest of %d bytes", h, len(d))
		}
	}
	ats, err := stampTree(ctx, ts, h, digests)
	if err != nil {
		return nil, err
	}
	ers := make([]*EvidenceRecord, len(ats))
	for i, a := range ats {
		ers[i] = &EvidenceRecord{Chains: [][]*ArchiveTimeStamp{{a}}}
	}
	return ers, nil
}

// FromToken turns an existing RFC 3161 time-stamp token over a data object
// into an evidence record with that token as its initial time-stamp, ready
// to be renewed. Any TSA's token will do, classical ones included.
func FromToken(tok []byte) (*EvidenceRecord, error) {
	t, err := parseToken(tok)
	if err != nil {
		return nil, err
	}
	return &EvidenceRecord{Chains: [][]*ArchiveTimeStamp{{{Hash: t.info.Hash, Token: tok}}}}, nil
}

func (er *EvidenceRecord) last() *ArchiveTimeStamp {
	if len(er.Chains) == 0 || len(er.Chains[len(er.Chains)-1]) == 0 {
		return nil
	}
	c := er.Chains[len(er.Chains)-1]
	return c[len(c)-1]
}

// RenewTimestamps adds a time-stamp renewal to each record: a new time-stamp
// over the latest one. Records are batched, one new time-stamp per hash in
// use. Do this before the latest TSA certificate expires or its signature
// algorithm weakens. The hash cannot change here; see RenewHashTree.
func RenewTimestamps(ctx context.Context, ts Timestamper, ers []*EvidenceRecord) error {
	byHash := map[crypto.Hash][]*EvidenceRecord{}
	var order []crypto.Hash
	for _, er := range ers {
		if er.last() == nil {
			return errors.New("pqtsa: evidence record has an empty chain")
		}
		h := er.last().Hash
		if weakHash(h) {
			return fmt.Errorf("pqtsa: a record uses %v, which is no longer safe: renew its hash tree instead", h)
		}
		if _, ok := byHash[h]; !ok {
			order = append(order, h)
		}
		byHash[h] = append(byHash[h], er)
	}
	for _, h := range order {
		group := byHash[h]
		leaves := make([][]byte, len(group))
		for i, er := range group {
			leaves[i] = digest(h, er.last().Token)
		}
		ats, err := stampTree(ctx, ts, h, leaves)
		if err != nil {
			return err
		}
		for i, er := range group {
			c := len(er.Chains) - 1
			er.Chains[c] = append(er.Chains[c], ats[i])
		}
	}
	return nil
}

// HashTreeRenewal is one record to renew under a new hash, with the digest
// of its data object made with that hash.
type HashTreeRenewal struct {
	Record *EvidenceRecord
	Digest []byte
}

// RenewHashTree starts a new chain in each record, under the hash h: a
// time-stamp over each object's digest together with its record so far.
// Do this before the record's current hash weakens. It needs the data.
func RenewHashTree(ctx context.Context, ts Timestamper, h crypto.Hash, items []HashTreeRenewal) error {
	leaves := make([][]byte, len(items))
	for i, it := range items {
		if len(it.Digest) != h.Size() {
			return fmt.Errorf("pqtsa: %v digest of %d bytes", h, len(it.Digest))
		}
		leaves[i] = digest(h, it.Digest, digest(h, marshalChains(it.Record.Chains)))
	}
	ats, err := stampTree(ctx, ts, h, leaves)
	if err != nil {
		return err
	}
	for i, it := range items {
		it.Record.Chains = append(it.Record.Chains, []*ArchiveTimeStamp{ats[i]})
	}
	return nil
}

// Step is one verified time-stamp of an evidence record.
type Step struct {
	Chain, Index int
	Hash         crypto.Hash // the hash of this step's tree
	*Verified
}

// RecordOptions configure evidence record verification.
type RecordOptions struct {
	VerifyOptions
	// Now is when the record must still be valid. Zero means time.Now().
	Now time.Time
	// ClassicalUntil, if set, is when classical signatures (RSA, ECDSA,
	// Ed25519) stop being trusted: a classical time-stamp counts only if a
	// later time-stamp covered it before then. Set it once a quantum
	// computer, or a weakness, makes them forgeable. Zero trusts them as
	// long as their certificates are valid.
	ClassicalUntil time.Time
}

// WeakSince is when the algorithms pqtsa calls weak (SHA-1, RSA below 2048
// bits) stopped being acceptable for signatures: NIST SP 800-131A disallowed
// both from 2014. A weak time-stamp in a record counts only if a later
// time-stamp covered it before then.
var WeakSince = time.Date(2014, 1, 1, 0, 0, 0, 0, time.UTC)

// Verify checks that the record proves its data object existed at the time
// of its initial time-stamp (RFC 4998 section 5.3). digestOf returns the data
// object's digest under a given hash; it is called once per hash in use.
//
// Every time-stamp is verified, each must cover the one before (or, at the
// start of a chain, the object and all earlier chains), each TSA certificate
// must still have been valid when the next time-stamp was made, and the last
// must be valid now and use no weak algorithm. Revocation is not checked.
func (er *EvidenceRecord) Verify(digestOf func(crypto.Hash) ([]byte, error), opts RecordOptions) ([]Step, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if len(er.Chains) == 0 || slices.ContainsFunc(er.Chains, func(c []*ArchiveTimeStamp) bool { return len(c) == 0 }) {
		return nil, errors.New("evidence record has an empty chain")
	}
	var steps []Step
	var prev *Verified
	var prevWeak bool
	for c, chain := range er.Chains {
		var covered []byte
		for j, a := range chain {
			where := fmt.Sprintf("chain %d, time-stamp %d", c+1, j+1)
			if a.Hash != chain[0].Hash {
				return steps, fmt.Errorf("%s: hash changes within a chain", where)
			}
			if j == 0 {
				d, err := digestOf(a.Hash)
				if err != nil {
					return steps, err
				}
				covered = d
				if c > 0 {
					covered = digest(a.Hash, d, digest(a.Hash, marshalChains(er.Chains[:c])))
				}
			} else {
				covered = digest(a.Hash, chain[j-1].Token)
			}
			v, err := VerifyToken(a.Token, opts.VerifyOptions)
			if err != nil {
				return steps, fmt.Errorf("%s: %w", where, err)
			}
			root := a.root(covered)
			if root == nil || !v.Covers(a.Hash, root) {
				if j == 0 && c == 0 {
					return steps, fmt.Errorf("%s: does not cover this data", where)
				}
				if j == 0 {
					return steps, fmt.Errorf("%s: does not cover this data and the earlier chains", where)
				}
				return steps, fmt.Errorf("%s: does not cover the time-stamp before it", where)
			}
			if prev != nil {
				if v.GenTime.Before(prev.GenTime) {
					return steps, fmt.Errorf("%s: older than the time-stamp before it", where)
				}
				if !prev.ValidAt(v.GenTime) {
					return steps, fmt.Errorf("%s: made %s, after the previous TSA certificate had expired (%s): the renewal came too late",
						where, v.GenTime.Format(time.RFC3339), prev.Expires().Format(time.RFC3339))
				}
				// RFC 4998 section 5.3: each time-stamp's algorithms must
				// still have been safe when the next one covered it.
				if prevWeak && !v.GenTime.Before(WeakSince) {
					return steps, fmt.Errorf("%s: made %s, but the time-stamp before it uses an algorithm unsafe since %s: the renewal came too late",
						where, v.GenTime.Format(time.RFC3339), WeakSince.Format(time.DateOnly))
				}
				if !prev.PostQuantum && !opts.ClassicalUntil.IsZero() && !v.GenTime.Before(opts.ClassicalUntil) {
					return steps, fmt.Errorf("%s: made %s, but the time-stamp before it is classical (%s), trusted only until %s: the renewal came too late",
						where, v.GenTime.Format(time.RFC3339), prev.Algorithm, opts.ClassicalUntil.Format(time.RFC3339))
				}
			}
			steps = append(steps, Step{Chain: c, Index: j, Hash: a.Hash, Verified: v})
			prev, prevWeak = v, v.Weak || weakHash(a.Hash)
		}
	}
	last := steps[len(steps)-1]
	if !opts.SkipChain && !last.ValidAt(now) {
		return steps, fmt.Errorf("the latest time-stamp's TSA certificate is not valid now (it expired %s): the record was not renewed in time",
			last.Expires().Format(time.RFC3339))
	}
	if prevWeak {
		return steps, errors.New("the latest time-stamp uses an algorithm that is no longer safe")
	}
	if !last.PostQuantum && !opts.ClassicalUntil.IsZero() && !now.Before(opts.ClassicalUntil) {
		return steps, fmt.Errorf("the latest time-stamp is classical (%s), trusted only until %s", last.Algorithm, opts.ClassicalUntil.Format(time.RFC3339))
	}
	return steps, nil
}

// FileDigest returns a digestOf function for Verify that hashes a file.
func FileDigest(path string) func(crypto.Hash) ([]byte, error) {
	return func(h crypto.Hash) ([]byte, error) { return HashFile(h, path) }
}

// HashFile returns the digest of a file's contents.
func HashFile(h crypto.Hash, path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	w := h.New()
	if _, err := io.Copy(w, f); err != nil {
		return nil, err
	}
	return w.Sum(nil), nil
}
