package pqtsa

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"reflect"
	"slices"
)

// DER identifier octets used when assembling structures by hand. Signed
// attributes, SET OF orderings and the exact bytes that get hashed are built
// here rather than with encoding/asn1, so that what is signed is exactly what
// is sent.
const (
	tagInteger     = 0x02
	tagOctetString = 0x04
	tagOID         = 0x06
	tagUTF8String  = 0x0c
	tagGenTime     = 0x18
	tagBoolean     = 0x01
	tagBitString   = 0x03
	tagSequence    = 0x30
	tagSet         = 0x31
	tagContext0    = 0xa0 // [0], constructed
	tagContext1    = 0xa1 // [1], constructed
	tagContext2    = 0xa2 // [2], constructed
)

// tlv returns one DER element: tag, length, and the contents concatenated.
func tlv(tag byte, contents ...[]byte) []byte {
	n := 0
	for _, c := range contents {
		n += len(c)
	}
	out := make([]byte, 0, n+6)
	out = append(out, tag)
	out = appendLength(out, n)
	for _, c := range contents {
		out = append(out, c...)
	}
	return out
}

func appendLength(b []byte, n int) []byte {
	if n < 0x80 {
		return append(b, byte(n))
	}
	var buf [8]byte
	i := len(buf)
	for ; n > 0; n >>= 8 {
		i--
		buf[i] = byte(n)
	}
	b = append(b, 0x80|byte(len(buf)-i))
	return append(b, buf[i:]...)
}

// sortedSetContents returns the elements of a DER SET OF in canonical order
// (ascending by encoding), concatenated, without the SET header.
func sortedSetContents(elems [][]byte) []byte {
	s := slices.Clone(elems)
	slices.SortFunc(s, bytes.Compare)
	return bytes.Join(s, nil)
}

func mustMarshal(v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic("pqtsa: " + err.Error())
	}
	return b
}

// unmarshalAll is asn1.Unmarshal that refuses trailing bytes, and anything
// that does not encode back to exactly the same bytes: encoding/asn1 skips
// unknown trailing elements of a SEQUENCE, and some non-DER forms.
func unmarshalAll(b []byte, v any, what string) error {
	rest, err := asn1.Unmarshal(b, v)
	if err != nil {
		return formatErr(what, err)
	}
	if len(rest) != 0 {
		return formatErr(what, errTrailing)
	}
	if again, err := asn1.Marshal(reflect.ValueOf(v).Elem().Interface()); err != nil || !bytes.Equal(again, b) {
		return formatErr(what, errDER)
	}
	return nil
}

// derReader walks a run of DER elements. Only low tag numbers (below 31) are
// supported, which is all the structures here use.
type derReader struct{ b []byte }

func (r *derReader) empty() bool { return len(r.b) == 0 }

// peek returns the identifier octet of the next element, or 0 at the end.
func (r *derReader) peek() byte {
	if len(r.b) == 0 {
		return 0
	}
	return r.b[0]
}

// next reads one element and returns its identifier octet, its contents and
// its whole encoding. Lengths must be in minimal (DER) form.
func (r *derReader) next() (tag byte, contents, full []byte, err error) {
	b := r.b
	if len(b) < 2 {
		return 0, nil, nil, errDER
	}
	tag = b[0]
	if tag&0x1f == 0x1f {
		return 0, nil, nil, errDER
	}
	n, hdr := int(b[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 4 || len(b) < 2+k || b[2] == 0 {
			return 0, nil, nil, errDER
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		if n < 0x80 {
			return 0, nil, nil, errDER
		}
		hdr += k
	}
	if n < 0 || len(b)-hdr < n {
		return 0, nil, nil, errDER
	}
	r.b = b[hdr+n:]
	return tag, b[hdr : hdr+n], b[:hdr+n], nil
}

// expect reads one element that must carry the given identifier octet.
func (r *derReader) expect(tag byte) (contents, full []byte, err error) {
	t, c, f, err := r.next()
	if err != nil {
		return nil, nil, err
	}
	if t != tag {
		return nil, nil, errDER
	}
	return c, f, nil
}

var errDER = errors.New("malformed DER")
