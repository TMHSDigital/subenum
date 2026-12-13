// Package dnssecwire holds the DNSSEC denial-of-existence wire formats the
// scanner (internal/dns) and the lab server (internal/dnsserver,
// internal/labzone) share (#521): the NSEC and NSEC3 type numbers, the
// canonical name order, uncompressed names, and NSEC3 parameters and
// hashing. It imports only dnsmessage and the standard library, so every
// side can use it without an import cycle.
package dnssecwire

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // NSEC3 defines SHA-1 as its only hash (RFC 5155)
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// DNSSEC denial-of-existence record types; dnsmessage has no constants for
// them.
const (
	TypeNSEC  dnsmessage.Type = 47
	TypeNSEC3 dnsmessage.Type = 50
)

// CanonicalCompare orders two lowercase names (no trailing dot; "" is the
// root) as RFC 4034 section 6.1 does: label by label from the right, each
// label's octets compared in turn, and a name sorting before every name
// below it. The lab server signs its chain in this order and the walker
// checks it in the same order.
func CanonicalCompare(a, b string) int {
	la, lb := labels(a), labels(b)
	for i, j := len(la)-1, len(lb)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if c := strings.Compare(la[i], lb[j]); c != 0 {
			return c
		}
	}
	return len(la) - len(lb)
}

func labels(name string) []string {
	if name == "" {
		return nil
	}
	return strings.Split(name, ".")
}

// AppendName appends name in uncompressed wire format: each label after its
// length, then the root's zero byte. A trailing dot is optional; "" is the
// root.
func AppendName(b []byte, name string) ([]byte, error) {
	if name = strings.TrimSuffix(name, "."); name != "" {
		for label := range strings.SplitSeq(name, ".") {
			if label == "" || len(label) > 63 {
				return b, fmt.Errorf("bad name %q", name)
			}
			b = append(append(b, byte(len(label))), label...) //nolint:gosec // checked above: at most 63
		}
	}
	return append(b, 0), nil
}

// ReadName's errors, so callers can say which part of their record is bad.
var (
	ErrNoRoot     = errors.New("malformed name: no root label")
	ErrMalformed  = errors.New("malformed name")
	ErrDotInLabel = errors.New("a label of the name holds a dot")
)

// ReadName reads an uncompressed name at the start of data, such as an NSEC
// record's Next Domain Name, lowercased and without the trailing dot. A
// label may not hold a dot, so a name cannot be read as a different one.
func ReadName(data []byte) (string, error) {
	var parts []string
	for off, size := 0, 0; ; {
		if off >= len(data) {
			return "", ErrNoRoot
		}
		n := int(data[off])
		if n == 0 {
			break
		}
		size += n + 1
		if n > 63 || off+1+n > len(data) || size > 254 {
			return "", ErrMalformed
		}
		label := string(data[off+1 : off+1+n])
		if strings.Contains(label, ".") {
			return "", ErrDotInLabel
		}
		parts = append(parts, label)
		off += 1 + n
	}
	return lowerASCII(strings.Join(parts, ".")), nil
}

// lowerASCII lowercases ASCII letters only, as DNS names compare (RFC 4343).
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// NSEC3Params are the hashing parameters a zone's NSEC3 records carry
// (RFC 5155 section 3.1) (#477).
type NSEC3Params struct {
	Algorithm  uint8  // 1 is SHA-1, the only one defined
	OptOut     bool   // the record may span unsigned delegations
	Iterations uint16 // extra hash iterations; RFC 9276 recommends 0
	Salt       []byte // RFC 9276 recommends none
}

// Recommended are the parameters RFC 9276 recommends: SHA-1, no extra
// iterations, no salt. The lab server signs with them.
var Recommended = NSEC3Params{Algorithm: 1}

// String describes the parameters for a log line.
func (p NSEC3Params) String() string {
	s := fmt.Sprintf("%d extra iterations", p.Iterations)
	if len(p.Salt) == 0 {
		s += ", no salt"
	} else {
		s += fmt.Sprintf(", salt %x", p.Salt)
	}
	if p.OptOut {
		s += ", opt-out"
	}
	if p.Algorithm != 1 {
		s += fmt.Sprintf(", hash algorithm %d", p.Algorithm)
	}
	return s
}

// ParseNSEC3Params reads the parameters at the start of an NSEC3 record's
// data: algorithm, flags, iterations, and the salt after its length.
func ParseNSEC3Params(data []byte) (NSEC3Params, bool) {
	if len(data) < 5 || len(data) < 5+int(data[4]) {
		return NSEC3Params{}, false
	}
	return NSEC3Params{
		Algorithm:  data[0],
		OptOut:     data[1]&1 != 0,
		Iterations: binary.BigEndian.Uint16(data[2:4]),
		Salt:       append([]byte(nil), data[5:5+int(data[4])]...),
	}, true
}

// Append appends p in the wire form an NSEC3 record's data starts with.
// A salt longer than 255 bytes cannot be written and is cut there.
func (p NSEC3Params) Append(b []byte) []byte {
	var flags byte
	if p.OptOut {
		flags = 1
	}
	salt := p.Salt[:min(len(p.Salt), 255)]
	b = append(b, p.Algorithm, flags)
	b = binary.BigEndian.AppendUint16(b, p.Iterations)
	b = append(b, byte(len(salt))) //nolint:gosec // cut to 255 above
	return append(b, salt...)
}

// Hash is the NSEC3 hash of name with p's salt and iterations (RFC 5155
// section 5): the SHA-1 of the lowercase wire-format name and the salt,
// then of each result and the salt again, Iterations more times. A name
// that cannot be written in wire format hashes as the root.
func Hash(name string, p NSEC3Params) [sha1.Size]byte {
	wire, err := AppendName(nil, lowerASCII(name))
	if err != nil {
		wire = []byte{0}
	}
	h := sha1.Sum(append(wire, p.Salt...)) //nolint:gosec // NSEC3 defines no other hash
	for range p.Iterations {
		h = sha1.Sum(append(h[:], p.Salt...)) //nolint:gosec // as above
	}
	return h
}

// HashBlocks is the number of SHA-1 blocks Hash runs to hash name with p:
// one pass over the wire-format name and the salt, then one per iteration
// over the previous hash and the salt. It is what a hash costs, so a long
// salt makes every iteration dearer.
func HashBlocks(name string, p NSEC3Params) int {
	// SHA-1 pads a message with at least 9 bytes to a whole 64-byte block.
	blocks := func(n int) int { return (n + 9 + 63) / 64 }
	wire := len(strings.TrimSuffix(name, ".")) + 2 // the length bytes and the root
	if name == "" || name == "." {
		wire = 1
	}
	return blocks(wire+len(p.Salt)) + int(p.Iterations)*blocks(HashSize+len(p.Salt))
}

// HashSize is the length of an NSEC3 hash: SHA-1's, the only algorithm
// defined.
const HashSize = sha1.Size

// ParseNSEC3 reads an NSEC3 record's data: its parameters and the next
// hashed owner name. ok is false when the data is malformed or the hash is
// not HashSize bytes long.
func ParseNSEC3(data []byte) (p NSEC3Params, next [HashSize]byte, ok bool) {
	p, ok = ParseNSEC3Params(data)
	if !ok {
		return p, next, false
	}
	off := 5 + len(p.Salt)
	if off >= len(data) || int(data[off]) != HashSize || off+1+HashSize > len(data) {
		return p, next, false
	}
	copy(next[:], data[off+1:off+1+HashSize])
	return p, next, true
}

// base32Hex is how an NSEC3 owner name spells its hash: the first label,
// base32hex without padding (RFC 5155 section 3), in either case.
var base32Hex = base32.HexEncoding.WithPadding(base32.NoPadding)

// OwnerHash reads the hash an NSEC3 owner name's first label spells.
func OwnerHash(owner string) (h [HashSize]byte, ok bool) {
	label, _, _ := strings.Cut(owner, ".")
	b, err := base32Hex.DecodeString(strings.ToUpper(label))
	if err != nil || len(b) != HashSize {
		return h, false
	}
	copy(h[:], b)
	return h, true
}

// EqualParams reports whether p and q hash the same way: algorithm,
// iterations and salt (the opt-out flag does not change a hash).
func EqualParams(p, q NSEC3Params) bool {
	return p.Algorithm == q.Algorithm && p.Iterations == q.Iterations && bytes.Equal(p.Salt, q.Salt)
}
