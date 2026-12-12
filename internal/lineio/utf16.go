package lineio

import (
	"bufio"
	"io"
	"unicode/utf16"
	"unicode/utf8"
)

// Windows PowerShell 5.1's > and Out-File write UTF-16 with a byte order
// mark. Read as bytes, such a file has a NUL after every ASCII character, so
// no line is a valid name and a -diff baseline reads as empty (#586). Text
// files are therefore decoded from UTF-16 when they start with its BOM.

// utf16Order returns whether data starts with a UTF-16 byte order mark, and
// if so whether it is big-endian.
func utf16Order(data []byte) (isUTF16, bigEndian bool) {
	switch {
	case len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE:
		return true, false
	case len(data) >= 2 && data[0] == 0xFE && data[1] == 0xFF:
		return true, true
	}
	return false, false
}

// DecodeBytes returns data as UTF-8: decoded, its BOM dropped, when it
// starts with a UTF-16 byte order mark, else unchanged.
func DecodeBytes(data []byte) []byte {
	isUTF16, bigEndian := utf16Order(data)
	if !isUTF16 {
		return data
	}
	var d utf16Decoder
	d.bigEndian = bigEndian
	return d.decode(nil, data[2:], true)
}

// DecodeReader returns a reader of r's text as UTF-8: decoded, its BOM
// dropped, when r starts with a UTF-16 byte order mark, else r's bytes
// unchanged. It reads ahead of r through a bufio.Reader.
func DecodeReader(r io.Reader) io.Reader {
	br := bufio.NewReader(r)
	head, _ := br.Peek(2)
	isUTF16, bigEndian := utf16Order(head)
	if !isUTF16 {
		return br
	}
	_, _ = br.Discard(2)
	return &utf16Reader{src: br, dec: utf16Decoder{bigEndian: bigEndian}}
}

// utf16Decoder turns UTF-16 bytes into UTF-8, carrying an odd byte or a
// high surrogate over to the next call.
type utf16Decoder struct {
	bigEndian bool
	carry     []byte // bytes of an incomplete unit or surrogate pair
}

// decode appends the UTF-8 of src, after any carried bytes, to dst. At the
// end of the input (final) an incomplete unit or pair becomes U+FFFD.
func (d *utf16Decoder) decode(dst, src []byte, final bool) []byte {
	b := append(append([]byte(nil), d.carry...), src...)
	d.carry = nil
	units := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		if d.bigEndian {
			units = append(units, uint16(b[i])<<8|uint16(b[i+1]))
		} else {
			units = append(units, uint16(b[i+1])<<8|uint16(b[i]))
		}
	}
	rest := b[len(units)*2:]
	if !final && len(units) > 0 && utf16.IsSurrogate(rune(units[len(units)-1])) && units[len(units)-1] < 0xDC00 {
		// A high surrogate whose pair is in the next read.
		rest = b[(len(units)-1)*2:]
		units = units[:len(units)-1]
	}
	for _, r := range utf16.Decode(units) {
		dst = utf8.AppendRune(dst, r)
	}
	if final {
		if len(rest) > 0 {
			dst = utf8.AppendRune(dst, utf8.RuneError)
		}
	} else {
		d.carry = append([]byte(nil), rest...)
	}
	return dst
}

// utf16Reader decodes a UTF-16 stream to UTF-8 as it is read.
type utf16Reader struct {
	src     io.Reader
	dec     utf16Decoder
	pending []byte
	buf     [4096]byte
	err     error
}

func (u *utf16Reader) Read(p []byte) (int, error) {
	for len(u.pending) == 0 {
		if u.err != nil {
			return 0, u.err
		}
		n, err := u.src.Read(u.buf[:])
		u.pending = u.dec.decode(u.pending[:0], u.buf[:n], err != nil)
		u.err = err
	}
	n := copy(p, u.pending)
	u.pending = u.pending[n:]
	return n, nil
}
