package lineio

import (
	"bytes"
	"io"
	"testing"
	"testing/iotest"
	"unicode/utf16"
)

// encodeUTF16 returns s as UTF-16 with a byte order mark, as Windows
// PowerShell 5.1's > writes it (little-endian).
func encodeUTF16(s string, bigEndian bool) []byte {
	units := append([]uint16{0xFEFF}, utf16.Encode([]rune(s))...)
	out := make([]byte, 0, len(units)*2)
	for _, u := range units {
		if bigEndian {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	return out
}

// TestDecodeUTF16 covers #586: text that starts with a UTF-16 byte order
// mark comes back as UTF-8 without it, whole or read a byte at a time (so a
// surrogate pair spans reads), and other text comes back unchanged.
func TestDecodeUTF16(t *testing.T) {
	const text = "www.example.com\r\nmail.example.com\r\n\U0001F600 x\n"
	for _, bigEndian := range []bool{false, true} {
		data := encodeUTF16(text, bigEndian)
		if got := string(DecodeBytes(data)); got != text {
			t.Errorf("DecodeBytes (big-endian %v) = %q", bigEndian, got)
		}
		got, err := io.ReadAll(DecodeReader(iotest.OneByteReader(bytes.NewReader(data))))
		if err != nil || string(got) != text {
			t.Errorf("DecodeReader (big-endian %v) = %q, %v", bigEndian, got, err)
		}
	}
	for _, plain := range []string{"", "w", "www\nmail\n", "\xef\xbb\xbfwww\n"} {
		if got := string(DecodeBytes([]byte(plain))); got != plain {
			t.Errorf("DecodeBytes(%q) = %q", plain, got)
		}
		got, err := io.ReadAll(DecodeReader(bytes.NewReader([]byte(plain))))
		if err != nil || string(got) != plain {
			t.Errorf("DecodeReader(%q) = %q, %v", plain, got, err)
		}
	}
	// A cut-off last unit becomes U+FFFD rather than vanishing.
	if got := string(DecodeBytes([]byte{0xFF, 0xFE, 'a', 0, 'b'})); got != "a�" {
		t.Errorf("odd trailing byte: %q", got)
	}
}
