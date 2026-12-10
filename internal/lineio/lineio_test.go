package lineio

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
)

// TestReadLine covers #521: a line of exactly limit bytes is kept, one byte
// more drops it without ending the input, and a last line without a
// newline comes back with io.EOF, over-long or not. The reader's buffer is
// smaller than the lines, so a line spans several reads.
func TestReadLine(t *testing.T) {
	const limit = 40
	ok := strings.Repeat("a", limit)
	long := strings.Repeat("b", limit+1)
	br := bufio.NewReaderSize(strings.NewReader(ok+"\n"+long+"\nshort\n"+long), 16)
	type read struct {
		line    string
		tooLong bool
		eof     bool
	}
	want := []read{{ok + "\n", false, false}, {"", true, false}, {"short\n", false, false}, {"", true, true}}
	for i, w := range want {
		line, tooLong, err := ReadLine(br, limit)
		if string(line) != w.line || tooLong != w.tooLong || errors.Is(err, io.EOF) != w.eof || (err != nil && !errors.Is(err, io.EOF)) {
			t.Errorf("read %d: %q, tooLong %v, err %v; want %+v", i, line, tooLong, err, w)
		}
	}
	line, tooLong, err := ReadLine(bufio.NewReader(strings.NewReader("last")), limit)
	if string(line) != "last" || tooLong || !errors.Is(err, io.EOF) {
		t.Errorf("last line: %q, %v, %v", line, tooLong, err)
	}
	if line, _, err := ReadLine(bufio.NewReader(strings.NewReader("")), limit); line != nil || !errors.Is(err, io.EOF) {
		t.Errorf("empty input: %q, %v", line, err)
	}
}
