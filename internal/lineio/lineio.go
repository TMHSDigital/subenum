// Package lineio reads lines of untrusted input with a length limit, for
// the MCP server's messages and the Wayback Machine's answer (#521), and
// decodes UTF-16 text files, as Windows PowerShell 5.1 writes them (#586).
package lineio

import (
	"bufio"
	"errors"
)

// ReadLine reads the next line from br, its newline included. A line longer
// than limit bytes, not counting the newline, is read to its end and dropped:
// it comes back as nil with tooLong set, so one over-long line does not end
// the input (#241, #259). A last line without a newline comes back with
// io.EOF, as does an empty read at the end.
func ReadLine(br *bufio.Reader, limit int) (line []byte, tooLong bool, err error) {
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(chunk) > limit+1 { // +1: the newline
				line, tooLong = nil, true
			} else {
				line = append(line, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil && len(line) > limit {
			// A last line has no newline for the +1 to allow for.
			line, tooLong = nil, true
		}
		return line, tooLong, err
	}
}
