package output

import (
	"bytes"
	"strings"
	"testing"
)

// TestEscapeControl checks that control characters are shown as \xNN and
// that a text diagnostic prints them that way, newlines and tabs kept.
func TestEscapeControl(t *testing.T) {
	if got := EscapeControl("a\x1b[2Jb\tc\nd\x7f\u009be"); got != `a\x1b[2Jb`+"\tc\nd"+`\x7f\x9be` {
		t.Errorf("EscapeControl = %q", got)
	}
	if got := EscapeControl("plain"); got != "plain" {
		t.Errorf("plain text changed: %q", got)
	}
	var errOut bytes.Buffer
	w := New(nil, false, FormatText)
	w.SetStderr(&errOut)
	w.Error("server said %s", "\x1b[2Jgone")
	if strings.ContainsRune(errOut.String(), 0x1b) || !strings.Contains(errOut.String(), `\x1b[2Jgone`) {
		t.Errorf("stderr %q: want the escape shown, not sent", errOut.String())
	}
}
