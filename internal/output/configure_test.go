package output

import (
	"bufio"
	"bytes"
	"testing"
	"time"
)

// TestConfigureMatchesSetters covers #520: Configure sets the same result
// options as the setters it replaces, so a CSV file written either way is
// the same byte for byte, and a later Configure replaces every option.
func TestConfigureMatchesSetters(t *testing.T) {
	at := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	first := map[string]string{"www.example.com": "2026-01-01T00:00:00Z"}
	write := func(setup func(w *Writer)) string {
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		w := NewFile(bw, false, FormatCSV)
		setup(w)
		res := found("www.example.com", nil)
		res.Sources, res.Target, res.Takeover = []string{"wordlist"}, "example.com", "dangling"
		w.Emit(res)
		if err := w.Finish(); err != nil {
			t.Fatal(err)
		}
		_ = bw.Flush()
		return buf.String()
	}
	bySetters := write(func(w *Writer) {
		w.SetPlain(true)
		w.SetShowRecords(true)
		w.SetDiff(true)
		w.SetTakeoverColumn(true)
		w.SetSourcesColumn(true)
		w.SetTargetColumn(true)
		w.SetSeed(7)
		w.SetSeen(at, first)
	})
	opts := ResultOptions{Plain: true, ShowRecords: true, Diff: true, TakeoverColumn: true, SourcesColumn: true, TargetColumn: true, Seed: 7, SeenAt: at, FirstSeen: first}
	if got := write(func(w *Writer) { w.Configure(opts) }); got != bySetters {
		t.Errorf("Configure wrote\n%s\nthe setters wrote\n%s", got, bySetters)
	}
	plain := write(func(*Writer) {})
	if got := write(func(w *Writer) { w.Configure(opts); w.Configure(ResultOptions{}) }); got != plain {
		t.Errorf("a second Configure did not replace the first:\n%s\nwant\n%s", got, plain)
	}
}
