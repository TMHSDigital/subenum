package diff

import (
	"bytes"
	"testing"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// TestCSVBaselineRoundTrip covers #479: values the CSV writer guards against
// formula injection read back as they were, so an unchanged TXT record is
// not reported changed against a CSV baseline, including one that starts
// with a quote itself.
func TestCSVBaselineRoundTrip(t *testing.T) {
	// A raw tab or carriage return never reaches a file: dns.EscapeTXT
	// escapes them, and Parse drops a value that holds one.
	values := []string{"=abc", "+1", "-x", "@home", "'quoted", "''=", "'=x", "'", "plain", "v=spf1 -all", `\009lead`}
	var out bytes.Buffer
	w := output.New(nil, false, output.FormatCSV)
	w.SetStdout(&out)
	for i, v := range values {
		w.Emit(output.Result{Result: scan.Result{
			Subdomain: string(rune('a'+i)) + ".example.com",
			Records:   []dns.Record{{Type: "TXT", Value: v}},
		}})
	}
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	b, err := Parse(out.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range values {
		name := string(rune('a'+i)) + ".example.com"
		if got := b.Records[name]; len(got) != 1 || got[0].Value != v {
			t.Errorf("%s: read back %q, wrote %q", name, got, v)
		}
	}
}

// TestParseDropsUnprintableRecords: a baseline record of an unknown type, or
// whose value holds control or format characters, is dropped, in every
// format; the name itself is kept.
func TestParseDropsUnprintableRecords(t *testing.T) {
	for format, data := range map[string]string{
		"json":  `[{"subdomain":"a.example.com","records":[{"type":"TXT","value":"ok"},{"type":"TXT","value":"x\u001b[2Jy"},{"type":"BOGUS","value":"v"},{"type":"TXT","value":"r\u202etl"}]}]`,
		"jsonl": `{"subdomain":"a.example.com","records":[{"type":"TXT","value":"ok"},{"type":"TXT","value":"x\u001b[2Jy"},{"type":"BOGUS","value":"v"},{"type":"TXT","value":"r\u202etl"}]}`,
		"csv":   "subdomain,type,value\na.example.com,TXT,ok\na.example.com,TXT,\"x\x1b[2Jy\"\na.example.com,BOGUS,v\na.example.com,TXT,\"line\nbreak\"\n",
	} {
		b, err := Parse([]byte(data))
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if _, ok := b.Names["a.example.com"]; !ok {
			t.Errorf("%s: name dropped", format)
		}
		if got := b.Records["a.example.com"]; len(got) != 1 || got[0].Value != "ok" {
			t.Errorf("%s: records %q, want only the printable TXT", format, got)
		}
	}
}

// TestParseNamesStartLikeHostNames checks that names which cannot be host
// names (starting with =, +, @ or -) are not read from a baseline, and that
// a name cell the CSV writer guarded reads back as written.
func TestParseNamesStartLikeHostNames(t *testing.T) {
	b, err := Parse([]byte("subdomain,type,value\n=1+1,A,192.0.2.1\n+a.example.com,A,192.0.2.1\n@b.example.com,A,\n-c.example.com,A,\n_srv._tcp.example.com,SRV,x\nwww.example.com,A,192.0.2.2\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Names) != 2 {
		t.Errorf("names %v, want www and _srv._tcp only", b.Names)
	}
	var out bytes.Buffer
	w := output.New(nil, false, output.FormatCSV)
	w.SetStdout(&out)
	w.Emit(output.Result{Result: scan.Result{Subdomain: "www.example.com"}})
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	if b, err := Parse(out.Bytes()); err != nil || len(b.Names) != 1 {
		t.Errorf("round trip: %v, %v", b.Names, err)
	}
}
