package cli

import (
	"strings"
	"testing"
)

// TestConfigFlag covers #531: -config names the defaults file for one run,
// in place of $SUBENUM_CONFIG; -print-config names it and its values; a
// file -config names must exist; and a -config after "--" is a name.
func TestConfigFlag(t *testing.T) {
	cfg := writeFile(t, "engagement.json", `{"rate": 37, "type": ["A", "MX"]}`)
	for _, args := range [][]string{{"-config", cfg}, {"--config=" + cfg}} {
		code, out := runCLIMerged(t, append(args, "-print-config")...)
		if code != exitOK || !strings.Contains(out, "# config file: "+cfg) || !strings.Contains(out, `rate           = "37"`) || !strings.Contains(out, "(config)") {
			t.Errorf("%v: exit %d\n%s", args, code, out)
		}
	}
	// The command line still wins over the file.
	if _, out := runCLIMerged(t, "-config", cfg, "-rate", "5", "-print-config"); !strings.Contains(out, `rate           = "5"`) {
		t.Errorf("-rate on the command line did not win:\n%s", out)
	}
	if code, out := runCLIMerged(t, "-config", cfg+".missing", "-simulate", "example.com"); code != exitUsage || !strings.Contains(out, ".missing") {
		t.Errorf("missing -config file: exit %d\n%s", code, out)
	}
	if path, ok := configArg([]string{"-simulate", "--", "-config", "x"}); ok {
		t.Errorf("a -config after -- was read as the flag: %q", path)
	}
}
