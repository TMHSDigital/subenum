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

// TestConfigFlagLastWinsAndNeedsAFile covers #557: of two -config flags the
// last names the file, as with any flag, and an empty one is an error
// rather than reading no defaults at all.
func TestConfigFlagLastWinsAndNeedsAFile(t *testing.T) {
	first := writeFile(t, "first.json", `{"rate": 11}`)
	last := writeFile(t, "last.json", `{"rate": 22}`)
	code, out := runCLIMerged(t, "-config", first, "--config="+last, "-print-config")
	if code != exitOK || !strings.Contains(out, "# config file: "+last) || !strings.Contains(out, `rate           = "22"`) {
		t.Errorf("two -config flags: exit %d, want the last file\n%s", code, out)
	}
	for _, args := range [][]string{{"-config="}, {"-config", ""}} {
		if code, out := runCLIMerged(t, append(args, "-simulate", "example.com")...); code != exitUsage || !strings.Contains(out, "-config needs a file") {
			t.Errorf("%q: exit %d, want a usage error\n%s", args, code, out)
		}
	}
}

// TestConfigEnvNeedsAFile covers #583: a file SUBENUM_CONFIG names must
// exist, as one -config names must; a typo is a usage error, not a scan on
// built-in defaults. -print-config still runs and warns.
func TestConfigEnvNeedsAFile(t *testing.T) {
	missing := writeFile(t, "present.json", `{}`) + ".typo"
	t.Setenv(configEnv, missing)
	if code, out := runCLIMerged(t, "-simulate", "example.com"); code != exitUsage || !strings.Contains(out, ".typo") {
		t.Errorf("missing SUBENUM_CONFIG file: exit %d, want a usage error naming it\n%s", code, out)
	}
	if code, out := runCLIMerged(t, "-print-config"); code != exitOK || !strings.Contains(out, ".typo") {
		t.Errorf("-print-config with a missing SUBENUM_CONFIG file: exit %d, want a warning\n%s", code, out)
	}
}
