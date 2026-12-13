package cli

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/TMHSDigital/subenum/pkg/subenum"
)

// TestResultShapesMappingCoversEveryField keeps docs/output.md's "One result,
// three shapes" table complete (#597): every field of the results file
// (result.v1), of an MCP report's results[] and of the library's
// subenum.Result has a row naming it, in its own column, as has every
// outcome the -stats report and an MCP report count. A field added to one
// shape then fails here until the page says how it maps to the others.
func TestResultShapesMappingCoversEveryField(t *testing.T) {
	page, err := os.ReadFile("docs/output.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(strings.ReplaceAll(string(page), "\r\n", "\n"), "\n## One result, three shapes\n")
	if !ok {
		t.Fatal(`docs/output.md has no "One result, three shapes" section`)
	}
	section, _, _ = strings.Cut(section, "\n## ")

	// columns gathers the backticked names of each column of the section's
	// tables, first table then second.
	var tables [][]map[string]bool
	inTable := false
	code := regexp.MustCompile("`([^`]+)`")
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "|") {
			inTable = false
			continue
		}
		if strings.HasPrefix(line, "|---") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if !inTable {
			inTable = true
			tables = append(tables, make([]map[string]bool, len(cells)))
			for i := range cells {
				tables[len(tables)-1][i] = map[string]bool{}
			}
			continue // the header row
		}
		cols := tables[len(tables)-1]
		for i, cell := range cells {
			if i >= len(cols) {
				break
			}
			for _, m := range code.FindAllStringSubmatch(cell, -1) {
				for _, word := range strings.FieldsFunc(m[1], func(r rune) bool { return r == ' ' || r == ',' || r == '{' || r == '}' }) {
					cols[i][word] = true
				}
			}
		}
	}
	if len(tables) != 2 {
		t.Fatalf("want the results table and the outcomes table, found %d tables", len(tables))
	}
	need := func(table, col int, where, name string) {
		t.Helper()
		if !tables[table][col][name] {
			t.Errorf("%s field %q has no row in docs/output.md's shapes table", where, name)
		}
	}

	schema, err := os.ReadFile("docs/schemas/result.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(schema, &s); err != nil || len(s.Properties) == 0 {
		t.Fatalf("result.v1 properties: %v", err)
	}
	for name := range s.Properties {
		need(0, 1, "result.v1", name)
	}
	for _, f := range reflect.VisibleFields(reflect.TypeOf(mcpResult{})) {
		need(0, 2, "MCP results[]", strings.Split(f.Tag.Get("json"), ",")[0])
	}
	for _, f := range reflect.VisibleFields(reflect.TypeOf(subenum.Result{})) {
		need(0, 3, "subenum.Result", f.Name)
	}

	for _, f := range reflect.VisibleFields(reflect.TypeOf(mcpOutcomes{})) {
		need(1, 2, "MCP outcomes", "outcomes."+strings.Split(f.Tag.Get("json"), ",")[0])
	}
	stats, err := os.ReadFile("docs/schemas/stats.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Defs struct {
			Outcomes struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"outcomes"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(stats, &st); err != nil || len(st.Defs.Outcomes.Properties) == 0 {
		t.Fatalf("stats.v1 outcomes: %v", err)
	}
	for name := range st.Defs.Outcomes.Properties {
		need(1, 1, "-stats outcomes", name)
	}
}
