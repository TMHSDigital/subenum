package passive

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// TestOTX covers #489: the source reads the host names under the domain
// from OTX's passive DNS, sends a key only when one is set, says how to get
// past a refusal, keeps the names of a cut-off answer as Truncated, and
// follows no redirect with a key.
func TestOTX(t *testing.T) {
	var gotKey, gotPath string
	status, body := http.StatusOK, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey, gotPath = r.Header.Get("X-OTX-API-KEY"), r.URL.Path
		if status != http.StatusOK {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(status)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	base := srv.URL + "/api/v1/indicators/domain/"

	body = `{"passive_dns": [{"hostname": "API.example.com"}, {"hostname": "example.com"}, {"hostname": "dev.api.example.com."},
		{"hostname": "other.example.net"}, {"hostname": "api.example.com"}, {"hostname": "bad_name!.example.com"}], "count": 6}`
	names, err := OTX{BaseURL: base}.Names(t.Context(), "Example.com.")
	if err != nil || !slices.Equal(names, []string{"api", "dev.api"}) {
		t.Errorf("keyless: %q, %v; want api and dev.api", names, err)
	}
	if gotKey != "" || gotPath != "/api/v1/indicators/domain/example.com/passive_dns" {
		t.Errorf("keyless request: key header %q, path %q", gotKey, gotPath)
	}

	if _, err := (OTX{BaseURL: base, APIKey: "k-test"}).Names(t.Context(), "example.com"); err != nil || gotKey != "k-test" {
		t.Errorf("with a key: header %q, err %v", gotKey, err)
	}

	body = `{"passive_dns": [{"hostname": "www.example.com"}], "count": 40}`
	names, err = OTX{BaseURL: base}.Names(t.Context(), "example.com")
	var tr *Truncated
	if !slices.Equal(names, []string{"www"}) || !errors.As(err, &tr) || !strings.Contains(err.Error(), "1 of 40") {
		t.Errorf("cut-off answer: %q, %v; want www and Truncated", names, err)
	}

	status = http.StatusForbidden
	if _, err := (OTX{BaseURL: base}).Names(t.Context(), "example.com"); err == nil || !strings.Contains(err.Error(), "set "+OTXKeyEnv) {
		t.Errorf("403 without a key: %v", err)
	}
	if _, err := (OTX{BaseURL: base, APIKey: "k-test"}).Names(t.Context(), "example.com"); err == nil || strings.Contains(err.Error(), "k-test") {
		t.Errorf("403 with a key: %v; want a failure that does not show the key", err)
	}

	status = http.StatusFound
	if _, err := (OTX{BaseURL: base, APIKey: "k-test"}).Names(t.Context(), "example.com"); err == nil {
		t.Error("a redirect with a key was followed")
	}
}
