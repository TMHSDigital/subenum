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

// TestOTXAnswers covers #606: an answer past the read limit or not JSON is
// the lookup's failure, the request carries its User-Agent and Accept
// headers, every refusal status points at the key, and a count smaller
// than the list is not a cut-off answer.
func TestOTXAnswers(t *testing.T) {
	var gotUA, gotAccept string
	status, body := http.StatusOK, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA, gotAccept = r.Header.Get("User-Agent"), r.Header.Get("Accept")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	base := srv.URL + "/api/v1/indicators/domain/"

	old := otxMaxBody
	otxMaxBody = 64
	body = `{"passive_dns": [` + strings.Repeat(`{"hostname": "www.example.com"}, `, 6) + `{"hostname": "api.example.com"}], "count": 7}`
	names, err := OTX{BaseURL: base}.Names(t.Context(), "example.com")
	otxMaxBody = old
	if err == nil || !strings.Contains(err.Error(), "read limit") || names != nil {
		t.Errorf("answer past the read limit: %q, %v; want a read-limit error and no names", names, err)
	}

	for _, bad := range []string{`{"passive_dns": [`, `not json`} {
		body = bad
		names, err := OTX{BaseURL: base}.Names(t.Context(), "example.com")
		if err == nil || !strings.Contains(err.Error(), "otx lookup: reading") || names != nil {
			t.Errorf("answer %q: %q, %v; want a reading error and no names", bad, names, err)
		}
	}

	body = `{"passive_dns": [{"hostname": "www.example.com"}, {"hostname": "api.example.com"}], "count": 0}`
	names, err = OTX{BaseURL: base, UserAgent: "ua-test"}.Names(t.Context(), "example.com")
	if err != nil || !slices.Equal(names, []string{"api", "www"}) {
		t.Errorf("count smaller than the list: %q, %v; want api and www and no error", names, err)
	}
	if gotUA != "ua-test" || gotAccept != "application/json" {
		t.Errorf("request headers: User-Agent %q, Accept %q", gotUA, gotAccept)
	}

	body = ""
	for _, code := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
		status = code
		if _, err := (OTX{BaseURL: base}).Names(t.Context(), "example.com"); err == nil || !strings.Contains(err.Error(), "set "+OTXKeyEnv) {
			t.Errorf("%d without a key: %v; want the key hint", code, err)
		}
	}
	status = http.StatusInternalServerError
	if _, err := (OTX{BaseURL: base}).Names(t.Context(), "example.com"); err == nil || strings.Contains(err.Error(), OTXKeyEnv) {
		t.Errorf("500: %v; want a failure without the key hint", err)
	}
}
