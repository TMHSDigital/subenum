package passive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TMHSDigital/subenum/internal/retryhttp"
	"github.com/TMHSDigital/subenum/internal/wordlist"
)

// CertSpotterURL is SSLMate Cert Spotter's issuances endpoint.
const CertSpotterURL = "https://api.certspotter.com/v1/issuances"

// CertSpotterKeyEnv names the environment variable an optional Cert Spotter
// API key is read from. Without one the service's small unauthenticated
// hourly quota applies.
const CertSpotterKeyEnv = "CERTSPOTTER_API_KEY"

// Cert Spotter bounds. Every page is one request against an hourly quota
// (a free account gets 10 full-domain queries an hour), so a large domain
// stops at certSpotterMaxPages. Variables so tests can lower them.
var (
	certSpotterMaxPages       = 10
	certSpotterMaxBody  int64 = 16 << 20 // bytes read per page
)

// CertSpotter finds names in Certificate Transparency logs through SSLMate
// Cert Spotter's issuances API (#416): a second CT index beside crt.sh, for
// when crt.sh is down or overloaded. No API key is needed; APIKey, when set,
// is sent as a Bearer token for a higher quota and is never logged. The
// zero value uses CertSpotterURL and http.DefaultClient.
type CertSpotter struct {
	BaseURL   string
	HTTP      *http.Client
	UserAgent string
	APIKey    string
	Timeout   time.Duration // per lookup, every page included; 0 means 60s
}

// Name is the source's -sources name.
func (CertSpotter) Name() string { return "certspotter" }

// certSpotterIssuance is the part of one issuance the source reads.
type certSpotterIssuance struct {
	ID       string   `json:"id"`
	DNSNames []string `json:"dns_names"`
}

// Names returns the names under domain in the certificates Cert Spotter
// knows, relative to it, sorted and deduplicated. Wildcard names give their
// parent ("*.dev" gives "dev"); the domain itself, names outside it and
// invalid names are dropped. It reads page after page until an empty one;
// stopping early (the page limit, a spent quota, a failed later page) keeps
// the names read so far as Truncated.
func (c CertSpotter) Names(ctx context.Context, domain string) ([]string, error) {
	base, hc, ctx, cancel := retryhttp.Lookup(ctx, c.BaseURL, CertSpotterURL, c.HTTP, c.Timeout)
	defer cancel()
	if c.APIKey != "" {
		// The key is not sent anywhere a redirect points: Go keeps the
		// Authorization header on a redirect to the same host or a
		// subdomain whatever the scheme, plain http included. The 3xx
		// answer is the lookup's failure instead (#543).
		keyed := *hc
		keyed.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		hc = &keyed
	}
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	set := wordlist.NewUnder(domain)
	after := ""
	for page := 1; ; page++ {
		if page > certSpotterMaxPages {
			return set.Sorted(), &Truncated{Source: "certspotter", Why: fmt.Sprintf("stopped after %d pages", certSpotterMaxPages)}
		}
		issuances, err := c.page(ctx, hc, base, domain, after)
		if err != nil {
			var se *retryhttp.StatusError
			if errors.As(err, &se) && se.Code == http.StatusTooManyRequests {
				err = fmt.Errorf("%w (the hourly quota is spent; try later, or set %s)", err, CertSpotterKeyEnv)
			}
			if page == 1 {
				return nil, err
			}
			return set.Sorted(), &Truncated{Source: "certspotter", Why: fmt.Sprintf("page %d failed: %v", page, err)}
		}
		if len(issuances) == 0 {
			return set.Sorted(), nil
		}
		for _, is := range issuances {
			for _, name := range is.DNSNames {
				set.Add(name, true) // "*.dev" gives "dev"
			}
		}
		last := issuances[len(issuances)-1].ID
		if last == "" || last == after {
			// No cursor to go on from: stop rather than ask for the same
			// page again.
			return set.Sorted(), nil
		}
		after = last
	}
}

// page fetches one page of issuances, those after the issuance id after
// (none for the first page).
func (c CertSpotter) page(ctx context.Context, hc *http.Client, base, domain, after string) ([]certSpotterIssuance, error) {
	q := url.Values{
		"domain":             {domain},
		"include_subdomains": {"true"},
		"expand":             {"dns_names"},
	}
	if after != "" {
		q.Set("after", after)
	}
	resp, err := retryhttp.GetQuota(ctx, hc, "cert spotter lookup", func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		if c.UserAgent != "" {
			req.Header.Set("User-Agent", c.UserAgent)
		}
		if c.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.APIKey)
		}
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body := retryhttp.NewLimitReader(resp.Body, certSpotterMaxBody)
	var out []certSpotterIssuance
	if err := json.NewDecoder(body).Decode(&out); err != nil {
		if body.Hit() {
			return nil, fmt.Errorf("cert spotter lookup: %s's answer reached the %d MiB read limit", resp.Request.URL.Host, certSpotterMaxBody>>20)
		}
		return nil, fmt.Errorf("cert spotter lookup: reading %s's answer: %w", resp.Request.URL.Host, err)
	}
	return out, nil
}
