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

// OTXURL is AlienVault OTX's API root; a domain's passive DNS is under
// indicators/domain/<domain>/passive_dns.
const OTXURL = "https://otx.alienvault.com/api/v1/indicators/domain/"

// OTXKeyEnv names the environment variable an optional OTX API key is read
// from (#489). OTX may refuse a lookup without one; with one, it is sent as
// the X-OTX-API-KEY header and never logged.
const OTXKeyEnv = "OTX_API_KEY"

// otxMaxBody bounds the bytes read from one answer. A variable so tests can
// lower it.
var otxMaxBody int64 = 16 << 20

// OTX finds names under a domain in AlienVault OTX's passive DNS (#489):
// host names its sensors saw resolve, including ones no certificate names.
// One HTTPS request per lookup. The zero value uses OTXURL and
// http.DefaultClient.
type OTX struct {
	BaseURL   string
	HTTP      *http.Client
	UserAgent string
	APIKey    string
	Timeout   time.Duration // per lookup; 0 means 60s
}

// Name is the source's -sources name.
func (OTX) Name() string { return "otx" }

// otxAnswer is the part of a passive_dns answer the source reads.
type otxAnswer struct {
	PassiveDNS []struct {
		Hostname string `json:"hostname"`
	} `json:"passive_dns"`
	Count int `json:"count"`
}

// Names returns the host names under domain in OTX's passive DNS, relative
// to it, sorted and deduplicated; the domain itself, names outside it and
// invalid names are dropped. An answer that lists fewer records than its
// count gives the names read as Truncated.
func (o OTX) Names(ctx context.Context, domain string) ([]string, error) {
	base, hc, ctx, cancel := retryhttp.Lookup(ctx, o.BaseURL, OTXURL, o.HTTP, o.Timeout)
	defer cancel()
	if o.APIKey != "" {
		// Like Cert Spotter's key, the OTX key goes nowhere a redirect
		// points: a 3xx is the lookup's failure (#543).
		keyed := *hc
		keyed.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		hc = &keyed
	}
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	endpoint := strings.TrimSuffix(base, "/") + "/" + url.PathEscape(domain) + "/passive_dns"
	resp, err := retryhttp.GetQuota(ctx, hc, "otx lookup", func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		if o.UserAgent != "" {
			req.Header.Set("User-Agent", o.UserAgent)
		}
		if o.APIKey != "" {
			req.Header.Set("X-OTX-API-KEY", o.APIKey)
		}
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		var se *retryhttp.StatusError
		if errors.As(err, &se) && (se.Code == http.StatusForbidden || se.Code == http.StatusUnauthorized || se.Code == http.StatusTooManyRequests) {
			hint := "OTX refused the lookup; set " + OTXKeyEnv + " to a free OTX API key"
			if o.APIKey != "" {
				hint = "OTX refused the lookup with the key in " + OTXKeyEnv + "; check the key, or try later"
			}
			err = fmt.Errorf("%w (%s)", err, hint)
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body := retryhttp.NewLimitReader(resp.Body, otxMaxBody)
	var ans otxAnswer
	if err := json.NewDecoder(body).Decode(&ans); err != nil {
		if body.Hit() {
			return nil, fmt.Errorf("otx lookup: %s's answer reached the %d MiB read limit", resp.Request.URL.Host, otxMaxBody>>20)
		}
		return nil, fmt.Errorf("otx lookup: reading %s's answer: %w", resp.Request.URL.Host, err)
	}
	set := wordlist.NewUnder(domain)
	for _, r := range ans.PassiveDNS {
		set.Add(r.Hostname, false)
	}
	if ans.Count > len(ans.PassiveDNS) {
		return set.Sorted(), &Truncated{Source: "otx", Why: fmt.Sprintf("OTX listed %d of %d passive DNS records", len(ans.PassiveDNS), ans.Count)}
	}
	return set.Sorted(), nil
}
