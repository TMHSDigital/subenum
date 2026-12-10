package passive

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/TMHSDigital/subenum/internal/lineio"
	"github.com/TMHSDigital/subenum/internal/retryhttp"
	"github.com/TMHSDigital/subenum/internal/wordlist"
)

// WaybackURL is the Wayback Machine's CDX index endpoint.
const WaybackURL = "https://web.archive.org/cdx/search/cdx"

// Wayback bounds: a long-lived domain has millions of archived URLs, and
// the index returns them one per line. Variables so tests can lower them.
var (
	waybackLimit         = 200000   // URLs asked for
	waybackMaxBody int64 = 64 << 20 // bytes read
)

// Wayback finds hostnames in the Wayback Machine's index of archived URLs
// (#193): one HTTPS request per domain, no API key. The zero value uses
// WaybackURL and http.DefaultClient.
type Wayback struct {
	BaseURL   string
	HTTP      *http.Client
	UserAgent string
	Timeout   time.Duration // per lookup; 0 means 60s
}

// Name is the source's -sources name.
func (Wayback) Name() string { return "wayback" }

// Names returns the hostnames under domain that appear in archived URLs,
// relative to it, sorted and deduplicated. The domain itself, other domains
// and invalid names are dropped.
func (w Wayback) Names(ctx context.Context, domain string) ([]string, error) {
	base, hc, ctx, cancel := retryhttp.Lookup(ctx, w.BaseURL, WaybackURL, w.HTTP, w.Timeout)
	defer cancel()

	q := url.Values{
		"url":       {domain},
		"matchType": {"domain"},
		"fl":        {"original"},
		"collapse":  {"urlkey"},
		"limit":     {strconv.Itoa(waybackLimit)},
	}
	resp, err := retryhttp.Get(ctx, hc, "wayback machine lookup", func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		if w.UserAgent != "" {
			req.Header.Set("User-Agent", w.UserAgent)
		}
		return req, nil
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body := retryhttp.NewLimitReader(resp.Body, waybackMaxBody)
	names, lines, err := hostNames(body, domain)
	if err != nil {
		if len(names) > 0 {
			// The body read failed midway (a timeout, a reset connection):
			// keep the names read before the cut (#409).
			return names, &Truncated{Source: "wayback", Why: fmt.Sprintf("the answer was cut off: %v", err)}
		}
		return nil, fmt.Errorf("wayback machine lookup: reading %s's answer: %w", resp.Request.URL.Host, err)
	}
	switch {
	case lines >= waybackLimit:
		return names, &Truncated{Source: "wayback", Why: fmt.Sprintf("the index returned its limit of %d URLs", waybackLimit)}
	case body.Hit():
		return names, &Truncated{Source: "wayback", Why: fmt.Sprintf("the answer reached the %d MiB read limit", waybackMaxBody>>20)}
	}
	return names, nil
}

// waybackMaxLine bounds one archived URL. A longer line is skipped, not
// fatal: it used to fail the whole answer and lose every name (#259).
const waybackMaxLine = 1 << 20

// hostNames reads one archived URL per line and returns the hosts under
// domain, relative to it, and how many lines it read. On a read error it
// returns the hosts read before it, with the error (#409).
func hostNames(r io.Reader, domain string) ([]string, int, error) {
	set := wordlist.NewUnder(domain)
	br := bufio.NewReaderSize(r, 64<<10)
	lines := 0
	var readErr error
	for {
		raw, tooLong, err := lineio.ReadLine(br, waybackMaxLine)
		if err != nil && !errors.Is(err, io.EOF) {
			readErr = err // the partial line before the error is dropped
			break
		}
		line := strings.TrimSpace(string(raw))
		if tooLong {
			lines++
		} else if line != "" {
			lines++
			addHost(set, line)
		}
		if err != nil { // io.EOF, after the last line
			break
		}
	}
	return set.Sorted(), lines, readErr
}

// addHost adds the host of one archived URL to set, if it is a valid name
// under the domain.
func addHost(set *wordlist.Under, line string) {
	if !strings.Contains(line, "://") {
		line = "http://" + line
	}
	u, err := url.Parse(line)
	if err != nil {
		return
	}
	set.Add(u.Hostname(), false)
}
