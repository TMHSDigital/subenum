// Package ct looks up subdomain names in Certificate Transparency logs
// through crt.sh (#130). Certificates name the hosts they cover, so CT shows
// real naming conventions (and forgotten hosts) without an API key. The
// names are only candidates: a scan still has to resolve them.
package ct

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

// DefaultURL is crt.sh's search endpoint.
const DefaultURL = "https://crt.sh/"

// maxBody bounds the response: a large organisation's history runs to tens
// of megabytes.
const maxBody = 64 << 20

// Client fetches CT names. The zero value uses DefaultURL and
// http.DefaultClient.
type Client struct {
	BaseURL   string
	HTTP      *http.Client
	UserAgent string
	Timeout   time.Duration // per lookup; 0 means 60s
}

// Name is the source's -sources name.
func (Client) Name() string { return "ct" }

type entry struct {
	NameValue string `json:"name_value"`
}

// Names returns the names under domain that appear in CT logs, relative to
// it ("api", "dev.api"), sorted and deduplicated. Wildcard entries give
// their parent ("*.dev" gives "dev"); the domain itself, names outside it
// and invalid names are dropped.
func (c Client) Names(ctx context.Context, domain string) ([]string, error) {
	base, hc, ctx, cancel := retryhttp.Lookup(ctx, c.BaseURL, DefaultURL, c.HTTP, c.Timeout)
	defer cancel()

	q := url.Values{"q": {"%." + domain}, "output": {"json"}, "deduplicate": {"Y"}}
	resp, err := retryhttp.Get(ctx, hc, "certificate transparency lookup", func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		if c.UserAgent != "" {
			req.Header.Set("User-Agent", c.UserAgent)
		}
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body := retryhttp.NewLimitReader(resp.Body, maxBody)
	set := wordlist.NewUnder(domain)
	if err := decodeEntries(json.NewDecoder(body), set); err != nil {
		if body.Hit() {
			// The array is cut off at the limit: keep the entries before the
			// cut instead of losing them all (#251).
			return set.Sorted(), &TruncatedError{Why: fmt.Sprintf("the answer reached the %d MiB read limit", maxBody>>20)}
		}
		if rerr := body.Err(); rerr != nil && set.Len() > 0 {
			// The body read failed midway (a timeout, a reset connection):
			// keep the names parsed before the cut, as for the limit (#409).
			return set.Sorted(), &TruncatedError{Why: "the answer was cut off: " + rerr.Error(), Err: rerr}
		}
		return nil, fmt.Errorf("certificate transparency lookup: reading %s's answer: %w", resp.Request.URL.Host, err)
	}
	return set.Sorted(), nil
}

// ErrTruncated is returned, wrapped, with the names read before the answer
// reached its read limit: they are good, but some hosts may be missing.
var ErrTruncated = errors.New("certificate transparency answer truncated")

// TruncatedError is the error Names returns with the names read before the
// cut: it matches ErrTruncated, and says why in Why, so a caller need not
// take the reason out of the message (#521).
type TruncatedError struct {
	Why string
	Err error // the read error that cut the answer off, if any
}

func (e *TruncatedError) Error() string { return ErrTruncated.Error() + ": " + e.Why }

// Is reports whether target is ErrTruncated.
func (e *TruncatedError) Is(target error) bool { return target == ErrTruncated }

// Unwrap returns the read error, if any.
func (e *TruncatedError) Unwrap() error { return e.Err }

// decodeEntries streams crt.sh's JSON array one entry at a time, adding each
// entry's names to set, so memory follows the names, not the body (#251).
func decodeEntries(dec *json.Decoder, set *wordlist.Under) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		// Only the kind of value: the text is the server's and can be long
		// or span lines.
		return fmt.Errorf("want a JSON array, got %s", tokenKind(tok))
	}
	for dec.More() {
		var e entry
		if err := dec.Decode(&e); err != nil {
			return err
		}
		// One entry lists its names one per line; "*.dev" gives "dev".
		for name := range strings.SplitSeq(e.NameValue, "\n") {
			set.Add(name, true)
		}
	}
	_, err = dec.Token() // the closing ']'
	return err
}

// tokenKind names the kind of a JSON token, such as "a string".
func tokenKind(tok json.Token) string {
	switch v := tok.(type) {
	case json.Delim:
		if v == '{' {
			return "an object"
		}
		return fmt.Sprintf("%q", string(v))
	case string:
		return "a string"
	case float64, json.Number:
		return "a number"
	case bool:
		return "a boolean"
	case nil:
		return "null"
	}
	return "another value"
}
