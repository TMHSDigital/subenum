// Package validate holds input validators shared by the CLI and the TUI so the
// two entry points enforce identical domain and DNS server rules.
package validate

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// DoTAddress splits a tls://host[:port] server into the address to dial
// (port 853 by default) and the host to verify the certificate against. An
// IPv6 host may be bracketed with or without a port: tls://[2001:db8::1],
// tls://[2001:db8::1]:853 and tls://2001:db8::1 are all accepted (#115).
// Both the validator and the DNS dialer use it, so they cannot disagree.
func DoTAddress(server string) (hostport, host string, err error) {
	rest := strings.TrimPrefix(server, "tls://")
	if h, _, err := net.SplitHostPort(rest); err == nil {
		return rest, h, nil
	}
	host = strings.TrimSuffix(strings.TrimPrefix(rest, "["), "]")
	hostport = net.JoinHostPort(host, "853")
	if _, _, err := net.SplitHostPort(hostport); err != nil {
		return "", "", err
	}
	return hostport, host, nil
}

// DefaultDNSServer is the resolver used when none is given; the CLI, the TUI
// and the DNS server error message all use this one constant (#80).
const DefaultDNSServer = "8.8.8.8:53"

var (
	labelRegex = regexp.MustCompile(`^[a-zA-Z0-9_]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?$`)
	tldRegex   = regexp.MustCompile(`^([a-zA-Z]{2,}|xn--[a-zA-Z0-9-]{1,59})$`)
)

// MaxDNSServers is how many trusted resolvers one -dns-server list may name
// (#531).
const MaxDNSServers = 3

// DNSServers splits a -dns-server value into its servers: one, or a
// comma-separated list of up to MaxDNSServers (#531). A single DNS-over-HTTPS
// URL whose query holds a comma stays one server.
func DNSServers(server string) []string {
	if !strings.Contains(server, ",") {
		return []string{strings.TrimSpace(server)}
	}
	parts := strings.Split(server, ",")
	single := strings.HasPrefix(strings.TrimSpace(server), "https://")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
		if i > 0 && strings.Contains(p, "://") {
			single = false // a second URL starts here
		}
	}
	if single && validateOne(strings.TrimSpace(server)) == nil {
		for _, p := range parts[1:] {
			if validateOne(p) != nil {
				return []string{strings.TrimSpace(server)}
			}
		}
	}
	return parts
}

// NormalizeDNSServer returns server with a default port of 53 appended when it
// is a bare IPv4 or IPv6 literal, so `-dns-server 1.1.1.1` works the way it
// does for `-r` files and for dig/dnsx. Bracketed IPv6 literals are handled
// without double-bracketing. Already-complete addresses, tls:// and https://
// values, and anything else are returned unchanged. A list is normalized
// server by server and joined with commas (#531).
func NormalizeDNSServer(server string) (string, error) {
	parts := DNSServers(server)
	for i, p := range parts {
		n, err := normalizeOne(p)
		if err != nil {
			return server, err
		}
		parts[i] = n
	}
	return strings.Join(parts, ","), nil
}

// DNSServer checks a -dns-server value: one server (see validateOne), or a
// list of up to MaxDNSServers distinct servers of one transport (#531).
func DNSServer(server string) error {
	parts := DNSServers(server)
	if len(parts) == 1 {
		return validateOne(parts[0])
	}
	if len(parts) > MaxDNSServers {
		return fmt.Errorf("at most %d trusted DNS servers, got %d", MaxDNSServers, len(parts))
	}
	seen := make(map[string]bool, len(parts))
	for i, p := range parts {
		if p == "" {
			return fmt.Errorf("empty DNS server in the list (entry %d)", i+1)
		}
		if err := validateOne(p); err != nil {
			return fmt.Errorf("DNS server %d: %w", i+1, err)
		}
		n, _ := normalizeOne(p)
		if seen[n] {
			return fmt.Errorf("DNS server %d repeats an earlier one", i+1)
		}
		seen[n] = true
		if scheme(n) != scheme(parts[0]) {
			return fmt.Errorf("the DNS servers in a list must use one transport (all ip:port, all tls:// or all https://)")
		}
	}
	return nil
}

// scheme is the URL scheme of a server, or "" for ip:port.
func scheme(server string) string {
	if s, _, ok := strings.Cut(server, "://"); ok {
		return s
	}
	return ""
}

// normalizeOne is NormalizeDNSServer for one server.
func normalizeOne(server string) (string, error) {
	s := strings.TrimSpace(server)
	if s == "" {
		return s, fmt.Errorf("empty DNS server")
	}
	if strings.HasPrefix(s, "tls://") || strings.HasPrefix(s, "https://") || strings.Contains(s, "://") {
		return s, nil
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s, nil
	}
	host := s
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = s[1 : len(s)-1]
	}
	if net.ParseIP(host) != nil {
		return net.JoinHostPort(host, "53"), nil
	}
	return s, fmt.Errorf("expected ip[:port], got %q", s)
}

// validateOne checks that server is a valid ip:port address with an IP host and a
// port in the range 1-65535. A bare IPv4 or IPv6 literal is accepted and
// treated as port 53.
//
// Encrypted transports are written as URLs (#86): tls://host[:port] for DNS
// over TLS (port 853 by default) and https://host/path for DNS over HTTPS.
// Their host may be a name, which is resolved with the system resolver.
func validateOne(server string) error {
	normalized, err := normalizeOne(server)
	if err == nil {
		server = normalized
	}
	switch {
	case strings.HasPrefix(server, "tls://"):
		hostport, host, err := DoTAddress(server)
		if err != nil || host == "" {
			return fmt.Errorf("invalid DNS-over-TLS server %q, expected tls://host[:port]", server)
		}
		if net.ParseIP(host) == nil && Domain(host) != nil {
			return fmt.Errorf("invalid DNS-over-TLS host: %s", host)
		}
		_, portStr, _ := net.SplitHostPort(hostport)
		return Port(portStr)
	case strings.HasPrefix(server, "https://"):
		u, err := url.Parse(server)
		// Hostname, not Host: "https://:443/dns-query" has a Host and no
		// host name (#540).
		if err != nil || u.Hostname() == "" {
			// The URL is not echoed: it can hold a credential, and callers
			// name the server in its display form (#410).
			return fmt.Errorf("invalid DNS-over-HTTPS URL, expected https://host/path")
		}
		if u.Port() != "" {
			return Port(u.Port())
		}
		return nil
	case strings.Contains(server, "://"):
		return fmt.Errorf("unsupported DNS server scheme in %q (want ip:port, tls://host or https://host/path)", server)
	}
	host, portStr, err := net.SplitHostPort(server)
	if err != nil {
		return fmt.Errorf("invalid format, expected ip[:port] (e.g., %s), tls://host or https://host/path: %w", DefaultDNSServer, err)
	}
	if net.ParseIP(host) == nil {
		return fmt.Errorf("invalid IP address: %s", host)
	}
	return Port(portStr)
}

// Port reports whether portStr is a decimal port number in 1-65535.
func Port(portStr string) error {
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port: %s (must be 1-65535)", portStr)
	}
	return nil
}

// fullStopReplacer maps the Unicode characters IDNA treats as label separators
// (UTS #46) onto ASCII dots, so a domain pasted with an ideographic full stop
// is read as the domain the user meant instead of as one extra label (#281).
var fullStopReplacer = strings.NewReplacer("。", ".", "．", ".", "｡", ".")

// normalizeFullStops rewrites every IDNA label separator in s to ".".
func normalizeFullStops(s string) string { return fullStopReplacer.Replace(s) }

// NormalizeDomain turns a target as users type or paste it into the canonical
// form every entry point scans: trimmed, lowercase, no trailing dot, IDNs in
// punycode. It also strips a URL scheme and path, a :port and a leading "*.",
// returning a one-line note for each so the caller can say what it did (#54).
// The result is checked with Domain.
func NormalizeDomain(input string) (domain string, notes []string, err error) {
	s := normalizeFullStops(strings.TrimSpace(input))
	if strings.Contains(s, "@") {
		return "", nil, fmt.Errorf("%q looks like an email address; pass just the domain", input)
	}
	if i := strings.Index(s, "://"); i >= 0 {
		u, perr := url.Parse(s)
		if perr != nil || u.Hostname() == "" {
			return "", nil, fmt.Errorf("%q looks like a URL but has no host; pass just the domain", input)
		}
		s = u.Hostname()
		notes = append(notes, fmt.Sprintf("%q looks like a URL; scanning host %s", input, s))
	} else if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
		notes = append(notes, fmt.Sprintf("ignoring the path in %q; scanning host %s", input, s))
	}
	if host, port, serr := net.SplitHostPort(s); serr == nil {
		if _, perr := strconv.Atoi(port); perr == nil {
			s = host
			notes = append(notes, fmt.Sprintf("ignoring port %s; DNS enumeration has no ports", port))
		}
	}
	if strings.HasPrefix(s, "*.") {
		s = s[2:]
		notes = append(notes, fmt.Sprintf("ignoring the leading *. wildcard; scanning %s", s))
	}
	s = strings.TrimRight(s, ".")
	if !isASCII(s) {
		// IDNA maps the original case: strings.ToLower first would turn
		// İ into ASCII i and ẞ into ß, another domain than the one a
		// browser or resolver looks up (#588).
		ascii, ierr := toASCII(s)
		if ierr != nil {
			return "", nil, fmt.Errorf("invalid internationalized domain %q: %w", input, ierr)
		}
		notes = append(notes, fmt.Sprintf("using the punycode form %s for %s", strings.ToLower(ascii), s))
		s = ascii
	}
	s = strings.ToLower(s)
	if err := Domain(s); err != nil {
		return "", nil, err
	}
	return s, notes, nil
}

// Domain checks that domain is non-empty, within the 253-character limit, and
// conforms to DNS naming rules: 1-63 characters per label, and a TLD that is
// either alphabetic (2+) or a punycode xn-- prefix. Labels other than the TLD
// may contain underscores (_dmarc, _domainkey), as wordlist entries can.
func Domain(domain string) error {
	if len(domain) == 0 {
		return fmt.Errorf("domain cannot be empty")
	}
	if strings.HasSuffix(domain, ".") {
		return fmt.Errorf("domain cannot end with a dot: %s", domain)
	}
	if len(domain) > 253 {
		return fmt.Errorf("domain exceeds maximum length of 253 characters")
	}
	normalized := strings.ToLower(strings.TrimSuffix(domain, "."))
	labels := strings.Split(normalized, ".")
	if len(labels) < 2 {
		return fmt.Errorf("invalid domain format: %s", domain)
	}
	for i, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("invalid domain label length in %s", domain)
		}
		if i == len(labels)-1 {
			if !tldRegex.MatchString(label) {
				return fmt.Errorf("invalid domain format: %s", domain)
			}
			continue
		}
		if !labelRegex.MatchString(label) {
			return fmt.Errorf("invalid domain format: %s", domain)
		}
	}
	return nil
}
