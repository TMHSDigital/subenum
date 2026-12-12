// Package labzone parses -simulate-zone scenario files (#76). A scenario
// defines exact names, records, wildcards and failures for a lab exercise. A
// local DNS server answers from it, so a lab runs the real resolver, wildcard
// detection, -rate pacing and reliability guard, deterministically and
// without sending traffic off the machine.
//
// The format is line based; # starts a comment, except between double
// quotes. Names are relative to the
// scanned domain: @ is the domain itself, and *.dev is a wildcard covering
// every name under dev that the file does not define.
//
//	$DELAY 20ms            # every answer waits this long
//	$REFUSE-ABOVE 50       # answer REFUSED past 50 queries a second
//	$TRANSFER allow        # answer a zone transfer (AXFR); the default is refuse
//	$DNSSEC nsec           # prove absent names with NSEC (walkable), or nsec3; the default is none
//	@        A        192.0.2.1
//	www      A        192.0.2.10
//	www      AAAA     2001:db8::10
//	shop     CNAME    www                    # relative target
//	blog     CNAME    ghost.example.net.     # absolute target (trailing dot)
//	*.dev    A        192.0.2.99
//	mail     MX       10 mx1                 # preference and host (relative or absolute)
//	@        TXT      "v=spf1 -all"          # the rest of the line; quotes are optional, keep a # and repeated spaces, and several quoted strings join
//	@        HTTPS    1 . alpn=h2,h3 port=443 # priority, host ("." or a name), alpn and port
//	sub      NS       ns1.gone.example.net.  # a delegated subzone
//	slow     TIMEOUT                         # never answered
//	broken   SERVFAIL                        # also REFUSED, NXDOMAIN
//	192.0.2.10 PTR    host-12.dc1            # reverse DNS of an address (relative or absolute host)
//
// Names the file does not define are NXDOMAIN (or NODATA when a deeper
// name exists under them). The server stands in for the student's resolver
// and the scenario is the whole world, so names outside the scanned domain
// (an external CNAME target, say) are NXDOMAIN too. An in-zone CNAME target
// is followed, through further CNAMEs and wildcards, as that resolver would.
// A delegation none of whose name servers has an address in the scenario
// (sub above) is SERVFAIL to a query that asks for recursion, and a referral
// to one that does not, as the parent zone's server answers (#406).
package labzone

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnssecwire"
	"github.com/TMHSDigital/subenum/internal/dnsserver"
	"github.com/TMHSDigital/subenum/internal/wordlist"
	"golang.org/x/net/dns/dnsmessage"
)

// Zone is a parsed scenario.
type Zone struct {
	entries   map[string]*entry // relative name ("" is the apex) -> records
	order     []string          // the entries' names in the order the file defines them (#529)
	wildcards map[string]*entry // parent of a *.parent wildcard -> records
	exists    map[string]bool   // every defined name and its ancestors

	Delay       time.Duration // $DELAY
	RefuseAbove int           // $REFUSE-ABOVE; 0 means no limit
	// Transfer answers a zone transfer (AXFR) of the scanned domain with
	// every name the file defines; without it a transfer is refused, as
	// most servers do ($TRANSFER, #434).
	Transfer bool
	// DNSSEC is how answers prove a name does not exist ($DNSSEC, #437):
	// "nsec" adds the NSEC record that covers the name, so the zone can be
	// walked; "nsec3" adds the NSEC3 records that prove the absence by
	// hashed names (#477); "" (none, the default) adds nothing, as for an
	// unsigned zone.
	DNSSEC string

	ptr map[string][]string // reverse name (10.2.0.192.in-addr.arpa) -> hosts as written (#436)
}

// nsecChain lists the owner names of origin's NSEC chain in canonical order
// (RFC 4034 section 6.1): the apex, every name the file defines except
// failing ones, and the wildcards (*.dev). Names that exist only as an
// ancestor of another own no record, so they have no NSEC record either.
func (z *Zone) nsecChain(origin string) []string {
	chain := []string{origin}
	for rel, e := range z.entries {
		if rel != "" && e.fail == nil {
			chain = append(chain, rel+"."+origin)
		}
	}
	for parent := range z.wildcards {
		chain = append(chain, absolute(strings.TrimSuffix("*."+parent, "."), origin))
	}
	slices.SortFunc(chain, canonicalCompare)
	return slices.Compact(chain)
}

// canonicalCompare orders names as RFC 4034 section 6.1 does, the order
// the walker checks the chain in (#521).
var canonicalCompare = dnssecwire.CanonicalCompare

// denialChain is what one origin's answers are signed from: its NSEC chain,
// and the NSEC3 chain of the same names.
type denialChain struct {
	origin string
	names  []string // nsecChain
	// hashed holds every name that owns an NSEC3 record: names and their
	// ancestors up to the origin, as an empty non-terminal owns one too
	// (RFC 5155 section 7.1). hashes are their hashes, sorted.
	hashed map[string]bool
	hashes [][20]byte
}

func (z *Zone) denialChain(origin string) denialChain {
	c := denialChain{origin: origin, names: z.nsecChain(origin), hashed: map[string]bool{}}
	for _, name := range c.names {
		for ; !c.hashed[name]; _, name, _ = strings.Cut(name, ".") {
			c.hashed[name] = true
			c.hashes = append(c.hashes, dnsserver.NSEC3Hash(name))
			if name == origin {
				break
			}
		}
	}
	slices.SortFunc(c.hashes, func(a, b [20]byte) int { return bytes.Compare(a[:], b[:]) })
	return c
}

// nsec3Record is the chain's record that matches name's hash or, when no
// name of the zone has that hash, the one that covers it.
func (c denialChain) nsec3Record(name string) dnsserver.NSEC3 {
	h := dnsserver.NSEC3Hash(name)
	i, found := slices.BinarySearchFunc(c.hashes, h, func(a, b [20]byte) int { return bytes.Compare(a[:], b[:]) })
	if !found {
		i = (i + len(c.hashes) - 1) % len(c.hashes) // the last hash before h; before the first, the chain's last
	}
	return dnsserver.NSEC3{Zone: c.origin, Hash: c.hashes[i], Next: c.hashes[(i+1)%len(c.hashes)]}
}

// nsec3 is the proof for name, which owns no record: for an ancestor of a
// deeper name its own record, proving it has no data; otherwise the closest
// encloser proof (RFC 5155 section 7.2.2): the record matching the nearest
// ancestor that exists, the one covering the name one label below it, and
// the one covering (or, for a wildcard's answer, matching) the wildcard
// there.
func (c denialChain) nsec3(name string) []dnsserver.NSEC3 {
	if c.hashed[name] {
		return []dnsserver.NSEC3{c.nsec3Record(name)}
	}
	encloser, below := name, name
	for !c.hashed[encloser] {
		below = encloser
		var ok bool
		if _, encloser, ok = strings.Cut(encloser, "."); !ok {
			return nil // not under the origin
		}
	}
	var proof []dnsserver.NSEC3
	for _, n := range []string{encloser, below, "*." + encloser} {
		if rec := c.nsec3Record(n); !slices.Contains(proof, rec) {
			proof = append(proof, rec)
		}
	}
	return proof
}

// sign adds the proof of absence $DNSSEC asks for to r, the answer to name:
// for a name that owns no record of its own (one that does not exist, an
// ancestor of a deeper name, or a name a wildcard answers), the NSEC record
// of c that covers it, or its NSEC3 records.
func (z *Zone) sign(r dnsserver.Reply, name string, c denialChain) dnsserver.Reply {
	if z.DNSSEC == "" || r.Drop || r.RCode != dnsmessage.RCodeSuccess && r.RCode != dnsmessage.RCodeNameError {
		return r
	}
	chain := c.names
	i, owner := slices.BinarySearchFunc(chain, name, canonicalCompare)
	if owner {
		return r
	}
	switch z.DNSSEC {
	case "nsec3":
		r.NSEC3 = c.nsec3(name)
	case "nsec":
		// chain[i-1] is the last name before name; the apex sorts first, so
		// i is at least 1. The last record leads back to the apex.
		r.NSEC = []dnsserver.NSEC{{Owner: chain[i-1], Next: chain[i%len(chain)]}}
	}
	return r
}

// transferNames lists the names a transfer of origin gives: every name the
// file defines, except the apex, wildcards and failing names, sorted. A
// zone that defines no other name gives an empty transfer.
func (z *Zone) transferNames(origin string) []string {
	// Not nil when the zone has none: a nil list answers the transfer with
	// no records at all, which a client reads as a refusal (#537).
	names := []string{}
	for rel, e := range z.entries {
		if rel == "" || e.fail != nil {
			continue
		}
		names = append(names, rel+"."+origin)
	}
	slices.Sort(names)
	return names
}

type entry struct {
	a, aaaa []string
	cname   string
	ns, mx  []string // hosts as written (relative or absolute); MX keeps "<pref> <host>"
	srv     []string // "<priority> <weight> <port> <host>", host as written
	https   []string // "<priority> <host> [params]", host as written or "."
	txt     []string
	fail    *dnsserver.Reply // TIMEOUT, SERVFAIL, REFUSED or NXDOMAIN
	failure string           // its type, for the lab score (#529)
}

// hasRecords reports whether e holds any record other than a CNAME.
func (e *entry) hasRecords() bool {
	return len(e.a)+len(e.aaaa)+len(e.ns)+len(e.mx)+len(e.srv)+len(e.https)+len(e.txt) > 0
}

// failure is a type that makes a name fail instead of holding records; a
// new failure is one entry in failures.
type failure struct {
	name  string // upper case
	reply dnsserver.Reply
}

var failures = []failure{
	{"TIMEOUT", dnsserver.Dropped},
	{"SERVFAIL", dnsserver.ServFail},
	{"REFUSED", dnsserver.Refused},
	{"NXDOMAIN", dnsserver.NXDomain},
}

// named is an entry of one of the parser tables: directives, failures and
// recordTypes.
type named interface{ key() string }

func (f failure) key() string    { return f.name }
func (d directive) key() string  { return d.name }
func (r recordType) key() string { return r.name }

// lookup returns the entry of table called name.
func lookup[T named](table []T, name string) (T, bool) {
	for _, t := range table {
		if t.key() == name {
			return t, true
		}
	}
	var zero T
	return zero, false
}

// known lists the names in table, in order, for an "unknown ..." error.
func known[T named](table []T) string {
	names := make([]string, len(table))
	for i, t := range table {
		names[i] = t.key()
	}
	return strings.Join(names, ", ")
}

// Load parses the scenario file at path.
func Load(path string) (*Zone, error) {
	f, err := os.Open(path) //nolint:gosec // the user names the scenario file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	z, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return z, nil
}

// splitLine splits a scenario line into its fields, without the comment a #
// starts. Between double quotes a # is not a comment and spaces do not end
// the field, so a quoted TXT value keeps both (#537); the quotes stay on the
// field. A quote left open is an error.
func splitLine(line string) ([]string, error) {
	var fields []string
	start, quoted := -1, false
	end := func(i int) {
		if start >= 0 {
			fields = append(fields, line[start:i])
			start = -1
		}
	}
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '"':
			quoted = !quoted
			if start < 0 {
				start = i
			}
		case quoted:
		case c == '#':
			end(i)
			return fields, nil
		case c == ' ' || c == '\t' || c == '\r':
			end(i)
		case start < 0:
			start = i
		}
	}
	if quoted {
		return nil, errors.New(`a " is never closed`)
	}
	end(len(line))
	return fields, nil
}

// Parse reads a scenario.
func Parse(r io.Reader) (*Zone, error) {
	z := &Zone{entries: map[string]*entry{}, wildcards: map[string]*entry{}, exists: map[string]bool{"": true}}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		fields, err := splitLine(sc.Text())
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if len(fields) == 0 {
			continue
		}
		if err := z.parseLine(fields); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(z.entries) == 0 && len(z.wildcards) == 0 {
		return nil, fmt.Errorf("no records defined")
	}
	return z, nil
}

// directive is a $NAME line taking one argument; a new directive is one
// entry in directives.
type directive struct {
	name  string                          // upper case, with the $
	usage string                          // shown when the argument is missing
	set   func(z *Zone, arg string) error // parses arg into z
}

var directives = []directive{
	{"$DELAY", "$DELAY <duration>, e.g. $DELAY 20ms", func(z *Zone, arg string) error {
		d, err := time.ParseDuration(arg)
		if err != nil || d < 0 || d > 10*time.Second {
			return fmt.Errorf("bad $DELAY %q: want a duration up to 10s, e.g. 20ms", arg)
		}
		z.Delay = d
		return nil
	}},
	{"$REFUSE-ABOVE", "$REFUSE-ABOVE <queries per second>", func(z *Zone, arg string) error {
		v, err := strconv.Atoi(arg)
		if err != nil || v < 1 {
			return fmt.Errorf("bad $REFUSE-ABOVE %q: want a positive number of queries per second", arg)
		}
		z.RefuseAbove = v
		return nil
	}},
	{"$TRANSFER", "$TRANSFER allow|refuse", func(z *Zone, arg string) error {
		switch strings.ToLower(arg) {
		case "allow":
			z.Transfer = true
		case "refuse":
			z.Transfer = false
		default:
			return fmt.Errorf("bad $TRANSFER %q: want allow or refuse", arg)
		}
		return nil
	}},
	{"$DNSSEC", "$DNSSEC nsec|nsec3|none", func(z *Zone, arg string) error {
		switch a := strings.ToLower(arg); a {
		case "nsec", "nsec3":
			z.DNSSEC = a
		case "none":
			z.DNSSEC = ""
		default:
			return fmt.Errorf("bad $DNSSEC %q: want nsec, nsec3 or none", arg)
		}
		return nil
	}},
}

// recordType is a record a name can hold, with a value; a new type is one
// entry in recordTypes. owner is the name as written, for error messages.
// With rest set, the value is the rest of the line (MX's "10 mail", a TXT
// text with spaces); otherwise it is one field.
type recordType struct {
	name string // upper case
	add  func(e *entry, owner, value string) error
	rest bool
}

var recordTypes = []recordType{
	{name: "A", add: addrRecord("A", netip.Addr.Is4, func(e *entry) *[]string { return &e.a })},
	// The server's own rule: an IPv4-mapped address (::ffff:192.0.2.1) is
	// not served as AAAA, so it is rejected here rather than lost (#371).
	{name: "AAAA", add: addrRecord("AAAA", dnsserver.IsAAAA, func(e *entry) *[]string { return &e.aaaa })},
	{name: "CNAME", add: func(e *entry, owner, value string) error {
		if e.cname != "" || e.hasRecords() {
			return fmt.Errorf("%s: a CNAME cannot be combined with other records", owner)
		}
		target, err := cnameTarget(value)
		if err != nil {
			return err
		}
		e.cname = target
		return nil
	}},
	// A delegation (#194): the name servers of a subzone.
	{name: "NS", add: func(e *entry, owner, value string) error {
		return addHost(e, owner, "NS", value, "", &e.ns)
	}},
	{name: "MX", rest: true, add: func(e *entry, owner, value string) error {
		pref, host, ok := strings.Cut(value, " ")
		if !ok {
			return fmt.Errorf("want <name> MX <preference> <host>")
		}
		// The server's parser, so the record is one it serves (#521).
		if _, err := dnsserver.ParseMX(value); err != nil {
			return err
		}
		return addHost(e, owner, "MX", strings.TrimSpace(host), pref+" ", &e.mx)
	}},
	{name: "SRV", rest: true, add: func(e *entry, owner, value string) error {
		f := strings.Fields(value)
		if len(f) != 4 {
			return fmt.Errorf("want <name> SRV <priority> <weight> <port> <host>")
		}
		// The server's parser, so the record is one it serves (#521).
		if _, err := dnsserver.ParseSRV(value); err != nil {
			return err
		}
		return addHost(e, owner, "SRV", f[3], strings.Join(f[:3], " ")+" ", &e.srv)
	}},
	// An HTTPS record (#438): AliasMode (priority 0) points the name at
	// its host, ServiceMode lists an endpoint with its alpn and port.
	{name: "HTTPS", rest: true, add: func(e *entry, owner, value string) error {
		f := strings.Fields(value)
		if len(f) < 2 {
			return fmt.Errorf("want <name> HTTPS <priority> <host> [alpn=<ids>] [port=<n>]")
		}
		// The parameters are checked as the server will read them.
		if _, err := dnsserver.ParseHTTPS(strings.Join(append([]string{f[0], "."}, f[2:]...), " ")); err != nil {
			return err
		}
		if e.cname != "" {
			return fmt.Errorf("%s: a CNAME cannot be combined with other records", owner)
		}
		if f[1] != "." {
			host, err := cnameTarget(f[1])
			if err != nil || host == "@" {
				return fmt.Errorf("bad HTTPS host %q", f[1])
			}
			f[1] = host
		}
		e.https = append(e.https, strings.Join(f, " "))
		return nil
	}},
	{name: "TXT", rest: true, add: func(e *entry, owner, value string) error {
		if e.cname != "" {
			return fmt.Errorf("%s: a CNAME cannot be combined with other records", owner)
		}
		text, err := txtValue(value)
		if err != nil {
			return fmt.Errorf("%s: %w", owner, err)
		}
		e.txt = append(e.txt, text)
		return nil
	}},
}

// txtValue is the text of a TXT value: unquoted as written, or one or more
// quoted strings, joined as RFC 1035 joins a record's strings, the way a
// zone file writes a long value such as a DKIM key (#604). A quote anywhere
// else is an error, not served as part of the text.
func txtValue(value string) (string, error) {
	if !strings.HasPrefix(value, `"`) {
		if strings.Contains(value, `"`) {
			return "", fmt.Errorf("TXT %s: quote every string of the text, or none", value)
		}
		return value, nil
	}
	var b strings.Builder
	for rest := value; rest != ""; {
		s, ok := strings.CutPrefix(rest, `"`)
		if !ok {
			return "", fmt.Errorf("TXT %s: quote every string of the text, or none", value)
		}
		text, after, ok := strings.Cut(s, `"`)
		if !ok {
			return "", fmt.Errorf(`TXT %s: a " is never closed`, value)
		}
		b.WriteString(text)
		rest = strings.TrimLeft(after, " \t")
	}
	return b.String(), nil
}

// addHost appends a record whose value is a host name, relative to the
// scanned domain or absolute with a trailing dot, to list; prefix (MX's
// preference) is kept in front of it.
func addHost(e *entry, owner, typ, value, prefix string, list *[]string) error {
	if e.cname != "" {
		return fmt.Errorf("%s: a CNAME cannot be combined with other records", owner)
	}
	host, err := cnameTarget(value)
	if err != nil || host == "@" {
		return fmt.Errorf("bad %s host %q", typ, value)
	}
	*list = append(*list, prefix+host)
	return nil
}

// addrRecord returns the parser for an address record of type typ whose
// addresses satisfy ok and are kept in the list list returns.
func addrRecord(typ string, ok func(netip.Addr) bool, list func(*entry) *[]string) func(e *entry, owner, value string) error {
	return func(e *entry, owner, value string) error {
		ip, err := netip.ParseAddr(value)
		if err != nil || !ok(ip) {
			return fmt.Errorf("bad %s address %q", typ, value)
		}
		if e.cname != "" {
			return fmt.Errorf("%s: a CNAME cannot be combined with other records", owner)
		}
		l := list(e)
		*l = append(*l, ip.String())
		return nil
	}
}

func (z *Zone) parseLine(fields []string) error {
	if strings.HasPrefix(fields[0], "$") {
		return z.parseDirective(fields)
	}
	return z.parseRecord(fields)
}

func (z *Zone) parseDirective(fields []string) error {
	d, ok := lookup(directives, strings.ToUpper(fields[0]))
	if !ok {
		return fmt.Errorf("unknown directive %s (known: %s)", fields[0], known(directives))
	}
	if len(fields) != 2 {
		return fmt.Errorf("want %s", d.usage)
	}
	return d.set(z, fields[1])
}

func (z *Zone) parseRecord(fields []string) error {
	if len(fields) < 2 {
		return fmt.Errorf("want <name> <type> [value]")
	}
	if strings.EqualFold(fields[1], "PTR") {
		return z.parsePTR(fields)
	}
	e, err := z.entryFor(fields[0])
	if err != nil {
		return err
	}

	typ := strings.ToUpper(fields[1])
	if f, ok := lookup(failures, typ); ok {
		if len(fields) != 2 {
			return fmt.Errorf("%s takes no value", typ)
		}
		if e.fail != nil || e.cname != "" || e.hasRecords() {
			return fmt.Errorf("%s: a failure cannot be combined with other records for the same name", fields[0])
		}
		e.fail, e.failure = &f.reply, f.name
		return nil
	}
	rt, ok := lookup(recordTypes, typ)
	if !ok {
		return fmt.Errorf("unknown type %s (known: %s, %s)", fields[1], known(recordTypes), known(failures))
	}
	if len(fields) < 3 || (len(fields) > 3 && !rt.rest) {
		return fmt.Errorf("want <name> %s <value>", typ)
	}
	if e.fail != nil {
		return fmt.Errorf("%s: already defined as a failure", fields[0])
	}
	return rt.add(e, fields[0], strings.Join(fields[2:], " "))
}

// parsePTR reads "<address> PTR <host>": the reverse DNS of an address,
// which is owned by no name in the zone (#436).
func (z *Zone) parsePTR(fields []string) error {
	if len(fields) != 3 {
		return fmt.Errorf("want <address> PTR <host>")
	}
	rev, err := dns.ReverseName(fields[0])
	if err != nil {
		return fmt.Errorf("bad PTR address %q: the owner of a PTR record is an IPv4 or IPv6 address", fields[0])
	}
	host, err := cnameTarget(fields[2])
	if err != nil || host == "@" {
		return fmt.Errorf("bad PTR host %q", fields[2])
	}
	if z.ptr == nil {
		z.ptr = map[string][]string{}
	}
	z.ptr[rev] = append(z.ptr[rev], host)
	return nil
}

// entryFor returns the entry for the name as written in the file, creating
// it, and marks the name and its ancestors as existing.
func (z *Zone) entryFor(raw string) (*entry, error) {
	name, wild, err := parseName(raw)
	if err != nil {
		return nil, err
	}
	table := z.entries
	if wild {
		table = z.wildcards
	}
	e := table[name]
	if e == nil {
		e = &entry{}
		table[name] = e
		if !wild {
			z.order = append(z.order, name)
		}
	}
	// A name exists with all its ancestors; *.dev makes dev exist too.
	for n := name; ; n = parent(n) {
		z.exists[n] = true
		if n == "" {
			break
		}
	}
	return e, nil
}

// cnameTarget validates a CNAME value: "@" (the scanned domain itself), a
// name relative to it, or an absolute name ending in a dot. Wildcards and
// malformed labels are rejected rather than served as a bogus target such as
// "@.example.com" (#115).
func cnameTarget(value string) (string, error) {
	value = strings.ToLower(value)
	if value == "@" {
		return value, nil
	}
	for _, label := range strings.Split(strings.TrimSuffix(value, "."), ".") {
		if label == "" || len(label) > 63 || strings.ContainsAny(label, "*@ ") {
			return "", fmt.Errorf("bad CNAME target %q", value)
		}
		// A target in the zone is a name the scan may be led to, so it
		// follows the scanner's label rule as owner names do (#604).
		if !strings.HasSuffix(value, ".") && !wordlist.ValidLabel(label) {
			return "", fmt.Errorf("bad CNAME target %q: not a name a scan can query", value)
		}
	}
	return value, nil
}

// parseName returns the relative name and whether it is a wildcard; for
// *.dev the name returned is the wildcard's parent, dev.
func parseName(s string) (string, bool, error) {
	s = strings.ToLower(s)
	if s == "@" {
		return "", false, nil
	}
	if strings.HasSuffix(s, ".") {
		return "", false, fmt.Errorf("%s: names are relative to the scanned domain; drop the trailing dot", s)
	}
	wild := false
	if s == "*" {
		return "", true, nil
	}
	if rest, ok := strings.CutPrefix(s, "*."); ok {
		s, wild = rest, true
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || strings.ContainsAny(label, "*@ ") {
			return "", false, fmt.Errorf("bad name %q", s)
		}
		// A name the scanner's label rule refuses can never be queried, so
		// the lab score would count it missed whatever the settings (#604).
		if !wordlist.ValidLabel(label) {
			return "", false, fmt.Errorf("bad name %q: not a name a scan can query", s)
		}
	}
	return s, wild, nil
}

func parent(name string) string {
	_, rest, ok := strings.Cut(name, ".")
	if !ok {
		return ""
	}
	return rest
}

// Answer returns the reply for a name relative to the scanned domain ("" is
// the domain itself). origin is the scanned domain, used to resolve
// relative CNAME targets.
func (z *Zone) Answer(rel, origin string) dnsserver.Reply {
	e, ok := z.lookup(rel)
	if !ok {
		return dnsserver.NXDomain
	}
	if e == nil {
		return dnsserver.Reply{} // NODATA: a deeper name exists
	}
	if e.fail != nil {
		return *e.fail
	}
	if e.cname == "" {
		r := dnsserver.Reply{A: e.a, AAAA: e.aaaa, TXT: e.txt}
		for _, h := range e.ns {
			r.NS = append(r.NS, absolute(h, origin))
		}
		for _, v := range e.mx {
			pref, h, _ := strings.Cut(v, " ")
			r.MX = append(r.MX, pref+" "+absolute(h, origin))
		}
		for _, v := range e.srv {
			if i := strings.LastIndexByte(v, ' '); i >= 0 {
				r.SRV = append(r.SRV, v[:i+1]+absolute(v[i+1:], origin))
			}
		}
		for _, v := range e.https {
			f := strings.Fields(v)
			if f[1] != "." {
				f[1] = absolute(f[1], origin)
			}
			r.HTTPS = append(r.HTTPS, strings.Join(f, " "))
		}
		return r
	}
	target := absolute(e.cname, origin)
	r := dnsserver.Reply{CNAME: target}
	// Follow in-zone targets, through further CNAMEs and wildcards, as the
	// recursive resolver the server stands in for does (#371), and answer
	// with the addresses at the end of the chain. A loop or a chain longer
	// than maxCNAMEChain ends without addresses.
	seen := map[string]bool{rel: true}
	for range maxCNAMEChain {
		t, ok := relative(target, origin)
		if !ok || seen[t] {
			break
		}
		seen[t] = true
		te, _ := z.lookup(t)
		if te == nil || te.fail != nil {
			break
		}
		if te.cname == "" {
			r.A, r.AAAA = te.a, te.aaaa
			break
		}
		target = absolute(te.cname, origin)
		r.Chain = append(r.Chain, target)
	}
	return r
}

// maxCNAMEChain bounds how many in-zone aliases Answer follows.
const maxCNAMEChain = 8

// lookup returns the entry answering rel: its own, or a wildcard's (RFC
// 4592: at the closest existing ancestor). A nil entry with ok true is a
// name that exists only as an ancestor of a deeper one (NODATA); ok false is
// NXDOMAIN.
func (z *Zone) lookup(rel string) (e *entry, ok bool) {
	if e := z.entries[rel]; e != nil || z.exists[rel] {
		return e, true
	}
	enc := parent(rel)
	for !z.exists[enc] {
		enc = parent(enc)
	}
	e = z.wildcards[enc]
	return e, e != nil
}

// absolute resolves a target as written in the file (a CNAME target, an NS
// or MX host) against origin: "@" is origin, a name ending in a dot is
// absolute, any other is relative to origin. The result has no trailing dot.
func absolute(target, origin string) string {
	switch {
	case target == "@":
		target = origin
	case !strings.HasSuffix(target, "."):
		target += "." + origin
	}
	return strings.TrimSuffix(target, ".")
}

// relative returns name relative to origin, if name is origin or under it.
func relative(name, origin string) (string, bool) {
	if name == origin {
		return "", true
	}
	rel, ok := strings.CutSuffix(name, "."+origin)
	return rel, ok
}

// delegation is a subzone the scenario delegates (a name below the apex
// with NS records): its absolute name and name servers.
type delegation struct {
	zone  string
	hosts []string
}

// reply is the answer for a name in a delegation none of whose name servers
// exist (#406). A recursive resolver, which the server stands in for when
// asked to recurse, cannot reach any of them and answers SERVFAIL; asked
// without recursion, the server answers as the parent zone's server does,
// with a referral to them.
func (d delegation) reply(recursive bool) dnsserver.Reply {
	if recursive {
		return dnsserver.ServFail
	}
	return dnsserver.Reply{Referral: d.hosts, ReferralZone: d.zone}
}

// danglingDelegation returns the delegation rel is at or under, the one
// closest to the apex, when none of its name servers has an address in the
// scenario: a fully dangling delegation (#406). A delegation with one name
// server that answers is served as before, its NS records answered from the
// scenario.
func (z *Zone) danglingDelegation(rel, origin string) (delegation, bool) {
	var cut *entry
	cutName := ""
	for n := rel; n != ""; n = parent(n) {
		if e := z.entries[n]; e != nil && e.fail == nil && len(e.ns) > 0 {
			cut, cutName = e, n
		}
	}
	if cut == nil {
		return delegation{}, false
	}
	d := delegation{zone: cutName + "." + origin}
	for _, h := range cut.ns {
		host := absolute(h, origin)
		if t, ok := relative(host, origin); ok {
			if e, _ := z.lookup(t); e != nil && e.fail == nil && len(e.a)+len(e.aaaa) > 0 {
				return delegation{}, false // a name server that answers
			}
		}
		d.hosts = append(d.hosts, host)
	}
	return d, true
}

// Handler answers queries for any of origins (the scanned domains) from the
// zone, applying $DELAY and $REFUSE-ABOVE. Other names are NXDOMAIN.
func (z *Zone) Handler(origins []string) dnsserver.Handler {
	var mu sync.Mutex
	var window time.Time
	var inWindow int
	chains := map[string]denialChain{}
	if z.DNSSEC != "" {
		for _, o := range origins {
			chains[o] = z.denialChain(o)
		}
	}
	return func(q dnsserver.Query) dnsserver.Reply {
		if z.RefuseAbove > 0 {
			mu.Lock()
			now := time.Now()
			if now.Sub(window) >= time.Second {
				window, inWindow = now, 0
			}
			inWindow++
			over := inWindow > z.RefuseAbove
			mu.Unlock()
			if over {
				return dnsserver.Refused
			}
		}
		if hosts, ok := z.ptr[q.Name]; ok && len(origins) > 0 {
			// The reverse DNS of an address (#436); a relative host is
			// under the first scanned domain.
			r := dnsserver.Reply{Delay: z.Delay}
			if q.Type == dnsmessage.TypePTR {
				for _, h := range hosts {
					r.PTR = append(r.PTR, absolute(h, origins[0]))
				}
			}
			return r
		}
		r := dnsserver.NXDomain
		best := -1
		for _, o := range origins {
			if rel, ok := relative(q.Name, o); ok && len(o) > best {
				best = len(o)
				r = z.Answer(rel, o)
				if q.Type != dnsmessage.TypeAXFR {
					r = z.sign(r, q.Name, chains[o])
				}
				if q.Type != dnsmessage.TypeAXFR {
					if d, ok := z.danglingDelegation(rel, o); ok {
						r = d.reply(q.Recursive)
					}
				}
				if q.Type == dnsmessage.TypeAXFR {
					switch {
					case rel != "":
						r = dnsserver.Refused // transfers are of the zone
					case z.Transfer:
						r.Transfer = z.transferNames(o)
					default:
						r = dnsserver.Refused
					}
				}
			}
		}
		if !r.Drop {
			r.Delay = z.Delay
		}
		return r
	}
}
