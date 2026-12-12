// Package sysdns finds the DNS resolvers the operating system is set up to
// use, for -dns-server system (#530): the nameservers of /etc/resolv.conf
// on Unix, the DNS servers of the network adapters that are up on Windows,
// as a -dns-server list of up to three so one that is down is failed over
// (#591).
package sysdns

import (
	"bufio"
	"cmp"
	"errors"
	"io"
	"net"
	"slices"
	"strings"

	"github.com/TMHSDigital/subenum/internal/validate"
)

// Name is the -dns-server value that selects the system resolver.
const Name = "system"

// Is reports whether a -dns-server value selects the system resolver.
func Is(value string) bool { return strings.EqualFold(strings.TrimSpace(value), Name) }

// errNone is returned when the configuration names no usable resolver.
var errNone = errors.New("no nameserver line with an IP address")

// parseResolvConf returns the nameservers of a resolv.conf, in order, as a
// -dns-server list of ip:53. A nameserver with a zone (fe80::1%eth0) is
// skipped: the scan's resolver address takes a plain IP.
func parseResolvConf(r io.Reader) (string, error) {
	var servers []candidate
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if ip := net.ParseIP(fields[1]); ip != nil {
			servers = append(servers, candidate{ip: ip})
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if list := pick(servers); list != "" {
		return list, nil
	}
	return "", errNone
}

// candidate is one DNS server the system names, with the metric of the
// interface it is reached through (0 on Unix, where the order is the file's).
type candidate struct {
	ip     net.IP
	metric uint32
}

// pick returns the usable candidates as a -dns-server list of ip:53, lowest
// metric first and otherwise in order, at most validate.MaxDNSServers and
// each once. An IPv6 link-local server is skipped: without its interface
// zone it cannot be dialed (#591).
func pick(cands []candidate) string {
	cands = slices.Clone(cands)
	slices.SortStableFunc(cands, func(a, b candidate) int { return cmp.Compare(a.metric, b.metric) })
	var out []string
	for _, c := range cands {
		// IPv4 link-local stays: 169.254.169.253 is a cloud VPC's resolver.
		if c.ip == nil || c.ip.IsUnspecified() || (c.ip.To4() == nil && c.ip.IsLinkLocalUnicast()) {
			continue
		}
		addr := net.JoinHostPort(c.ip.String(), "53")
		if slices.Contains(out, addr) {
			continue
		}
		if out = append(out, addr); len(out) == validate.MaxDNSServers {
			break
		}
	}
	return strings.Join(out, ",")
}
