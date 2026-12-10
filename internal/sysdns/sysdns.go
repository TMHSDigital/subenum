// Package sysdns finds the DNS resolver the operating system is set up to
// use, for -dns-server system (#530): the first nameserver of
// /etc/resolv.conf on Unix, the first DNS server of a network adapter that
// is up on Windows.
package sysdns

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strings"
)

// Name is the -dns-server value that selects the system resolver.
const Name = "system"

// Is reports whether a -dns-server value selects the system resolver.
func Is(value string) bool { return strings.EqualFold(strings.TrimSpace(value), Name) }

// errNone is returned when the configuration names no usable resolver.
var errNone = errors.New("no nameserver line with an IP address")

// parseResolvConf returns the first nameserver of a resolv.conf as ip:53.
// A nameserver with a zone (fe80::1%eth0) is skipped: the scan's resolver
// address takes a plain IP.
func parseResolvConf(r io.Reader) (string, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if ip := net.ParseIP(fields[1]); ip != nil {
			return net.JoinHostPort(ip.String(), "53"), nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", errNone
}
