//go:build windows

package sysdns

import (
	"errors"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Server returns the DNS servers of the network adapters that are up, the
// preferred adapter's first, as a -dns-server list of ip:53 (#591).
func Server() (string, error) {
	size := uint32(15000)
	var buf []byte
	for range 3 {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_SKIP_UNICAST|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_FRIENDLY_NAME,
			0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size) //nolint:gosec // the buffer GetAdaptersAddresses fills
		if err == nil {
			return firstServer((*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))) //nolint:gosec // as above
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			return "", fmt.Errorf("reading the network adapters' DNS servers: %w", err)
		}
	}
	return "", errors.New("reading the network adapters' DNS servers: the list kept growing")
}

// firstServer returns the DNS servers of the adapters that are up as a
// -dns-server list (see pick): those of the adapter with the lowest
// interface metric, the one Windows prefers, first, each adapter's in its
// own order. The site-local fec0:0:0:ffff::1-3 addresses Windows lists
// when IPv6 has no server configured are skipped, as Go's own resolver
// skips them.
func firstServer(a *windows.IpAdapterAddresses) (string, error) {
	var cands []candidate
	for ; a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp {
			continue
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			ip := d.Address.IP()
			if ip == nil || isDefaultSiteLocal(ip) {
				continue
			}
			metric := a.Ipv4Metric
			if ip.To4() == nil {
				metric = a.Ipv6Metric
			}
			cands = append(cands, candidate{ip: ip, metric: metric})
		}
	}
	list := pick(cands)
	if list == "" {
		return "", errors.New("no network adapter that is up has a DNS server")
	}
	return list, nil
}

// isDefaultSiteLocal reports whether ip is fec0:0:0:ffff::1, ::2 or ::3.
func isDefaultSiteLocal(ip net.IP) bool {
	ip6 := ip.To16()
	if ip.To4() != nil || ip6 == nil {
		return false
	}
	prefix := net.IP{0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0}
	return ip6[15] >= 1 && ip6[15] <= 3 && append(ip6[:15:15], 0).Equal(prefix)
}
