//go:build windows

package sysdns

import (
	"errors"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Server returns the first DNS server of the preferred network adapter that
// is up, as ip:53.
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

// firstServer returns the first DNS server of the adapter that is up with
// the lowest interface metric, the one Windows prefers. The site-local
// fec0:0:0:ffff::1-3 addresses Windows lists when IPv6 has no server
// configured are skipped, as Go's own resolver skips them.
func firstServer(a *windows.IpAdapterAddresses) (string, error) {
	best, bestMetric := "", uint32(0)
	for ; a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp {
			continue
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			ip := d.Address.IP()
			if ip == nil || ip.IsUnspecified() || isDefaultSiteLocal(ip) {
				continue
			}
			metric := a.Ipv4Metric
			if ip.To4() == nil {
				metric = a.Ipv6Metric
			}
			if best == "" || metric < bestMetric {
				best, bestMetric = net.JoinHostPort(ip.String(), "53"), metric
			}
			break // the adapter's first server is the one it uses
		}
	}
	if best == "" {
		return "", errors.New("no network adapter that is up has a DNS server")
	}
	return best, nil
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
