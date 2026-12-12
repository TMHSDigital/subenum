//go:build !windows

package sysdns

import (
	"fmt"
	"os"
)

// resolvConf is the file read; tests do not change it.
const resolvConf = "/etc/resolv.conf"

// Server returns the system resolvers, up to three nameservers of
// resolv.conf, as a -dns-server list of ip:53 (#591).
func Server() (string, error) {
	f, err := os.Open(resolvConf)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", resolvConf, err)
	}
	defer func() { _ = f.Close() }()
	addr, err := parseResolvConf(f)
	if err != nil {
		return "", fmt.Errorf("%s: %w", resolvConf, err)
	}
	return addr, nil
}
