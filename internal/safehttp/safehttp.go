// Package safehttp builds HTTP clients that only connect to public addresses.
// The check runs at dial time on the resolved address, so it also defeats DNS
// rebinding and applies to every redirect hop.
package safehttp

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// MaxRedirects is how many redirects a client from NewClient follows.
const MaxRedirects = 3

var blocked = mustPrefixes(
	// IPv4
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	// IPv6
	"::/96", "2001::/32", "2001:db8::/32", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "100::/64",
)

var globalV6 = netip.MustParsePrefix("2000::/3")

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// IsPublic reports whether ip is a public unicast address.
func IsPublic(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if ip.Is6() && !globalV6.Contains(ip) {
		return false
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Guard is meant for net.Dialer.Control: it runs after DNS resolution on the
// address actually dialled and rejects non-public targets.
func Guard(network, address string) error {
	if network != "tcp4" && network != "tcp6" && network != "tcp" {
		return errors.New("safehttp: network not allowed")
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !IsPublic(ap.Addr()) {
		return errors.New("safehttp: target address not allowed")
	}
	return nil
}

// GuardWeb is Guard that also allows only the ports 80 and 443.
func GuardWeb(network, address string) error {
	if err := Guard(network, address); err != nil {
		return err
	}
	if ap, _ := netip.ParseAddrPort(address); ap.Port() != 80 && ap.Port() != 443 {
		return errors.New("safehttp: port not allowed")
	}
	return nil
}

// NewClient returns a client for untrusted URLs: public addresses on ports 80
// and 443 only, no proxy, at most MaxRedirects redirects (each hop is dialled
// through the guard) and no https to http downgrade.
func NewClient(timeout time.Duration) *http.Client {
	d := &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, _ syscall.RawConn) error { return GuardWeb(network, address) },
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           d.DialContext,
			TLSHandshakeTimeout:   timeout,
			ResponseHeaderTimeout: timeout,
			DisableKeepAlives:     true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > MaxRedirects {
				return errors.New("too many redirects")
			}
			if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("redirect from https to http")
			}
			return nil
		},
	}
}
