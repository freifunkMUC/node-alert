package safehttp

import (
	"net/netip"
	"testing"
)

func TestIsPublic(t *testing.T) {
	for s, want := range map[string]bool{"8.8.8.8": true, "10.0.0.1": false, "127.0.0.1": false, "::1": false, "2606:4700:4700::1111": true, "::ffff:10.0.0.1": false} {
		if got := IsPublic(netip.MustParseAddr(s)); got != want {
			t.Errorf("IsPublic(%s) = %v", s, got)
		}
	}
}

func TestGuard(t *testing.T) {
	for addr, ok := range map[string]bool{"8.8.8.8:443": true, "127.0.0.1:80": false, "10.0.0.1:443": false} {
		if err := Guard("tcp4", addr); (err == nil) != ok {
			t.Errorf("Guard(%s) = %v", addr, err)
		}
	}
	if Guard("unix", "8.8.8.8:1") == nil {
		t.Error("network must be checked")
	}
}
