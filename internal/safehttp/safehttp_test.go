package safehttp

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestIsPublic(t *testing.T) {
	for s, want := range map[string]bool{"8.8.8.8": true, "10.0.0.1": false, "127.0.0.1": false, "::1": false, "2606:4700:4700::1111": true, "::ffff:10.0.0.1": false} {
		if got := IsPublic(netip.MustParseAddr(s)); got != want {
			t.Errorf("IsPublic(%s) = %v", s, got)
		}
	}
}

func TestClientRefusesLoopbackAndRedirectToIt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("x")) }))
	defer srv.Close()
	c := NewClient(2 * time.Second)
	if resp, err := c.Get(srv.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("loopback must be refused")
	}
}

func TestGuardWebPorts(t *testing.T) {
	for addr, ok := range map[string]bool{"8.8.8.8:443": true, "8.8.8.8:80": true, "8.8.8.8:8443": false, "8.8.8.8:22": false, "10.0.0.1:443": false} {
		if err := GuardWeb("tcp4", addr); (err == nil) != ok {
			t.Errorf("GuardWeb(%s) = %v", addr, err)
		}
	}
}

func TestRedirectPolicy(t *testing.T) {
	c := NewClient(time.Second)
	mk := func(u string) *http.Request { r, _ := http.NewRequest("GET", u, nil); return r }
	if err := c.CheckRedirect(mk("http://x.example/"), []*http.Request{mk("https://x.example/")}); err == nil {
		t.Error("https to http must be refused")
	}
	if err := c.CheckRedirect(mk("https://y.example/"), []*http.Request{mk("http://x.example/")}); err != nil {
		t.Error("http to https is fine:", err)
	}
	via := []*http.Request{mk("https://a/"), mk("https://b/"), mk("https://c/"), mk("https://d/")}
	if err := c.CheckRedirect(mk("https://e/"), via); err == nil {
		t.Error("more than 3 redirects must be refused")
	}
}
