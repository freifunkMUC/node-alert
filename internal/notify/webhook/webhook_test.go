package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestIsPublic(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8": true, "1.1.1.1": true, "93.184.216.34": true, "2606:4700:4700::1111": true, "2a00:1450:4001::1": true,
		"0.0.0.0": false, "0.1.2.3": false, "10.1.2.3": false, "127.0.0.1": false, "127.255.0.1": false,
		"169.254.169.254": false, "172.16.0.1": false, "172.31.255.255": false, "172.32.0.1": true,
		"192.168.1.1": false, "100.64.0.1": false, "100.127.255.255": false, "100.128.0.1": true,
		"192.0.0.1": false, "192.0.2.1": false, "198.18.0.1": false, "198.19.255.255": false,
		"198.51.100.7": false, "203.0.113.9": false, "224.0.0.1": false, "239.255.255.255": false,
		"240.0.0.1": false, "255.255.255.255": false,
		"::": false, "::1": false, "fc00::1": false, "fd12::1": false, "fe80::1": false, "ff02::1": false,
		"2001:db8::1": false, "64:ff9b::808:808": false, "64:ff9b:1::1": false, "2002:808:808::": false,
		"100::1": false, "::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false, "::ffff:8.8.8.8": true,
		"::8.8.8.8": false, "2001:0:4136:e378:8000:63bf:3fff:fdd2": false, "fe80::1%eth0": false,
	}
	for s, want := range cases {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if got := isPublic(ip); got != want {
			t.Errorf("isPublic(%s) = %v, want %v", s, got, want)
		}
	}
	if isPublic(netip.Addr{}) {
		t.Error("invalid addr must not be public")
	}
}

func TestValidateAddress(t *testing.T) {
	ctx := context.Background()
	s := New(Config{ExtraPorts: []int{8443}}, quiet)
	good := map[string]string{
		"https://8.8.8.8/hook":                         "https://8.8.8.8/hook",
		"  HTTPS://[2606:4700:4700::1111]:8443/x?a=b ": "https://[2606:4700:4700::1111]:8443/x?a=b",
	}
	for in, want := range good {
		got, err := s.ValidateAddress(ctx, in)
		if err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	bad := []string{
		"", "not a url", "http://8.8.8.8/", "ftp://8.8.8.8/", "//8.8.8.8/x", "8.8.8.8/x",
		"https://user:pw@8.8.8.8/", "https://u@8.8.8.8/", "https://8.8.8.8/#frag", "https://8.8.8.8/#",
		"https:///path", "https://127.0.0.1/", "https://10.0.0.1/", "https://[::1]/", "https://[::ffff:127.0.0.1]/",
		"https://169.254.169.254/latest", "https://localhost/", "https://localhost:8080/", "https://8.8.8.8:0/",
		"https://8.8.8.8:99999/", "https://8.8.8.8:8080/", "https://8.8.8.8:22/", "http://8.8.8.8:80/", "https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/", "https://" + strings.Repeat("a", 2100) + ".example/",
		"https://[fe80::1%25eth0]/", "mailto:a@b.c",
	}
	for _, in := range bad {
		_, err := s.ValidateAddress(ctx, in)
		if !errors.Is(err, core.ErrInvalidAddress) {
			t.Errorf("%q: want ErrInvalidAddress, got %v", in, err)
		}
	}
	h := New(Config{AllowHTTP: true}, quiet)
	if got, err := h.ValidateAddress(ctx, "http://8.8.8.8/x"); err != nil || got != "http://8.8.8.8/x" {
		t.Errorf("AllowHTTP: %q %v", got, err)
	}
	if _, err := h.ValidateAddress(ctx, "http://127.0.0.1/x"); err == nil {
		t.Error("AllowHTTP must not allow private")
	}
	if _, err := h.ValidateAddress(ctx, "http://8.8.8.8:80/x"); err != nil {
		t.Errorf("port 80 with AllowHTTP: %v", err)
	}
	p := New(Config{AllowPrivate: true, AllowHTTP: true}, quiet)
	if _, err := p.ValidateAddress(ctx, "http://127.0.0.1:1/x"); err != nil {
		t.Errorf("AllowPrivate: %v", err)
	}
}

func TestPrepare(t *testing.T) {
	s := New(Config{}, quiet)
	r := core.Recipient{}
	_ = s.Prepare(context.Background(), &r)
	if len(r.Secret) != 43 {
		t.Fatalf("secret %q", r.Secret)
	}
	old := r.Secret
	_ = s.Prepare(context.Background(), &r)
	if r.Secret != old {
		t.Fatal("secret changed")
	}
}

func TestSend(t *testing.T) {
	var gotBody []byte
	var gotHdr http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotHdr = r.Header.Clone()
		if r.Method != "POST" {
			t.Errorf("method %s", r.Method)
		}
		_, _ = w.Write([]byte(strings.Repeat("x", 200<<10)))
	}))
	defer srv.Close()
	s := New(Config{AllowPrivate: true}, quiet)
	fixed := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return fixed }
	r := core.Recipient{Channel: core.ChannelWebhook, Address: srv.URL + "/h?k=secret", Secret: "s3cret"}
	seen := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	m := core.Message{
		Kind: core.EventOffline, Subject: "Sub", Text: "Text",
		Node:  &core.Node{ID: "aa0000000001", Hostname: "host", Domain: "dom", LastSeen: seen},
		Since: seen, ActionURL: "https://x/manage/t",
	}
	if err := s.Send(context.Background(), r, m); err != nil {
		t.Fatal(err)
	}
	ts := strconv.FormatInt(fixed.Unix(), 10)
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write([]byte(ts + "." + string(gotBody)))
	if gotHdr.Get("X-Node-Alert-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Error("bad signature")
	}
	for k, v := range map[string]string{
		"Content-Type": "application/json", "User-Agent": "node-alert",
		"X-Node-Alert-Event": "offline", "X-Node-Alert-Timestamp": ts,
	} {
		if gotHdr.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, gotHdr.Get(k), v)
		}
	}
	var p map[string]any
	if err := json.Unmarshal(gotBody, &p); err != nil {
		t.Fatal(err)
	}
	n := p["node"].(map[string]any)
	if p["event"] != "offline" || p["subject"] != "Sub" || p["text"] != "Text" || p["since"] != "2026-12-11T09:00:00Z" ||
		p["timestamp"] != "2026-12-11T10:00:00Z" || p["action_url"] != "https://x/manage/t" ||
		n["id"] != "aa0000000001" || n["hostname"] != "host" || n["domain"] != "dom" || n["last_seen"] != "2026-12-11T09:00:00Z" {
		t.Errorf("payload %s", gotBody)
	}

	if err := s.Send(context.Background(), r, core.Message{Kind: core.EventTest}); err != nil {
		t.Fatal(err)
	}
	p = nil
	_ = json.Unmarshal(gotBody, &p)
	if v, ok := p["node"]; !ok || v != nil {
		t.Error("node must be null")
	}
	if v, ok := p["since"]; !ok || v != nil {
		t.Error("since must be null")
	}
}

func TestSendStatusAndRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("redirect was followed")
	}))
	defer target.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) })
	mux.HandleFunc("/fail", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	s := New(Config{AllowPrivate: true}, quiet)
	for _, path := range []string{"/redir", "/fail"} {
		err := s.Send(context.Background(), core.Recipient{Address: srv.URL + path + "?token=SECRET", Secret: "x"}, core.Message{})
		if err == nil {
			t.Errorf("%s: want error", path)
			continue
		}
		if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), srv.URL) {
			t.Errorf("%s: leak: %v", path, err)
		}
	}
}

func TestSendBlockedAtDial(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()
	s := New(Config{}, quiet)
	err := s.Send(context.Background(), core.Recipient{Address: srv.URL + "/p?token=SECRET", Secret: "x"}, core.Message{})
	if err == nil {
		t.Fatal("loopback must be refused")
	}
	if hit {
		t.Fatal("server was contacted")
	}
	if err.Error() != "webhook: connection failed" {
		t.Errorf("unexpected error: %v", err)
	}
	if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), srv.URL) {
		t.Errorf("leak: %v", err)
	}
}

func TestSendTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer srv.Close()
	s := New(Config{AllowPrivate: true, Timeout: 100 * time.Millisecond}, quiet)
	if err := s.Send(context.Background(), core.Recipient{Address: srv.URL}, core.Message{}); err == nil {
		t.Fatal("want timeout")
	} else if err.Error() != "webhook: timeout" {
		t.Errorf("error %q", err)
	}
}

func TestForget(t *testing.T) {
	if err := New(Config{}, quiet).Forget(context.Background(), core.Recipient{}); err != nil {
		t.Fatal(err)
	}
}

func TestDialPortGuard(t *testing.T) {
	s := New(Config{}, quiet)
	for _, c := range []struct {
		scheme, port string
		want         bool
	}{{"https", "", true}, {"https", "443", true}, {"https", "8080", false}, {"http", "", false}, {"http", "80", false}, {"https", "x", false}} {
		if got := s.portAllowed(c.scheme, c.port); got != c.want {
			t.Errorf("%s %q = %v", c.scheme, c.port, got)
		}
	}
	if !New(Config{AllowHTTP: true}, quiet).portAllowed("http", "") {
		t.Error("80 with AllowHTTP")
	}
}

func TestSendCleansNode(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	s := New(Config{AllowPrivate: true}, quiet)
	r := core.Recipient{Channel: core.ChannelWebhook, Address: srv.URL, Secret: "s"}
	m := core.Message{Kind: core.EventOffline, Node: &core.Node{
		ID: "aa0000000001", Hostname: "h\nhttp://evil.example/x", Domain: "d1\r\n", LastSeen: time.Now(),
	}}
	if err := s.Send(context.Background(), r, m); err != nil {
		t.Fatal(err)
	}
	var p struct {
		Node struct{ Hostname, Domain string }
	}
	if err := json.Unmarshal(gotBody, &p); err != nil {
		t.Fatal(err)
	}
	if p.Node.Hostname != "h http---evil.example-x" || p.Node.Domain != "d1" {
		t.Errorf("node = %+v", p.Node)
	}
}

func TestSendUpdatePayload(t *testing.T) {
	var gotBody []byte
	var event string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		event = r.Header.Get("X-Node-Alert-Event")
	}))
	defer srv.Close()
	s := New(Config{AllowPrivate: true}, quiet)
	r := core.Recipient{Channel: core.ChannelWebhook, Address: srv.URL, Secret: "s"}
	m := core.Message{Kind: core.EventUpdate, Node: &core.Node{ID: "aa0000000001", LastSeen: time.Now()},
		Update: &core.UpdateInfo{Current: "v2025.12.3", Available: "v2026.11.3-parker15", Branch: "parker"}}
	if err := s.Send(context.Background(), r, m); err != nil {
		t.Fatal(err)
	}
	var p struct {
		Event  string
		Update struct{ Current, Available, Branch string }
	}
	if err := json.Unmarshal(gotBody, &p); err != nil {
		t.Fatal(err)
	}
	if event != "update" || p.Event != "update" || p.Update.Current != "v2025.12.3" || p.Update.Available != "v2026.11.3-parker15" || p.Update.Branch != "parker" {
		t.Errorf("payload %s", gotBody)
	}
	// Other events carry no update object.
	if err := s.Send(context.Background(), r, core.Message{Kind: core.EventTest}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(gotBody), `"update"`) {
		t.Errorf("update key in %s", gotBody)
	}
}
