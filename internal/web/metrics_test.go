package web

import (
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
	"github.com/freifunkMUC/node-alert/internal/promtext"
)

func (e *env) scrape(tok, ip string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/metrics", nil)
	r.RemoteAddr = ip + ":1"
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

var tokRe = regexp.MustCompile(`<code class="secret">([^<]+)</code>`)

func newScrapeToken(t *testing.T, e *env, loc string) string {
	t.Helper()
	w := e.code(t, "POST", loc+"/scrape", nil, 200)
	m := tokRe.FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatalf("no token on page: %s", w.Body.String())
	}
	return m[1]
}

func TestMetricsAuth(t *testing.T) {
	e := newEnv(t, nil)
	loc := confirmed(t, e)
	w := e.scrape("", "192.0.2.9")
	if w.Code != 401 || w.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("no token: %d %v", w.Code, w.Header())
	}
	// query parameter is not accepted
	w = e.do("GET", "/metrics?token=x", nil)
	if w.Code != 401 {
		t.Errorf("query token: %d", w.Code)
	}
	tok := newScrapeToken(t, e, loc)
	if w := e.scrape(tok, "192.0.2.9"); w.Code != 200 || w.Header().Get("Content-Type") != promtext.ContentType || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("valid: %d %v", w.Code, w.Header())
	}
	// manage token is not a scrape token
	if w := e.scrape(strings.TrimPrefix(loc, "/manage/"), "192.0.2.9"); w.Code != 401 {
		t.Errorf("manage token accepted: %d", w.Code)
	}
}

func TestMetricsBruteForceLimit(t *testing.T) {
	e := newEnv(t, nil)
	loc := confirmed(t, e)
	tok := newScrapeToken(t, e, loc)
	for i := 0; i < 10; i++ {
		if w := e.scrape("bad", "192.0.2.50"); w.Code != 401 {
			t.Fatalf("try %d: %d", i, w.Code)
		}
	}
	if w := e.scrape("bad", "192.0.2.50"); w.Code != 429 {
		t.Errorf("want 429, got %d", w.Code)
	}
	// a valid token still works from a client with failures
	if w := e.scrape(tok, "192.0.2.50"); w.Code != 200 {
		t.Errorf("blocked client valid token: %d", w.Code)
	}
	if w := e.scrape(tok, "192.0.2.51"); w.Code != 200 {
		t.Errorf("other client: %d", w.Code)
	}
	// IPv6 clients share a /64
	for i := 0; i < 10; i++ {
		e.scrape("bad", "[2001:db8::1]")
	}
	if w := e.scrape("bad", "[2001:db8::2]"); w.Code != 429 {
		t.Errorf("v6 /64: %d", w.Code)
	}
}

func TestMetricsScrapeRateLimit(t *testing.T) {
	e := newEnv(t, nil)
	tok := newScrapeToken(t, e, confirmed(t, e))
	for i := 0; i < 30; i++ {
		if w := e.scrape(tok, "192.0.2.9"); w.Code != 200 {
			t.Fatalf("scrape %d: %d", i, w.Code)
		}
	}
	if w := e.scrape(tok, "192.0.2.9"); w.Code != 429 {
		t.Errorf("want 429, got %d", w.Code)
	}
}

func TestMetricsNoSnapshot(t *testing.T) {
	e := newEnv(t, nil)
	tok := newScrapeToken(t, e, confirmed(t, e))
	h := New(Config{MaxNodes: 2}, e.st, nil, fakeSnaps{}, core.Texts{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r := httptest.NewRequest("GET", "/metrics", nil)
	r.Header.Set("Authorization", "bearer "+tok)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("got %d", w.Code)
	}
}

func TestMetricsContent(t *testing.T) {
	e := newEnv(t, nil)
	ts := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	snap := &core.Snapshot{Timestamp: ts, Nodes: map[string]core.Node{
		"aa0000000001": {ID: "aa0000000001", Hostname: "Alpha\nNode/x", Domain: "d1", LastSeen: ts, Stats: &core.NodeStats{
			BootTime: ts.Add(-time.Hour), Load1: 0.5, MemoryUsage: 0.25, RootfsUsage: 0.1, Clients: 5, ClientsWifi24: 2, ClientsWifi5: 3,
			Model: "TP-Link", FirmwareBase: "gluon-v2023", FirmwareRelease: "1.0", AutoupdaterEnabled: true, AutoupdaterBranch: "stable"}},
		"001122334455": {ID: "001122334455", Hostname: "beta", Domain: "d2", LastSeen: ts.Add(-time.Hour), Stats: &core.NodeStats{BootTime: ts.Add(-2 * time.Hour), Clients: 1}},
		"aabbccddeeff": {ID: "aabbccddeeff", Hostname: "gamma", LastSeen: ts},
	}, Links: []core.Link{
		{Source: "aa0000000001", Target: "aabbccddeeff", Type: "wifi", SourceTP: 100, TargetTP: 200},
		{Source: "aabbccddeeff", Target: "aa0000000001", Type: "other", SourceTP: 0, TargetTP: 7},
		{Source: "aabbccddeeff", Target: "001122334455", Type: "vpn", SourceTP: 9},
	}}
	e.snaps.s = snap
	e.h = New(Config{MaxNodes: 5, OfflineAfter: 10 * time.Minute}, e.st, nil, e.snaps, core.Texts{URLs: core.URLs{Base: "https://alert.example.org"}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.st.subs[1] = core.Subscriber{ID: 1, ManageToken: "m"}
	e.st.nodes[1] = map[string]bool{"aa0000000001": true, "001122334455": true, "ffffffffffff": true, "aabbccddeeff": true}
	e.code(t, "POST", "/manage/m/scrape", nil, 200)
	var tok string
	for _, v := range e.st.scrape {
		tok = v.token
	}
	body := e.scrape(tok, "192.0.2.9").Body.String()
	want := []string{
		`freifunk_node_data_timestamp_seconds 1.7672688e+09`,
		`freifunk_node_up{domain="d1",hostname="Alpha Node-x",node_id="aa0000000001"} 1`,
		`freifunk_node_up{domain="d2",hostname="beta",node_id="001122334455"} 0`,
		`freifunk_node_up{domain="",hostname="",node_id="ffffffffffff"} 0`,
		`freifunk_node_up{domain="",hostname="gamma",node_id="aabbccddeeff"} 1`,
		`freifunk_node_last_seen_timestamp_seconds{domain="d1",hostname="Alpha Node-x",node_id="aa0000000001"} 1.7672688e+09`,
		`freifunk_node_uptime_seconds{domain="d1",hostname="Alpha Node-x",node_id="aa0000000001"} 3600`,
		`freifunk_node_clients{band="wifi24",domain="d1",hostname="Alpha Node-x",node_id="aa0000000001"} 2`,
		`freifunk_node_clients{band="wifi5",domain="d1",hostname="Alpha Node-x",node_id="aa0000000001"} 3`,
		`freifunk_node_clients{band="other",domain="d1",hostname="Alpha Node-x",node_id="aa0000000001"} 0`,
		`freifunk_node_clients_total{domain="d1",hostname="Alpha Node-x",node_id="aa0000000001"} 5`,
		`freifunk_node_load1{domain="d1",hostname="Alpha Node-x",node_id="aa0000000001"} 0.5`,
		`freifunk_node_memory_usage_ratio{domain="d1",hostname="Alpha Node-x",node_id="aa0000000001"} 0.25`,
		`freifunk_node_rootfs_usage_ratio{domain="d1",hostname="Alpha Node-x",node_id="aa0000000001"} 0.1`,
		`autoupdater_branch="stable",autoupdater_enabled="true"`,
		`firmware_base="gluon-v2023"`,
		// this node's own side of each link; zero skipped
		`freifunk_node_link_throughput{domain="d1",hostname="Alpha Node-x",node_id="aa0000000001",peer_hostname="gamma",peer_id="aabbccddeeff",type="wifi"} 100`,
		`freifunk_node_link_throughput{domain="",hostname="gamma",node_id="aabbccddeeff",peer_hostname="Alpha Node-x",peer_id="aa0000000001",type="wifi"} 200`,
		`freifunk_node_link_throughput{domain="",hostname="gamma",node_id="aabbccddeeff",peer_hostname="beta",peer_id="001122334455",type="vpn"} 9`,
	}
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Errorf("missing %q", w)
		}
	}
	notWant := []string{
		`freifunk_node_uptime_seconds{domain="d2"`,                        // offline
		`freifunk_node_load1{domain="",hostname="gamma"`,                  // no stats
		`freifunk_node_clients_total{domain="",hostname="gamma"`,          // no stats
		`freifunk_node_info{domain="",hostname="gamma"`,                   // no stats
		`freifunk_node_last_seen_timestamp_seconds{domain="",hostname=""`, // absent
	}
	for _, w := range notWant {
		if strings.Contains(body, w) {
			t.Errorf("unexpected %q", w)
		}
	}
	if !strings.Contains(body, `peer_id="aabbccddeeff",type="other"} 7`) {
		t.Error("alpha side of the cable link missing")
	}
	if strings.Contains(body, "Node/x") || strings.Contains(body, "\nNode") {
		t.Error("hostname not cleaned")
	}
}

func TestScrapeTokenFlow(t *testing.T) {
	e := newEnv(t, nil)
	loc := confirmed(t, e)
	b := e.code(t, "GET", loc, nil, 200).Body.String()
	if !strings.Contains(b, "Token erzeugen") || strings.Contains(b, "Widerrufen") {
		t.Error("manage page without token")
	}
	w := e.code(t, "POST", loc+"/scrape", nil, 200)
	page := html.UnescapeString(w.Body.String())
	tok1 := tokRe.FindStringSubmatch(page)[1]
	for _, s := range []string{"nur jetzt angezeigt", "job_name: freifunk-nodes", "scheme: https", `targets: ["alert.example.org"]`, "metrics_path: /metrics",
		"credentials_file: /etc/prometheus/freifunk-nodes.token", "scrape_interval: 60s", "freifunk_node_up == 0", "for: 15m", "severity: warning", "$labels.hostname"} {
		if !strings.Contains(page, s) {
			t.Errorf("token page lacks %q", s)
		}
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("token page cacheable")
	}
	if e.scrape(tok1, "192.0.2.9").Code != 200 {
		t.Fatal("token 1 rejected")
	}
	// manage page afterwards: snippets and date, never the token
	b = e.code(t, "GET", loc, nil, 200).Body.String()
	if strings.Contains(b, tok1) || !strings.Contains(b, "Widerrufen") || !strings.Contains(b, "Neu erzeugen") || !strings.Contains(b, "job_name: freifunk-nodes") || !strings.Contains(b, "Token erzeugt am") {
		t.Errorf("manage page with token: %s", b)
	}
	// replace
	tok2 := newScrapeToken(t, e, loc)
	if tok2 == tok1 || e.scrape(tok1, "192.0.2.9").Code != 401 || e.scrape(tok2, "192.0.2.9").Code != 200 {
		t.Error("replace did not invalidate the old token")
	}
	if b := e.code(t, "GET", loc, nil, 200).Body.String(); strings.Contains(b, tok2) {
		t.Error("token on manage page")
	}
	// revoke
	if w := e.code(t, "POST", loc+"/scrape/delete", nil, 303); !strings.HasPrefix(w.Header().Get("Location"), loc) {
		t.Errorf("redirect %q", w.Header().Get("Location"))
	}
	if e.scrape(tok2, "192.0.2.9").Code != 401 {
		t.Error("revoked token works")
	}
	if b := e.code(t, "GET", loc, nil, 200).Body.String(); !strings.Contains(b, "Token erzeugen") || strings.Contains(b, "job_name") {
		t.Error("manage page after revoke")
	}
	e.code(t, "GET", loc+"/scrape", nil, 404)
	e.code(t, "POST", "/manage/unknown/scrape", nil, 404)
	e.code(t, "POST", "/manage/unknown/scrape/delete", nil, 404)
	// deleting the subscriber drops the token
	tok3 := newScrapeToken(t, e, loc)
	e.code(t, "POST", loc+"/delete", nil, 200)
	if e.scrape(tok3, "192.0.2.9").Code != 401 {
		t.Error("token survives subscriber deletion")
	}
}

func TestMetricsRevokedTokenDoesNotBlockValid(t *testing.T) {
	e := newEnv(t, nil)
	loc := confirmed(t, e)
	old := newScrapeToken(t, e, loc)
	e.code(t, "POST", loc+"/scrape/delete", nil, 303)
	tok := newScrapeToken(t, e, loc)
	for i := 0; i < 15; i++ {
		e.scrape(old, "192.0.2.77")
	}
	if w := e.scrape(old, "192.0.2.77"); w.Code != 429 {
		t.Errorf("invalid token after failures: %d", w.Code)
	}
	if w := e.scrape(tok, "192.0.2.77"); w.Code != 200 {
		t.Errorf("valid token from same IP: %d", w.Code)
	}
}
