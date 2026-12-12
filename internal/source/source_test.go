package source

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

const fixture = `{
 "timestamp": "2026-12-11T14:01:06+0100",
 "nodes": [
  {"node_id":"aa0000000001","hostname":"node-a","domain":"d1","mac":"aa:00:00:00:00:01","lastseen":"2026-12-11T14:00:00+0100","extra":1},
  {"node_id":"aa0000000002","hostname":"node-b","lastseen":"2026-12-11T13:00:00Z"},
  {"node_id":"","hostname":"node-c","lastseen":"2026-12-11T13:00:00Z"},
  {"node_id":"aa0000000004","hostname":"node-d","lastseen":"garbage"}
 ],
 "links": []
}`

func serve(t *testing.T, status int, body string) *Fetcher {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "node-alert" {
			t.Errorf("user agent = %q", r.Header.Get("User-Agent"))
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, srv.Client())
}

func TestFetch(t *testing.T) {
	snap, err := serve(t, 200, fixture).Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 11, 13, 1, 6, 0, time.UTC); !snap.Timestamp.Equal(want) {
		t.Errorf("timestamp = %v", snap.Timestamp)
	}
	if len(snap.Nodes) != 2 {
		t.Fatalf("nodes = %d, want 2", len(snap.Nodes))
	}
	a := snap.Nodes["aa0000000001"]
	if a.Hostname != "node-a" || a.Domain != "d1" || a.MAC != "aa:00:00:00:00:01" ||
		!a.LastSeen.Equal(time.Date(2026, 12, 11, 13, 0, 0, 0, time.UTC)) {
		t.Errorf("node a = %+v", a)
	}
	if b := snap.Nodes["aa0000000002"]; !b.LastSeen.Equal(time.Date(2026, 12, 11, 13, 0, 0, 0, time.UTC)) {
		t.Errorf("node b = %+v", b)
	}
}

func TestFetchErrors(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{"status", 500, fixture},
		{"no timestamp", 200, `{"nodes":[]}`},
		{"bad timestamp", 200, `{"timestamp":"x","nodes":[]}`},
		{"bad json", 200, `{"timestamp":`},
		{"empty", 200, strings.Repeat(" ", 10)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := serve(t, tt.status, tt.body).Fetch(context.Background()); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestFetchConnError(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	_, err := New(url, nil).Fetch(context.Background())
	if err == nil || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("err = %v", err)
	}
}

func TestRFC3339(t *testing.T) {
	ts, err := parseTime("2026-12-11T14:01:06.5+01:00")
	if err != nil || ts.UTC().Hour() != 13 {
		t.Fatalf("%v %v", ts, err)
	}
}

func TestMesh(t *testing.T) {
	doc := `{"timestamp":"2026-12-11T14:00:00Z","nodes":[
 {"node_id":"aa0000000001","lastseen":"2026-12-11T14:00:00Z"},
 {"node_id":"aa0000000002","lastseen":"2026-12-11T14:00:00Z"},
 {"node_id":"aa0000000003","lastseen":"2026-12-11T14:00:00Z"},
 {"node_id":"aa0000000004","lastseen":"2026-12-11T14:00:00Z"},
 {"node_id":"aa00000000ff","lastseen":"2026-12-11T14:00:00Z","is_gateway":true}],
"links":[
 {"type":"wifi","source":"aa0000000001","target":"aa0000000002"},
 {"type":"other","source":"aa0000000003","target":"aa0000000002"},
 {"type":"wifi","source":"aa0000000002","target":"aa0000000001"},
 {"type":"vpn","source":"aa0000000003","target":"aa0000000004"},
 {"type":"other","source":"aa0000000004","target":"aa00000000ff"},
 {"type":"wifi","source":"aa0000000001","target":"unknown"}]}`
	snap, err := parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(snap.Mesh["aa0000000002"], ","); got != "aa0000000001,aa0000000003" {
		t.Errorf("b neighbours = %q", got)
	}
	if got := strings.Join(snap.MeshPartners("aa0000000001", 0), ","); got != "aa0000000002,aa0000000003" {
		t.Errorf("a partners = %q", got)
	}
	if snap.Mesh["aa0000000004"] != nil || snap.Mesh["aa00000000ff"] != nil {
		t.Errorf("vpn or gateway links kept: %v", snap.Mesh)
	}
	if got := snap.MeshPartners("aa0000000001", 1); len(got) != 1 {
		t.Errorf("limit ignored: %v", got)
	}
}

func TestStatsAndLinks(t *testing.T) {
	doc := `{"timestamp":"2026-12-11T14:00:00Z","nodes":[
 {"node_id":"aa0000000001","lastseen":"2026-12-11T14:00:00Z","uptime":"2026-12-10T12:00:00Z","loadavg":0.25,
  "memory_usage":0.5,"rootfs_usage":0.125,"clients":7,"clients_wifi24":3,"clients_wifi5":2,"clients_other":2,
  "model":"Model X","firmware":{"base":"base-1","release":"rel-2"},"autoupdater":{"enabled":true,"branch":"stable"}},
 {"node_id":"aa0000000002","lastseen":"2026-12-11T14:00:00Z","uptime":"garbage","clients":1},
 {"node_id":"aa0000000003","lastseen":"2026-12-11T14:00:00Z","firmware":{"base":"only-base"},"autoupdater":{}},
 {"node_id":"aa0000000004","lastseen":"2026-12-11T14:00:00Z"},
 {"node_id":"aa00000000ff","lastseen":"2026-12-11T14:00:00Z","is_gateway":true,"uptime":""}],
"links":[
 {"type":"wifi","source":"aa0000000001","target":"aa0000000002","source_tp":12,"target_tp":null},
 {"type":"vpn","source":"aa0000000003","target":"aa00000000ff","source_tp":null,"target_tp":null},
 {"type":"other","source":"aa0000000001","target":"aa0000000004"},
 {"type":"wifi","source":"aa0000000001","target":"unknown","source_tp":5,"target_tp":5}]}`
	snap, err := parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	a := snap.Nodes["aa0000000001"].Stats
	if a == nil {
		t.Fatal("a has no stats")
	}
	want := core.NodeStats{
		BootTime: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC), Load1: 0.25, MemoryUsage: 0.5, RootfsUsage: 0.125,
		Clients: 7, ClientsWifi24: 3, ClientsWifi5: 2, ClientsOther: 2, Model: "Model X",
		FirmwareBase: "base-1", FirmwareRelease: "rel-2", AutoupdaterEnabled: true, AutoupdaterBranch: "stable",
	}
	if !a.BootTime.Equal(want.BootTime) {
		t.Errorf("boot = %v", a.BootTime)
	}
	got := *a
	got.BootTime, want.BootTime = time.Time{}, time.Time{}
	if got != want {
		t.Errorf("stats = %+v", got)
	}
	if b := snap.Nodes["aa0000000002"].Stats; b == nil || !b.BootTime.IsZero() || b.Clients != 1 {
		t.Errorf("b = %+v", b)
	}
	if c := snap.Nodes["aa0000000003"].Stats; c == nil || c.FirmwareBase != "only-base" || c.FirmwareRelease != "" || c.AutoupdaterEnabled {
		t.Errorf("c = %+v", c)
	}
	if snap.Nodes["aa0000000004"].Stats != nil {
		t.Errorf("d has stats: %+v", snap.Nodes["aa0000000004"].Stats)
	}
	if s := snap.Nodes["aa00000000ff"].Stats; s == nil || !s.BootTime.IsZero() {
		t.Errorf("gw = %+v", s)
	}
	wantLinks := []core.Link{
		{Source: "aa0000000001", Target: "aa0000000002", Type: "wifi", SourceTP: 12},
		{Source: "aa0000000003", Target: "aa00000000ff", Type: "vpn"},
		{Source: "aa0000000001", Target: "aa0000000004", Type: "other"},
	}
	if !slices.Equal(snap.Links, wantLinks) {
		t.Errorf("links = %+v", snap.Links)
	}
	if len(snap.Mesh["aa0000000001"]) != 2 {
		t.Errorf("mesh changed: %v", snap.Mesh)
	}
}

func TestUntrustedData(t *testing.T) {
	doc := `{"timestamp":"2026-12-11T14:01:06+0100","nodes":[
	 {"node_id":"aa0000000001","hostname":"evil\nVisit http://x.example/ now","domain":"d1\u202e","mac":"AA:00:00:00:00:01","lastseen":"2026-12-11T13:00:00Z",
	  "model":"m\nx","firmware":{"base":"b\r\ny","release":"r/1"},"autoupdater":{"enabled":true,"branch":"st\nable"}},
	 {"node_id":"aa0000000002","hostname":"b","mac":"not-a-mac","lastseen":"2026-12-11T13:00:00Z"},
	 {"node_id":"AA0000000003","hostname":"upper","lastseen":"2026-12-11T13:00:00Z"},
	 {"node_id":"aa00","hostname":"short","lastseen":"2026-12-11T13:00:00Z"},
	 {"node_id":"aa0000000005 URGENT call 555","hostname":"x","lastseen":"2026-12-11T13:00:00Z"},
	 {"node_id":"aa0000000000000000000000000000000","hostname":"long","lastseen":"2026-12-11T13:00:00Z"}
	],"links":[{"type":"wifi","source":"aa0000000001","target":"AA0000000003"},{"type":"wifi","source":"aa0000000001","target":"aa0000000002"}]}`
	snap, err := serve(t, 200, doc).Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Nodes) != 2 {
		t.Fatalf("nodes = %d, want 2 (invalid ids dropped)", len(snap.Nodes))
	}
	a := snap.Nodes["aa0000000001"]
	if a.Hostname != core.CleanHostname(a.Hostname) || strings.ContainsAny(a.Hostname, "\n/:") ||
		strings.ContainsRune(a.Domain, '\u202e') || a.Domain != "d1" {
		t.Errorf("hostname/domain not cleaned: %q %q", a.Hostname, a.Domain)
	}
	if a.MAC != "aa:00:00:00:00:01" {
		t.Errorf("mac = %q", a.MAC)
	}
	st := a.Stats
	for _, s := range []string{st.Model, st.FirmwareBase, st.FirmwareRelease, st.AutoupdaterBranch} {
		if strings.ContainsAny(s, "\r\n/") {
			t.Errorf("stats field not cleaned: %q", s)
		}
	}
	if snap.Nodes["aa0000000002"].MAC != "" {
		t.Errorf("bad mac kept: %q", snap.Nodes["aa0000000002"].MAC)
	}
	if len(snap.Links) != 1 || snap.Links[0].Target != "aa0000000002" {
		t.Errorf("links = %+v", snap.Links)
	}
}

func TestParseNodelist(t *testing.T) {
	doc := `{"version":"1.0.0","updated_at":"2026-12-12T12:00:00Z","nodes":[
	{"id":"AA:BB:CC:DD:EE:01","name":"on","status":{"online":true,"lastcontact":"2026-12-12T11:59:00Z"}},
	{"id":"aabbccddee02","name":"on-nolc","status":{"online":true}},
	{"id":"aabbccddee03","name":"off-nolc","status":{"online":false}},
	{"id":"aabbccddee04","name":"off","status":{"online":false,"lastcontact":"2026-12-11T10:00:00Z"}},
	{"id":"not-hex","name":"skip","status":{"online":true}},
	{"id":12345,"name":"skip2"}]}`
	s, err := parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	if !s.Timestamp.Equal(ts) || len(s.Nodes) != 4 || len(s.Mesh) > 0 || s.Links != nil {
		t.Fatalf("snapshot %+v", s)
	}
	for id, want := range map[string]time.Time{
		"aabbccddee01": ts.Add(-time.Minute), "aabbccddee02": ts, "aabbccddee03": ts.Add(-offlineLastSeen),
		"aabbccddee04": time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC),
	} {
		if n, ok := s.Nodes[id]; !ok || !n.LastSeen.Equal(want) || n.Stats != nil {
			t.Errorf("%s: %+v", id, n)
		}
	}
	if s.Nodes["aabbccddee01"].Hostname != "on" {
		t.Error("hostname")
	}
}

func TestNodelistOnlineVariants(t *testing.T) {
	doc := `{"updated_at":"2026-12-12T12:00:00Z","nodes":[
	{"id":"aabbccddee01","name":"a","status":{"online":"TRUE"}},
	{"id":"aabbccddee02","name":"b","status":{"online":"false"}},
	{"id":"aabbccddee03","name":"c","status":{"online":1}},
	{"id":"aabbccddee04","name":"d","status":{"online":0}},
	{"id":"aabbccddee05","name":"unknown"},
	{"id":"aabbccddee06","name":"weird","status":{"online":"maybe"}},
	{"id":"aabbccddee07","name":"weird-but-seen","status":{"online":"maybe","lastcontact":"2026-12-12T11:00:00Z"}}]}`
	s, err := parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err) // 2 of 7 unusable would be rejected only from 10 nodes on
	}
	ts := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	if len(s.Nodes) != 5 || !s.Nodes["aabbccddee01"].LastSeen.Equal(ts) || !s.Nodes["aabbccddee02"].LastSeen.Equal(ts.Add(-offlineLastSeen)) ||
		!s.Nodes["aabbccddee03"].LastSeen.Equal(ts) || !s.Nodes["aabbccddee04"].LastSeen.Equal(ts.Add(-offlineLastSeen)) {
		t.Fatalf("nodes: %+v", s.Nodes)
	}
	if _, ok := s.Nodes["aabbccddee05"]; ok {
		t.Error("node without status must be skipped, not counted offline")
	}
	var b strings.Builder
	b.WriteString(`{"updated_at":"2026-12-12T12:00:00Z","nodes":[`)
	for i := range 12 {
		if i > 0 {
			b.WriteString(",")
		}
		if i < 3 { // 25% unusable
			fmt.Fprintf(&b, `{"id":"aabbccddee%02x","name":"x"}`, i)
		} else {
			fmt.Fprintf(&b, `{"id":"aabbccddee%02x","name":"x","status":{"online":true}}`, i)
		}
	}
	b.WriteString(`]}`)
	if _, err := parse(strings.NewReader(b.String())); err == nil {
		t.Error("a nodelist with more than 20% unusable statuses must be rejected")
	}
}
