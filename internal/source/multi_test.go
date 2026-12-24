package source

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var tT = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

type feed struct {
	mu     sync.Mutex
	ts     time.Time
	nodes  map[string]time.Time // id -> lastseen
	status int
	etag   string
	hits   atomic.Int32
	list   bool // serve nodelist.json
}

func (f *feed) set(ts time.Time, nodes map[string]time.Time) {
	f.mu.Lock()
	f.ts, f.nodes = ts, nodes
	f.mu.Unlock()
}

func (f *feed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.hits.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	if f.etag != "" {
		if r.Header.Get("If-None-Match") == f.etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", f.etag)
	}
	var b strings.Builder
	if f.list {
		fmt.Fprintf(&b, `{"version":"1.0.0","updated_at":%q,"nodes":[`, f.ts.Format(time.RFC3339))
	} else {
		fmt.Fprintf(&b, `{"timestamp":%q,"nodes":[`, f.ts.Format(time.RFC3339))
	}
	i := 0
	for id, seen := range f.nodes {
		if i++; i > 1 {
			b.WriteString(",")
		}
		if f.list {
			fmt.Fprintf(&b, `{"id":%q,"name":"n-%s","status":{"online":true,"lastcontact":%q}}`, id, id, seen.Format(time.RFC3339))
		} else {
			fmt.Fprintf(&b, `{"node_id":%q,"hostname":"n-%s","lastseen":%q}`, id, id, seen.Format(time.RFC3339))
		}
	}
	b.WriteString("]}")
	_, _ = io.WriteString(w, b.String())
}

func serveFeed(t *testing.T, f *feed) Spec {
	t.Helper()
	s := httptest.NewServer(f)
	t.Cleanup(s.Close)
	return Spec{URL: s.URL}
}

func ids(n int, seen time.Time) map[string]time.Time { return idsAt(0, n, seen) }

func idsAt(base, n int, seen time.Time) map[string]time.Time {
	m := map[string]time.Time{}
	for i := range n {
		m[fmt.Sprintf("aa00000000%02x", base+i)] = seen
	}
	return m
}

func newMulti(now *time.Time, specs ...Spec) *Multi {
	return NewMulti(MultiConfig{
		Static: specs, StaleAfter: 10 * time.Minute, Now: func() time.Time { return *now },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
}

func TestMultiMergeNormalisesClocksAndResolvesDuplicates(t *testing.T) {
	now := tT
	a, b := &feed{}, &feed{}
	// Source a's clock runs 2m behind: its data is stamped T-2m.
	a.set(tT.Add(-2*time.Minute), map[string]time.Time{"aa0000000001": tT.Add(-7 * time.Minute), "cc0000000001": tT.Add(-3 * time.Minute)})
	b.set(tT.Add(-time.Minute), map[string]time.Time{"bb0000000001": tT.Add(-time.Minute), "cc0000000001": tT.Add(-time.Minute)})
	sa, sb := serveFeed(t, a), serveFeed(t, b)
	sa.Key, sb.Key = "a", "b"
	snap, err := newMulti(&now, sa, sb).Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Timestamp.Equal(tT) || !snap.Multi() || len(snap.Sources) != 2 || snap.Sources["a"].Held || snap.Sources["b"].Held {
		t.Fatalf("snapshot: %+v", snap)
	}
	// aa..01: seen 5m before a's snapshot -> age 5m against the merged time.
	if n := snap.Nodes["aa0000000001"]; n.Source != "a" || !n.LastSeen.Equal(tT.Add(-5*time.Minute)) {
		t.Errorf("node a: %+v", n)
	}
	// duplicate: a's copy is normalised to T-1m (shift 2m), b's to T-0m... newest wins.
	if n := snap.Nodes["cc0000000001"]; n.Source != "b" {
		t.Errorf("duplicate resolved to %q, want b", n.Source)
	}
	if len(snap.Nodes) != 3 {
		t.Errorf("nodes = %d", len(snap.Nodes))
	}
}

func TestMultiUnhealthySourceHoldsNodes(t *testing.T) {
	now := tT
	a, b, c := &feed{}, &feed{}, &feed{}
	a.set(tT, ids(2, tT))
	b.set(tT, idsAt(10, 2, tT))
	c.set(tT.Add(-time.Hour), idsAt(20, 2, tT.Add(-time.Hour))) // stale from the start
	sa, sb, sc := serveFeed(t, a), serveFeed(t, b), serveFeed(t, c)
	sa.Key, sb.Key, sc.Key = "a", "b", "c"
	m := newMulti(&now, sa, sb, sc)
	snap, _ := m.Fetch(context.Background())
	if snap.Sources["a"].Held || snap.Sources["b"].Held || !snap.Sources["c"].Held {
		t.Fatalf("held: %+v", snap.Sources)
	}
	b.mu.Lock()
	b.status = 500
	b.mu.Unlock()
	now = tT.Add(time.Minute)
	a.set(now, ids(2, now))
	snap, err := m.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Sources["b"].Held || snap.Sources["a"].Held {
		t.Errorf("failed fetch must hold b only: %+v", snap.Sources)
	}
	if len(snap.Nodes) != 6 {
		t.Errorf("last good nodes kept: %d", len(snap.Nodes))
	}
	// future data
	a.set(now.Add(time.Hour), ids(2, now))
	if snap, _ = m.Fetch(context.Background()); !snap.Sources["a"].Held {
		t.Error("future data must hold")
	}
}

func TestMultiPerSourceDropGuard(t *testing.T) {
	now := tT
	a, b := &feed{}, &feed{}
	a.set(tT, ids(10, tT))
	b.set(tT, ids(10, tT))
	sa, sb := serveFeed(t, a), serveFeed(t, b)
	sa.Key, sb.Key = "a", "b"
	m := newMulti(&now, sa, sb)
	if _, err := m.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	a.set(tT, ids(3, tT)) // dropped below half
	snap, _ := m.Fetch(context.Background())
	if !snap.Sources["a"].Held || snap.Sources["b"].Held {
		t.Errorf("drop guard: %+v", snap.Sources)
	}
	if snap.Sources["a"].Nodes != 10 {
		t.Errorf("rejected data must not replace last good: %+v", snap.Sources["a"])
	}
	for range maxDropRejects {
		snap, _ = m.Fetch(context.Background())
	}
	if snap.Sources["a"].Held || snap.Sources["a"].Nodes != 3 {
		t.Errorf("accepted after %d rejects: %+v", maxDropRejects, snap.Sources["a"])
	}
}

func TestMultiConditionalGet(t *testing.T) {
	now := tT
	a := &feed{etag: `"v1"`}
	a.set(tT, ids(2, tT))
	sa := serveFeed(t, a)
	sa.Key = "a"
	m := newMulti(&now, sa)
	for range 3 {
		snap, err := m.Fetch(context.Background())
		if err != nil || snap.Sources["a"].Held || len(snap.Nodes) != 2 {
			t.Fatalf("%+v %v", snap.Sources, err)
		}
	}
	if a.hits.Load() != 3 {
		t.Errorf("hits = %d", a.hits.Load())
	}
}

func TestNoSources(t *testing.T) {
	now := tT
	if _, err := newMulti(&now).Fetch(context.Background()); err == nil {
		t.Error("want error without sources")
	}
}

type logBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestMultiHeldReasonsLoggedOnce(t *testing.T) {
	now := tT
	a, b := &feed{}, &feed{status: 503}
	a.set(tT.Add(-time.Hour), ids(2, tT))
	sa, sb := serveFeed(t, a), serveFeed(t, b)
	sa.Key, sb.Key = "stale", "down"
	logs := &logBuf{}
	m := NewMulti(MultiConfig{Static: []Spec{sa, sb}, StaleAfter: time.Minute, Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(logs, nil))})
	for range 3 {
		snap, _ := m.Fetch(context.Background())
		if snap.Sources["stale"].Reason != "stale" || snap.Sources["down"].Reason != "fetch_failed" {
			t.Fatalf("%+v", snap.Sources)
		}
	}
	out := logs.String()
	if strings.Count(out, "source held") != 2 || !strings.Contains(out, "reason=stale") || !strings.Contains(out, "unexpected status 503") {
		t.Errorf("logs: %s", out)
	}
	b.mu.Lock()
	b.status = 0
	b.mu.Unlock()
	b.set(tT, ids(1, tT))
	_, _ = m.Fetch(context.Background())
	if !strings.Contains(logs.String(), "level=INFO msg=\"source healthy\" source=down") {
		t.Errorf("healthy must be INFO: %s", logs.String())
	}
}

func TestMultiStickyWinnerAndClamp(t *testing.T) {
	now := tT
	a, b := &feed{}, &feed{}
	a.set(tT, map[string]time.Time{"aa0000000001": tT.Add(-5 * time.Minute)})
	b.set(tT, map[string]time.Time{"aa0000000001": tT.Add(-2 * time.Minute)})
	sa, sb := serveFeed(t, a), serveFeed(t, b)
	sa.Key, sb.Key = "a", "b"
	m := newMulti(&now, sa, sb)
	snap, _ := m.Fetch(context.Background())
	if snap.Nodes["aa0000000001"].Source != "b" {
		t.Fatal("newest wins first")
	}
	// a becomes fresher, but b is the sticky winner while healthy.
	a.set(tT, map[string]time.Time{"aa0000000001": tT})
	snap, _ = m.Fetch(context.Background())
	if snap.Nodes["aa0000000001"].Source != "b" {
		t.Error("winner must stay sticky")
	}
	// If b no longer has the node, a takes over.
	b.set(tT, ids(0, tT))
	snap, _ = m.Fetch(context.Background())
	if snap.Nodes["aa0000000001"].Source != "a" {
		t.Error("takeover when the winner lost the node")
	}
	// LastSeen in the future of its source is clamped to the source timestamp.
	a.set(tT, map[string]time.Time{"aa0000000001": tT.Add(time.Hour)})
	snap, _ = m.Fetch(context.Background())
	if n := snap.Nodes["aa0000000001"]; n.LastSeen.After(snap.Timestamp) {
		t.Errorf("future LastSeen: %v", n.LastSeen)
	}
}

// exportServer serves a federation export document.
type exportServer struct {
	now    *time.Time // generated_at (@GEN@ in the body) is this time
	mu     sync.Mutex
	body   string
	status int
	etag   string
	hits   atomic.Int32
}

func (e *exportServer) set(body string, status int) {
	e.mu.Lock()
	e.body, e.status = body, status
	e.mu.Unlock()
}

func (e *exportServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.hits.Add(1)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.status != 0 {
		w.WriteHeader(e.status)
		return
	}
	if e.etag != "" {
		if r.Header.Get("If-None-Match") == e.etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", e.etag)
	}
	gen := tT
	if e.now != nil {
		gen = *e.now
	}
	_, _ = io.WriteString(w, strings.ReplaceAll(e.body, "@GEN@", gen.Format(time.RFC3339)))
}

type xsrc struct {
	id, community, name string
	keys                []string
	fail                string               // error class: the source is exported with ok=false
	dataTS, lastSuccess *time.Time           // data_timestamp / last_success
	nodes               map[string]time.Time // id -> lastseen
	raw                 map[string]string    // id -> lastseen text, overrides nodes
	naive               bool                 // lastseen without zone, as local time at naiveOff
	naiveOff            time.Duration
}

func tp(t time.Time) *time.Time { return &t }

func exportJSON(version int, srcs ...xsrc) string {
	var sb, nb strings.Builder
	ts := func(t *time.Time) string {
		if t == nil {
			return "null"
		}
		return fmt.Sprintf("%q", t.Format(time.RFC3339))
	}
	for i, s := range srcs {
		if i > 0 {
			sb.WriteString(",")
		}
		if s.community == "" {
			s.community = s.id
		}
		keys, _ := json.Marshal(append([]string{s.community}, s.keys...))
		fmt.Fprintf(&sb, `{"id":%q,"community":%q,"keys":%s,"name":%q,"data_type":"meshviewer","ok":%v,"last_success":%s,"data_timestamp":%s,"error":%q}`,
			s.id, s.community, keys, s.name, s.fail == "", ts(s.lastSuccess), ts(s.dataTS), s.fail)
		if s.fail != "" {
			continue
		}
		for id, seen := range s.nodes {
			if nb.Len() > 0 {
				nb.WriteString(",")
			}
			text := seen.Format(time.RFC3339)
			if s.naive {
				text = seen.Add(s.naiveOff).Format("2006-01-02T15:04:05")
			}
			if r, ok := s.raw[id]; ok {
				text = r
			}
			fmt.Fprintf(&nb, `{"node_id":%q,"hostname":"n-%s","domain":"d","lastseen":%q,"source":%q}`, id, id, text, s.id)
		}
	}
	return fmt.Sprintf(`{"version":%d,"generated_at":"@GEN@","sources":[%s],"nodes":[%s]}`, version, sb.String(), nb.String())
}

func newFed(t *testing.T, now *time.Time, e *exportServer, mut func(*MultiConfig)) *Multi {
	t.Helper()
	e.now = now
	srv := httptest.NewServer(e)
	t.Cleanup(srv.Close)
	cfg := MultiConfig{
		Export: &ExportConfig{URL: srv.URL + "/api/federation/export"}, StaleAfter: 10 * time.Minute, FederationInterval: 5 * time.Minute,
		Now: func() time.Time { return *now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if mut != nil {
		mut(&cfg)
	}
	return NewMulti(cfg)
}

func TestExportSplitsSourcesAndNormalisesClocks(t *testing.T) {
	now := tT
	e := &exportServer{}
	e.set(exportJSON(1,
		// data_timestamp 4m behind the merge time: lastseen T-9m means 5m offline.
		xsrc{id: "ffa", name: "Freifunk A", dataTS: tp(tT.Add(-4 * time.Minute)), nodes: map[string]time.Time{"aa0000000001": tT.Add(-9 * time.Minute)}},
		// no data_timestamp: held, last_success is not a clock (a frozen source would look fresh)
		xsrc{id: "ffb", name: "Freifunk B", lastSuccess: tp(tT.Add(-time.Minute)), nodes: map[string]time.Time{"bb0000000001": tT.Add(-time.Minute)}},
		xsrc{id: "ffc", name: "Freifunk C", fail: "timeout", dataTS: tp(tT.Add(-time.Minute))},
		xsrc{id: "ffd", name: "Freifunk D", dataTS: tp(tT.Add(-time.Hour)), nodes: map[string]time.Time{"dd0000000001": tT.Add(-time.Hour)}},
	), 0)
	m := newFed(t, &now, e, nil)
	snap, err := m.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n := snap.Nodes["aa0000000001"]; n.Source != "ffa" || n.Community != "Freifunk A" || !n.LastSeen.Equal(tT.Add(-5*time.Minute)) {
		t.Errorf("node a: %+v", n)
	}
	if b := snap.Sources["ffb"]; !b.Held || b.Reason != "parse_error" {
		t.Errorf("null data_timestamp must hold the source: %+v", b)
	}
	if c := snap.Sources["ffc"]; !c.Held || c.Reason != "fetch_failed" {
		t.Errorf("failed source: %+v", c)
	}
	if d := snap.Sources["ffd"]; !d.Held || d.Reason != "stale" {
		t.Errorf("stale source: %+v", d)
	}
	if snap.Sources["ffa"].Held {
		t.Error("healthy source held")
	}
	// A source failing later keeps its last good data, held with the export's error class.
	now = tT.Add(6 * time.Minute)
	e.set(exportJSON(1, xsrc{id: "ffa", name: "Freifunk A", fail: "status_503", dataTS: tp(tT.Add(-4 * time.Minute))}), 0)
	snap, _ = m.Fetch(context.Background())
	if a := snap.Sources["ffa"]; !a.Held || a.Reason != "fetch_failed" || a.Nodes != 1 {
		t.Errorf("failed later: %+v", a)
	}
}

func TestExportOutageHoldsFederationNotExplicit(t *testing.T) {
	now := tT
	e := &exportServer{}
	e.set(exportJSON(1, xsrc{id: "ffa", name: "A", dataTS: tp(tT), nodes: ids(2, tT)}), 0)
	x := &feed{}
	x.set(tT, idsAt(50, 2, tT))
	sx := serveFeed(t, x)
	sx.Key = "muc"
	m := newFed(t, &now, e, func(c *MultiConfig) { c.Static = []Spec{sx} })
	snap, _ := m.Fetch(context.Background())
	if snap.Sources["ffa"].Held || snap.Sources["muc"].Held || len(snap.Nodes) != 4 {
		t.Fatalf("%+v", snap.Sources)
	}
	// export down (and then a version mismatch): federation held, explicit source untouched
	for i, body := range []struct {
		b string
		s int
	}{{"", 500}, {exportJSON(2, xsrc{id: "ffa", name: "A", dataTS: tp(tT), nodes: ids(2, tT)}), 0}, {"{not json", 0}} {
		now = now.Add(6 * time.Minute)
		x.set(now, idsAt(50, 2, now))
		e.set(body.b, body.s)
		snap, _ = m.Fetch(context.Background())
		if a := snap.Sources["ffa"]; !a.Held || a.Reason != "export_failed" {
			t.Fatalf("case %d: %+v", i, a)
		}
		if snap.Sources["muc"].Held || len(snap.Nodes) != 4 {
			t.Fatalf("case %d: explicit source affected: %+v", i, snap.Sources["muc"])
		}
	}
	// recovery
	now = now.Add(6 * time.Minute)
	x.set(now, idsAt(50, 2, now))
	e.set(exportJSON(1, xsrc{id: "ffa", name: "A", dataTS: tp(now), nodes: ids(2, now)}), 0)
	if snap, _ = m.Fetch(context.Background()); snap.Sources["ffa"].Held {
		t.Errorf("must recover: %+v", snap.Sources["ffa"])
	}
}

func TestExportIncludeExcludeAndExplicitWins(t *testing.T) {
	now := tT
	e := &exportServer{}
	mk := func(id, community string, keys ...string) xsrc {
		return xsrc{id: id, community: community, keys: keys, name: id, dataTS: tp(tT), nodes: idsAt(len(id)*10, 1, tT)}
	}
	e.set(exportJSON(1, mk("ffa", "ffa"), mk("ffb", "ffb", "ffb-sub", "ffb2"), mk("ffc", "ffc"), mk("ffmuc", "ffmuc", "ffmuc-ost"), mk("ffm-1234abcd", "ffm", "ffmuc")), 0)
	cases := map[string]struct {
		inc, exc []string
		want     []string
	}{
		"all (explicit ffmuc skips ffmuc and ffm via keys)": {nil, nil, []string{"ffa", "ffb", "ffc"}},
		"include by key": {[]string{"ffb-sub", "ffc", "ffmuc-ost"}, nil, []string{"ffb", "ffc"}},
		"exclude by key": {nil, []string{"ffb2", "ffa"}, []string{"ffc"}},
	}
	xf := &feed{}
	xf.set(tT, idsAt(90, 1, tT))
	xs := serveFeed(t, xf)
	xs.Key = "ffmuc"
	for name, c := range cases {
		m := newFed(t, &now, e, func(mc *MultiConfig) {
			mc.Static = []Spec{xs}
			mc.Export.Include, mc.Export.Exclude = c.inc, c.exc
		})
		snap, _ := m.Fetch(context.Background())
		var got []string
		for k := range snap.Sources {
			if k != "ffmuc" {
				got = append(got, k)
			}
		}
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: sources %v, want %v", name, got, c.want)
		}
	}
}

func TestExportCannotTakeOverConfiguredIDs(t *testing.T) {
	const id = "aa0000000000"
	// "a" sorts before and "z" after the federation source key.
	for _, key := range []string{"a", "z"} {
		now := tT
		e := &exportServer{}
		e.set(exportJSON(1, xsrc{id: "ffa", name: "A", dataTS: tp(tT), nodes: map[string]time.Time{id: tT}}), 0)
		x := &feed{}
		x.set(tT, map[string]time.Time{id: tT.Add(-time.Hour)})
		sx := serveFeed(t, x)
		sx.Key = key
		m := newFed(t, &now, e, func(c *MultiConfig) { c.Static = []Spec{sx} })
		snap, err := m.Fetch(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got := snap.Nodes[id].Source; got != key {
			t.Errorf("key %q: node taken from source %q", key, got)
		}
		// also while the configured source fails
		x.status = http.StatusInternalServerError
		snap, _ = m.Fetch(context.Background())
		if got := snap.Nodes[id].Source; got != key {
			t.Errorf("key %q, failing: node taken from source %q", key, got)
		}
	}
}

func TestExportPacingConditionalAndStaleLimit(t *testing.T) {
	now := tT
	e := &exportServer{etag: `"e1"`}
	e.set(exportJSON(1, xsrc{id: "ffa", name: "A", dataTS: tp(tT), nodes: ids(2, tT)}), 0)
	m := newFed(t, &now, e, nil)
	_, _ = m.Fetch(context.Background())
	now = tT.Add(time.Minute)
	if snap, _ := m.Fetch(context.Background()); e.hits.Load() != 1 || snap.Sources["ffa"].Held {
		t.Errorf("paced: hits %d", e.hits.Load())
	}
	// 14m old data is healthy (STALE_AFTER 10m + interval 5m); the 304 keeps it.
	now = tT.Add(14 * time.Minute)
	if snap, _ := m.Fetch(context.Background()); e.hits.Load() != 2 || snap.Sources["ffa"].Held {
		t.Errorf("304: hits %d held %v", e.hits.Load(), snap.Sources["ffa"].Held)
	}
	// A producer that stopped (unchanged ETag, generated_at too old): export_failed.
	now = tT.Add(16 * time.Minute)
	if snap, _ := m.Fetch(context.Background()); snap.Sources["ffa"].Reason != "export_failed" {
		t.Errorf("stuck export: %+v", snap.Sources["ffa"])
	}
	// A live export whose source data stopped (new ETag, fresh generated_at): stale.
	e.mu.Lock()
	e.etag = `"e2"`
	e.mu.Unlock()
	now = tT.Add(22 * time.Minute)
	if snap, _ := m.Fetch(context.Background()); snap.Sources["ffa"].Reason != "stale" {
		t.Errorf("beyond the limit: %+v", snap.Sources["ffa"])
	}
}

func TestExportGuardsAndCaps(t *testing.T) {
	now := tT
	e := &exportServer{}
	e.set(exportJSON(1,
		xsrc{id: "ffa", name: "A", dataTS: tp(tT), nodes: idsAt(0, 20, tT)},
		xsrc{id: "ffbig", name: "Big", dataTS: tp(tT), nodes: idsAt(100, 30, tT)},
		xsrc{id: "ffz", name: "Z", dataTS: tp(tT), nodes: idsAt(200, 20, tT)}), 0)
	m := newFed(t, &now, e, func(c *MultiConfig) { c.MaxNodesPerSource, c.MaxNodesFederation = 25, 30; c.FederationInterval = 0 })
	snap, _ := m.Fetch(context.Background())
	if snap.Sources["ffbig"].Reason != "cap" || snap.Sources["ffa"].Held || snap.Sources["ffz"].Reason != "cap" || len(snap.Nodes) != 20 {
		t.Errorf("caps: %+v nodes %d", snap.Sources, len(snap.Nodes))
	}
	// id-space change of one source (e.g. nodelist to meshviewer ids) is rejected, then accepted after 30 fetches
	e.set(exportJSON(1, xsrc{id: "ffa", name: "A", dataTS: tp(tT), nodes: idsAt(150, 20, tT)}), 0)
	for i := range maxDropRejects {
		snap, _ = m.Fetch(context.Background())
		if a := snap.Sources["ffa"]; !a.Held || a.Reason != "rejected" || a.Nodes != 20 {
			t.Fatalf("round %d: %+v", i, a)
		}
	}
	if snap, _ = m.Fetch(context.Background()); snap.Sources["ffa"].Held {
		t.Error("accepted after repeated rejection")
	}
	// a source vanishing from the export is dropped
	e.set(exportJSON(1), 0)
	if snap, _ = m.Fetch(context.Background()); len(snap.Sources) != 0 {
		t.Errorf("vanished sources: %+v", snap.Sources)
	}
}

func TestExportGzip(t *testing.T) {
	now := tT
	body := strings.ReplaceAll(exportJSON(1, xsrc{id: "ffa", name: "A", dataTS: tp(tT), nodes: ids(2, tT)}), "@GEN@", tT.Format(time.RFC3339))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			t.Error("gzip not requested")
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, body)
		_ = zw.Close()
	}))
	defer srv.Close()
	m := NewMulti(MultiConfig{Export: &ExportConfig{URL: srv.URL}, Client: &http.Client{}, StaleAfter: time.Hour, Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if snap, err := m.Fetch(context.Background()); err != nil || len(snap.Nodes) != 2 {
		t.Fatalf("%v %+v", err, snap.Sources)
	}
}

func TestExportOldGeneratedAtRefused(t *testing.T) {
	now := tT.Add(30 * time.Minute)
	e := &exportServer{}
	e.set(exportJSON(1, xsrc{id: "ffa", name: "A", dataTS: tp(now), nodes: ids(2, now)}), 0)
	m := newFed(t, &now, e, nil)
	e.now = tp(tT) // generated 30m ago although the limit is 15m
	snap, _ := m.Fetch(context.Background())
	if len(snap.Nodes) != 0 {
		t.Errorf("nothing may be taken from a stuck export: %+v", snap.Sources)
	}
}

func TestParseLenient(t *testing.T) {
	want := time.Date(2026, 12, 12, 13, 0, 0, 0, time.UTC)
	for in, naive := range map[string]bool{
		"2026-12-12T13:00:00Z": false, "2026-12-12T13:00:00.999Z": false, "2026-12-12T14:00:00+01:00": false,
		"2026-12-12T14:00:00+0100": false, "2026-12-12T14:00:00.9+0100": false,
		"2026-12-12T13:00:00": true, "2026-12-12T13:00:00.99": true, "2026-12-12 13:00:00": true,
	} {
		got, n, err := parseLenient(in)
		if err != nil || n != naive || got.Truncate(time.Second).UTC() != want {
			t.Errorf("%q: %v naive=%v err=%v", in, got, n, err)
		}
	}
	for _, in := range []string{"", "yesterday", "2026-12-12"} {
		if _, _, err := parseLenient(in); err == nil {
			t.Errorf("%q must fail", in)
		}
	}
	// the strict parser of the single source is unchanged
	if _, err := parseTime("2026-12-12T13:00:00"); err == nil {
		t.Error("parseTime must stay strict")
	}
}

func TestExportNaiveTimesGetZoneOffset(t *testing.T) {
	for name, off := range map[string]time.Duration{"CET (+1h)": time.Hour, "behind (-2h)": -2 * time.Hour, "UTC": 0, "within 30m": 20 * time.Minute} {
		now := tT
		e := &exportServer{}
		e.set(exportJSON(1, xsrc{id: "ffa", name: "A", dataTS: tp(tT), naive: true, naiveOff: off, nodes: map[string]time.Time{
			"aa0000000001": tT.Add(-time.Minute), "aa0000000002": tT.Add(-30 * time.Minute)}}), 0)
		m := newFed(t, &now, e, nil)
		snap, _ := m.Fetch(context.Background())
		a := snap.Nodes["aa0000000001"]
		wantAge := time.Minute
		if name == "within 30m" {
			wantAge = 0 // read as UTC, not corrected, then clamped to the source time
		}
		if got := snap.Timestamp.Sub(a.LastSeen); got != wantAge || snap.Sources["ffa"].Held {
			t.Errorf("%s: age %v, want %v (held %v)", name, got, wantAge, snap.Sources["ffa"].Held)
		}
		if b := snap.Nodes["aa0000000002"]; name != "within 30m" && snap.Timestamp.Sub(b.LastSeen) != 30*time.Minute {
			t.Errorf("%s: second node age %v", name, snap.Timestamp.Sub(b.LastSeen))
		}
	}
}

func TestExportUnusableTimesAndInvalidIDs(t *testing.T) {
	now := tT
	e := &exportServer{}
	nodes := idsAt(0, 12, tT)
	nodes["not-a-node-id"] = tT
	e.set(exportJSON(1,
		xsrc{id: "ffa", name: "A", dataTS: tp(tT), nodes: nodes, raw: map[string]string{"aa0000000003": "", "aa0000000004": "yesterday"}},
		xsrc{id: "ffb", name: "B", dataTS: tp(tT), nodes: idsAt(100, 12, tT), raw: map[string]string{"aa0000000064": "", "aa0000000065": "", "aa0000000066": ""}},
	), 0)
	m := newFed(t, &now, e, nil)
	snap, _ := m.Fetch(context.Background())
	a := snap.Sources["ffa"]
	if a.Held || a.Unusable != 2 || a.InvalidIDs != 1 || a.Nodes != 12 || !snap.HeldNodes["aa0000000003"] || !snap.HeldNodes["aa0000000004"] || snap.HeldNodes["aa0000000001"] {
		t.Errorf("a: %+v held nodes %v", a, snap.HeldNodes)
	}
	if _, ok := snap.Nodes["aa0000000003"]; !ok {
		t.Error("a node with an unusable time must stay present")
	}
	if b := snap.Sources["ffb"]; !b.Held || b.Reason != "parse_error" {
		t.Errorf("more than 20%% unusable must hold the source: %+v", b)
	}
}

func TestExportSkippedSourcesLoggedOnce(t *testing.T) {
	now := tT
	e := &exportServer{}
	e.set(exportJSON(1, xsrc{id: "ffmuc-1", community: "ffmuc", name: "M", dataTS: tp(tT), nodes: ids(1, tT)}, xsrc{id: "Bad ID", name: "X", dataTS: tp(tT)}), 0)
	xf := &feed{}
	xf.set(tT, idsAt(90, 1, tT))
	xs := serveFeed(t, xf)
	xs.Key = "ffmuc"
	logs := &logBuf{}
	m := newFed(t, &now, e, func(c *MultiConfig) {
		c.Static, c.FederationInterval, c.Log = []Spec{xs}, 0, slog.New(slog.NewTextHandler(logs, nil))
	})
	for range 3 {
		_, _ = m.Fetch(context.Background())
	}
	out := logs.String()
	if strings.Count(out, "export source skipped") != 2 || !strings.Contains(out, "explicit source ffmuc") || !strings.Contains(out, "invalid source id") {
		t.Errorf("logs: %s", out)
	}
}
