package source

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/freifunkMUC/node-alert/internal/federation"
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

func TestMultiFederationPacingAndStaleLimit(t *testing.T) {
	now := tT
	f := &feed{}
	f.set(tT, ids(2, tT))
	fs := httptest.NewServer(f)
	defer fs.Close()
	dir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"fed":{"name":"Fed Town","nodeMaps":[{"technicalType":"meshviewer","url":%q}]}}`, fs.URL+"/meshviewer.json")
	}))
	defer dir.Close()
	m := NewMulti(MultiConfig{
		Directory:  &federation.Directory{URL: dir.URL, Client: http.DefaultClient, Refresh: time.Hour, Now: func() time.Time { return now }},
		SafeClient: http.DefaultClient, StaleAfter: 10 * time.Minute, FederationInterval: 5 * time.Minute,
		Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	snap, err := m.Fetch(context.Background())
	if err != nil || snap.Sources["fed"].Name != "Fed Town" || snap.Nodes["aa0000000000"].Community != "Fed Town" {
		t.Fatalf("%+v %v", snap.Sources, err)
	}
	now = tT.Add(time.Minute)
	if snap, _ = m.Fetch(context.Background()); f.hits.Load() != 1 || snap.Sources["fed"].Held {
		t.Errorf("paced: hits %d held %v", f.hits.Load(), snap.Sources["fed"].Held)
	}
	// 14m old data is still healthy (limit 10m + 5m pace), 16m is not.
	now = tT.Add(14 * time.Minute)
	f.set(tT, ids(2, tT))
	if snap, _ = m.Fetch(context.Background()); f.hits.Load() != 2 || snap.Sources["fed"].Held {
		t.Errorf("hits %d held %v", f.hits.Load(), snap.Sources["fed"].Held)
	}
	now = tT.Add(16 * time.Minute)
	if snap, _ = m.Fetch(context.Background()); !snap.Sources["fed"].Held {
		t.Error("stale beyond the paced limit must hold")
	}
}

func TestMultiExplicitWinsOverFederation(t *testing.T) {
	now := tT
	f := &feed{}
	f.set(tT, ids(1, tT))
	fs := httptest.NewServer(f)
	defer fs.Close()
	dir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"ffmuc":{"name":"M","nodeMaps":[{"technicalType":"meshviewer","url":%q}]},
			"other":{"name":"O","nodeMaps":[{"technicalType":"meshviewer","url":%q}]}}`, fs.URL+"/x.json", fs.URL+"/meshviewer.json")
	}))
	defer dir.Close()
	m := NewMulti(MultiConfig{
		Static:    []Spec{{Key: "ffmuc", URL: fs.URL + "/meshviewer.json"}},
		Directory: &federation.Directory{URL: dir.URL, Client: http.DefaultClient, Refresh: time.Hour, Now: func() time.Time { return now }},
		Client:    http.DefaultClient, SafeClient: http.DefaultClient, StaleAfter: time.Hour,
		Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	snap, err := m.Fetch(context.Background())
	if err != nil || len(snap.Sources) != 1 || f.hits.Load() != 1 {
		t.Fatalf("sources %v hits %d err %v", snap.Sources, f.hits.Load(), err)
	}
}

func TestMultiNodeLimits(t *testing.T) {
	now := tT
	mk := func(base, n int) Spec { f := &feed{}; f.set(tT, idsAt(base, n, tT)); return serveFeed(t, f) }
	big, s1, s2 := mk(0, 30), mk(40, 5), mk(50, 5)
	dir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"big":{"name":"B","nodeMaps":[{"technicalType":"nodelist","url":%q}]},
			"s1":{"name":"S1","nodeMaps":[{"technicalType":"nodelist","url":%q}]},
			"s2":{"name":"S2","nodeMaps":[{"technicalType":"nodelist","url":%q}]}}`, big.URL+"/b", s1.URL+"/1", s2.URL+"/2")
	}))
	defer dir.Close()
	m := NewMulti(MultiConfig{
		Directory:  &federation.Directory{URL: dir.URL, Client: http.DefaultClient, Refresh: time.Hour, Now: func() time.Time { return now }},
		SafeClient: http.DefaultClient, StaleAfter: time.Hour, MaxNodesPerSource: 10, MaxNodesFederation: 7,
		Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	snap, err := m.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Sources["big"].Held || snap.Sources["s1"].Held || !snap.Sources["s2"].Held || len(snap.Nodes) != 5 {
		t.Errorf("limits: %+v nodes %d", snap.Sources, len(snap.Nodes))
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

func TestMultiIDSpaceGuardAndURLChangeCarryOver(t *testing.T) {
	now := tT
	a, b := &feed{list: true}, &feed{}
	a.set(tT, idsAt(0, 20, tT))
	b.set(tT, idsAt(100, 20, tT)) // other id space (e.g. nodelist to meshviewer ids)
	sa, sb := httptest.NewServer(a), httptest.NewServer(b)
	defer sa.Close()
	defer sb.Close()
	url := sa.URL + "/a"
	dir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"fed":{"name":"F","nodeMaps":[{"technicalType":"nodelist","url":%q}]}}`, url)
	}))
	defer dir.Close()
	logs := &logBuf{}
	d := &federation.Directory{URL: dir.URL, Client: http.DefaultClient, Refresh: time.Minute, Now: func() time.Time { return now }}
	m := NewMulti(MultiConfig{Directory: d, SafeClient: http.DefaultClient, StaleAfter: time.Hour,
		Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(logs, nil))})
	if snap, _ := m.Fetch(context.Background()); snap.Sources["fed"].Held || len(snap.Nodes) != 20 {
		t.Fatalf("%+v", snap.Sources)
	}
	url = sb.URL + "/b" // the directory moves the key to another URL
	now = now.Add(2 * time.Minute)
	b.set(now, idsAt(100, 20, now))
	for i := range maxDropRejects {
		snap, _ := m.Fetch(context.Background())
		if !snap.Sources["fed"].Held || snap.Sources["fed"].Reason != "rejected" {
			t.Fatalf("round %d: ids of another space must stay held: %+v", i, snap.Sources["fed"])
		}
	}
	if snap, _ := m.Fetch(context.Background()); snap.Sources["fed"].Held {
		t.Error("accepted after repeated rejection")
	}
	out := logs.String()
	if !strings.Contains(out, "source held") || !strings.Contains(out, "reason=rejected") || strings.Contains(out, "http://") {
		t.Errorf("transition log: %s", out)
	}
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

func TestMultiFederationConcurrencyAndBodyLimit(t *testing.T) {
	now := tT
	var cur, hi atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := cur.Add(1)
		for {
			o := hi.Load()
			if n <= o || hi.CompareAndSwap(o, n) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		cur.Add(-1)
		_, _ = fmt.Fprintf(w, `{"timestamp":%q,"nodes":[]}`, tT.Format(time.RFC3339))
	})
	srv := httptest.NewServer(h)
	defer srv.Close()
	var body strings.Builder
	body.WriteString("{")
	for i := range 12 {
		if i > 0 {
			body.WriteString(",")
		}
		fmt.Fprintf(&body, `"c%d":{"name":"C","nodeMaps":[{"technicalType":"nodelist","url":"%s/%d"}]}`, i, srv.URL, i)
	}
	body.WriteString("}")
	dir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body.String()) }))
	defer dir.Close()
	m := NewMulti(MultiConfig{
		Directory:  &federation.Directory{URL: dir.URL, Client: http.DefaultClient, Refresh: time.Hour, Now: func() time.Time { return now }},
		SafeClient: http.DefaultClient, StaleAfter: time.Hour, Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if _, err := m.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hi.Load() > maxFederationConcurrent || hi.Load() < 2 {
		t.Errorf("concurrent federation fetches = %d, want 2..%d", hi.Load(), maxFederationConcurrent)
	}
	for k, st := range m.states {
		if st.f.limit != maxBodyFederation {
			t.Errorf("%s: body limit %d", k, st.f.limit)
		}
	}
	if New("https://x", nil).limit != maxBody {
		t.Error("explicit sources keep the 64 MiB limit")
	}
}
