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
