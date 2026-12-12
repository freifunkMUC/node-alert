package source

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
	"github.com/freifunkMUC/node-alert/internal/federation"
)

const (
	maxConcurrent  = 8
	defaultTimeout = time.Minute
	maxDropRejects = 30 // fetches rejected for a node count drop before one is accepted anyway
)

// Spec is one configured source.
type Spec struct {
	Key  string
	Name string // display name, optional
	URL  string
}

// MultiConfig configures Multi.
type MultiConfig struct {
	Static     []Spec                // operator-configured sources, fetched with Client
	Directory  *federation.Directory // optional discovery; its sources are fetched with SafeClient
	Client     *http.Client          // for Static; nil means http.DefaultClient
	SafeClient *http.Client          // for federation sources: public addresses only
	StaleAfter time.Duration         // data older (or newer) than this makes a source unhealthy
	// FederationInterval spaces fetches of federation sources (0: every cycle);
	// in between their last snapshot is reused and their stale limit grows by it.
	FederationInterval time.Duration
	MaxNodesPerSource  int              // federation sources with more nodes are rejected (default 20000)
	MaxNodesFederation int              // federation nodes in total; sources beyond it are skipped (default 200000)
	Timeout            time.Duration    // per source and cycle, default 1m
	Now                func() time.Time // default time.Now
	Log                *slog.Logger
}

// Multi fetches several sources concurrently and merges them into one snapshot.
type Multi struct {
	cfg    MultiConfig
	states map[string]*state
}

type state struct {
	spec      Spec
	untrusted bool
	f         *Fetcher
	val       validators
	good      *core.Snapshot // last good parse, in the source's own clock
	count     int            // nodes of good
	rejects   int            // consecutive count-drop rejections
	err       error          // outcome of the last fetch
	held      bool           // last evaluated health, for transition logs
	fetchedAt time.Time      // start of the last fetch attempt (pacing)
}

// NewMulti returns a Multi; it fetches nothing until Fetch.
func NewMulti(cfg MultiConfig) *Multi {
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.MaxNodesPerSource <= 0 {
		cfg.MaxNodesPerSource = 20000
	}
	if cfg.MaxNodesFederation <= 0 {
		cfg.MaxNodesFederation = 200000
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Multi{cfg: cfg, states: map[string]*state{}}
}

type target struct {
	spec      Spec
	untrusted bool
}

// targets lists the sources of this cycle; explicit sources win on key clash.
func (m *Multi) targets(ctx context.Context) []target {
	var out []target
	seen := map[string]bool{}
	urls := map[string]bool{}
	for _, s := range m.cfg.Static {
		seen[s.Key] = true
		urls[strings.TrimRight(s.URL, "/")] = true
		out = append(out, target{spec: s})
	}
	if m.cfg.Directory != nil {
		list, err := m.cfg.Directory.Current(ctx)
		if err != nil {
			m.cfg.Log.Warn("federation unavailable", "err", err)
		}
		for _, c := range list {
			// explicit sources win: same key or same data URL is not fetched twice
			if !seen[c.Key] && !urls[strings.TrimRight(c.URL, "/")] {
				seen[c.Key] = true
				out = append(out, target{spec: Spec{Key: c.Key, Name: c.Name, URL: c.URL}, untrusted: true})
			}
		}
	}
	return out
}

// Fetch fetches all sources and returns the merged snapshot. Unhealthy sources
// are reported in Snapshot.Sources with Held set; their nodes keep the last
// good data. It fails only when there is no source at all.
func (m *Multi) Fetch(ctx context.Context) (core.Snapshot, error) {
	ts := m.targets(ctx)
	if len(ts) == 0 {
		return core.Snapshot{}, errors.New("source: no sources available")
	}
	active := make(map[string]bool, len(ts))
	var work []*state
	for _, t := range ts {
		active[t.spec.Key] = true
		st := m.states[t.spec.Key]
		if st == nil || st.spec.URL != t.spec.URL || st.untrusted != t.untrusted {
			c := m.cfg.Client
			if t.untrusted {
				c = m.cfg.SafeClient
			}
			st = &state{f: New(t.spec.URL, c), untrusted: t.untrusted, held: true}
			m.states[t.spec.Key] = st
		}
		st.spec = t.spec
		work = append(work, st)
	}
	for k := range m.states {
		if !active[k] {
			delete(m.states, k)
		}
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrent)
	start := m.cfg.Now()
	for _, st := range work {
		if st.untrusted && !st.fetchedAt.IsZero() && start.Sub(st.fetchedAt) < m.cfg.FederationInterval {
			continue // paced: reuse the last snapshot (and error), failures too
		}
		st.fetchedAt = start
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			m.refresh(ctx, st)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return core.Snapshot{}, err
	}
	return m.merge(work, m.cfg.Now()), nil
}

// refresh fetches one source and updates its state; the state is only touched
// by this goroutine.
func (m *Multi) refresh(ctx context.Context, st *state) {
	cctx, cancel := context.WithTimeout(ctx, m.cfg.Timeout)
	defer cancel()
	snap, nv, notModified, err := st.f.get(cctx, st.val)
	switch {
	case err != nil:
		st.err = err
	case notModified:
		st.err = nil
	default:
		if n := len(snap.Nodes); st.untrusted && n > m.cfg.MaxNodesPerSource {
			st.err = fmt.Errorf("too many nodes (%d, limit %d)", n, m.cfg.MaxNodesPerSource)
			return
		} else if st.count > 0 && 2*n < st.count {
			if st.rejects++; st.rejects <= maxDropRejects {
				st.err = fmt.Errorf("node count dropped by more than half (%d, previous %d)", n, st.count)
				return
			}
		}
		st.rejects = 0
		st.good, st.count, st.val, st.err = &snap, len(snap.Nodes), nv, nil
	}
}

// merge builds the snapshot at time T. Every node's LastSeen is shifted by
// T minus the source's own timestamp, so offline age is measured against the
// source's clock (T - LastSeen' = sourceTimestamp - LastSeen).
func (m *Multi) merge(work []*state, T time.Time) core.Snapshot {
	sort.Slice(work, func(i, j int) bool { return work[i].spec.Key < work[j].spec.Key })
	out := core.Snapshot{
		Timestamp: T, Nodes: map[string]core.Node{}, Mesh: map[string][]string{},
		Sources: make(map[string]core.SourceInfo, len(work)),
	}
	meshSets := map[string]map[string]bool{}
	fedNodes := 0
	for _, st := range work {
		key := st.spec.Key
		reason := m.unhealthy(st, T)
		if st.untrusted && st.good != nil {
			if fedNodes+st.count > m.cfg.MaxNodesFederation {
				reason = "federation node limit reached"
			} else {
				fedNodes += st.count
			}
		}
		held := reason != ""
		if held != st.held {
			lvl := slog.LevelWarn
			if st.untrusted {
				lvl = slog.LevelInfo
			}
			if held {
				m.cfg.Log.Log(context.Background(), lvl, "source held", "source", key, "host", hostOf(st.spec.URL), "reason", reason)
			} else {
				m.cfg.Log.Log(context.Background(), lvl, "source healthy", "source", key)
			}
			st.held = held
		}
		info := core.SourceInfo{Name: st.spec.Name, Held: held}
		if st.good == nil || reason == "federation node limit reached" {
			out.Sources[key] = info
			continue
		}
		info.Nodes = len(st.good.Nodes)
		out.Sources[key] = info
		shift := T.Sub(st.good.Timestamp)
		for id, n := range st.good.Nodes {
			n.Source, n.Community = key, st.spec.Name
			n.LastSeen = n.LastSeen.Add(shift)
			if old, dup := out.Nodes[id]; dup {
				oldHeld := out.Sources[old.Source].Held
				if (held && !oldHeld) || (held == oldHeld && !n.LastSeen.After(old.LastSeen)) {
					continue
				}
			}
			out.Nodes[id] = n
		}
		for id, nbs := range st.good.Mesh {
			if meshSets[id] == nil {
				meshSets[id] = map[string]bool{}
			}
			for _, nb := range nbs {
				meshSets[id][nb] = true
			}
		}
		out.Links = append(out.Links, st.good.Links...)
	}
	for id, set := range meshSets {
		nbs := make([]string, 0, len(set))
		for nb := range set {
			nbs = append(nbs, nb)
		}
		sort.Strings(nbs)
		out.Mesh[id] = nbs
	}
	return out
}

// unhealthy returns why a source cannot be trusted this cycle, or "".
func (m *Multi) unhealthy(st *state, T time.Time) string {
	switch {
	case st.good == nil && st.err != nil:
		return "no data: " + st.err.Error()
	case st.good == nil:
		return "no data"
	case st.err != nil:
		return "fetch failed: " + st.err.Error()
	}
	age := T.Sub(st.good.Timestamp)
	limit := m.cfg.StaleAfter
	if st.untrusted {
		limit += m.cfg.FederationInterval // data may be reused for one interval
	}
	switch {
	case age > limit:
		return "data is stale (" + age.Round(time.Second).String() + ")"
	case -age > limit:
		return "data is from the future (" + (-age).Round(time.Second).String() + ")"
	}
	return ""
}

// hostOf returns only the host of a URL, for logs (no path, query or credentials).
func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Hostname()
	}
	return ""
}
