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
	// Federation data is untrusted: smaller bodies and fewer parallel fetches
	// (explicit sources keep maxBody and are never blocked by them).
	maxBodyFederation       = 16 << 20
	maxFederationConcurrent = 4
	minOverlapIDs           = 10 // previous ids from which the id overlap guard applies
	initialCode             = "init"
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
	winner map[string]string // duplicate id -> source key that won the last merge
}

type state struct {
	spec      Spec
	untrusted bool
	f         *Fetcher
	val       validators
	good      *core.Snapshot       // last good parse, in the source's own clock
	count     int                  // nodes of good
	rejects   int                  // consecutive count-drop rejections
	err       error                // outcome of the last fetch
	code      string               // last evaluated held reason ("" healthy), for transition logs
	errCode   string               // core.Held* code of err
	ref       map[string]core.Node // ids of the previous data while good is nil (state recreated)
	fetchedAt time.Time            // start of the last fetch attempt (pacing)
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
	return &Multi{cfg: cfg, states: map[string]*state{}, winner: map[string]string{}}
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
			ns := &state{f: New(t.spec.URL, c), untrusted: t.untrusted, code: initialCode}
			if t.untrusted {
				ns.f.limit = maxBodyFederation
			}
			if st != nil { // same key, new URL or type: the old ids and count still guard the new data
				ns.count, ns.ref, ns.code = st.count, st.idRef(), st.code
			}
			st = ns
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
	fedSem := make(chan struct{}, maxFederationConcurrent)
	start := m.cfg.Now()
	for _, st := range work {
		if st.untrusted && !st.fetchedAt.IsZero() && start.Sub(st.fetchedAt) < m.cfg.FederationInterval {
			continue // paced: reuse the last snapshot (and error), failures too
		}
		st.fetchedAt = start
		wg.Add(1)
		go func() {
			defer wg.Done()
			if st.untrusted { // taken first, so waiting federation fetches never hold a general slot
				fedSem <- struct{}{}
				defer func() { <-fedSem }()
			}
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

// idRef returns the ids of the last good data (or of the data before the
// state was recreated).
func (st *state) idRef() map[string]core.Node {
	if st.good != nil {
		return st.good.Nodes
	}
	return st.ref
}

func (st *state) fail(code string, err error) { st.errCode, st.err = code, err }

// refresh fetches one source and updates its state; the state is only touched
// by this goroutine.
func (m *Multi) refresh(ctx context.Context, st *state) {
	cctx, cancel := context.WithTimeout(ctx, m.cfg.Timeout)
	defer cancel()
	snap, nv, notModified, err := st.f.get(cctx, st.val)
	switch {
	case err != nil:
		var pe *parseError
		if errors.As(err, &pe) {
			st.fail(core.HeldParseError, err)
		} else {
			st.fail(core.HeldFetchFailed, err)
		}
	case notModified:
		st.err, st.errCode = nil, ""
	default:
		n := len(snap.Nodes)
		if st.untrusted && n > m.cfg.MaxNodesPerSource {
			st.fail(core.HeldCap, fmt.Errorf("too many nodes (%d, limit %d)", n, m.cfg.MaxNodesPerSource))
			return
		}
		// Count drop and id-space change (e.g. nodelist to meshviewer ids) are
		// rejected alike, until maxDropRejects fetches in a row insist.
		ref := st.idRef()
		var why error
		if st.count > 0 && 2*n < st.count {
			why = fmt.Errorf("node count dropped by more than half (%d, previous %d)", n, st.count)
		} else if len(ref) >= minOverlapIDs {
			common := 0
			for id := range snap.Nodes {
				if _, ok := ref[id]; ok {
					common++
				}
			}
			if 2*common < len(ref) {
				why = fmt.Errorf("node ids changed (%d of %d previous ids present)", common, len(ref))
			}
		}
		if why != nil {
			if st.rejects++; st.rejects <= maxDropRejects {
				if st.rejects == 1 {
					m.cfg.Log.Warn("source data rejected", "source", st.spec.Key, "host", hostOf(st.spec.URL), "reason", why.Error())
				}
				st.fail(core.HeldRejected, why)
				return
			}
			m.cfg.Log.Warn("source data accepted after repeated rejection", "source", st.spec.Key, "host", hostOf(st.spec.URL), "reason", why.Error())
		}
		st.rejects = 0
		st.good, st.ref, st.count, st.val, st.err, st.errCode = &snap, nil, n, nv, nil, ""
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
	dups := map[string]bool{}
	for _, st := range work {
		key := st.spec.Key
		code, detail := m.unhealthy(st, T)
		if st.untrusted && st.good != nil && code == "" {
			if fedNodes+st.count > m.cfg.MaxNodesFederation {
				code, detail = core.HeldCap, "federation node limit reached"
			} else {
				fedNodes += st.count
			}
		}
		held := code != ""
		if code != st.code {
			m.logTransition(st, code, detail)
			st.code = code
		}
		info := core.SourceInfo{Name: st.spec.Name, Held: held, Reason: code}
		if st.good != nil {
			info.Timestamp = st.good.Timestamp
		}
		if st.good == nil || code == core.HeldCap {
			out.Sources[key] = info
			continue
		}
		info.Nodes = len(st.good.Nodes)
		out.Sources[key] = info
		shift := T.Sub(st.good.Timestamp)
		for id, n := range st.good.Nodes {
			n.Source, n.Community = key, st.spec.Name
			if n.LastSeen.After(st.good.Timestamp) {
				n.LastSeen = st.good.Timestamp // no LastSeen in the source's future
			}
			n.LastSeen = n.LastSeen.Add(shift)
			if old, dup := out.Nodes[id]; dup {
				dups[id] = true
				oldHeld := out.Sources[old.Source].Held
				switch {
				case m.winner[id] == old.Source && !oldHeld:
					continue // sticky: the previous winner stays while healthy
				case m.winner[id] == key && !held:
				case (held && !oldHeld) || (held == oldHeld && !n.LastSeen.After(old.LastSeen)):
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
	m.winner = make(map[string]string, len(dups))
	for id := range dups {
		m.winner[id] = out.Nodes[id].Source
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

// unhealthy returns the held reason code and detail of a source, or "", "".
func (m *Multi) unhealthy(st *state, T time.Time) (string, string) {
	if st.err != nil {
		return st.errCode, st.err.Error()
	}
	if st.good == nil {
		return core.HeldFetchFailed, "no data yet"
	}
	age := T.Sub(st.good.Timestamp)
	limit := m.cfg.StaleAfter
	if st.untrusted {
		limit += m.cfg.FederationInterval // data may be reused for one interval
	}
	switch {
	case age > limit:
		return core.HeldStale, "data age " + age.Round(time.Second).String()
	case -age > limit:
		return core.HeldFuture, "data ahead by " + (-age).Round(time.Second).String()
	}
	return "", ""
}

// logTransition logs a change of a source's health once (key and host only, never the URL).
func (m *Multi) logTransition(st *state, code, detail string) {
	attrs := []any{"source", st.spec.Key, "host", hostOf(st.spec.URL)}
	switch {
	case code == "":
		m.cfg.Log.Info("source healthy", attrs...)
	case st.untrusted:
		m.cfg.Log.Info("source held", append(attrs, "reason", code, "detail", detail)...)
	default: // an operator-configured source is worth a warning
		m.cfg.Log.Warn("source held", append(attrs, "reason", code, "detail", detail)...)
	}
}

// hostOf returns only the host of a URL, for logs (no path, query or credentials).
func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Hostname()
	}
	return ""
}
