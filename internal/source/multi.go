package source

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

const (
	maxConcurrent  = 8
	defaultTimeout = time.Minute
	maxDropRejects = 30 // fetches rejected for a node count drop before one is accepted anyway
	minOverlapIDs  = 10 // previous ids from which the id overlap guard applies
	initialCode    = "init"
)

// Spec is one configured source.
type Spec struct {
	Key       string
	Name      string // display name, optional
	URL       string
	Community string // community key (federation), for the selector; empty: the key
}

// ExportConfig enables the federation: one export of a freifunk-map-modern
// instance (see export.go) provides many sources.
type ExportConfig struct {
	URL     string
	Include []string // community keys; matches the community or any of its keys
	Exclude []string
}

// MultiConfig configures Multi.
type MultiConfig struct {
	Static     []Spec        // operator-configured sources
	Export     *ExportConfig // optional federation export
	Client     *http.Client  // for Static and the export; nil means http.DefaultClient
	StaleAfter time.Duration // data older (or newer) than this makes a source unhealthy
	// FederationInterval spaces fetches of the export (0: every cycle); in
	// between its last data is reused and the stale limit of its sources grows by it.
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

	exportAt  time.Time // start of the last export fetch attempt
	exportVal validators
	exportGen time.Time         // generated_at of the last export read
	exportErr error             // outcome of the last export fetch
	skipped   map[string]string // export sources skipped, with the reason (logged once)
}

type state struct {
	spec     Spec
	fed      bool // delivered by the federation export
	f        *Fetcher
	val      validators
	good     *core.Snapshot       // last good parse, in the source's own clock
	count    int                  // nodes of good
	rejects  int                  // consecutive count-drop rejections
	err      error                // outcome of the last fetch
	code     string               // last evaluated held reason ("" healthy), for transition logs
	errCode  string               // core.Held* code of err
	unusable map[string]bool      // ids of good without a usable time
	invalid  int                  // entries of good skipped for an invalid id
	naiveOff time.Duration        // zone offset applied to times without a zone
	ref      map[string]core.Node // ids of the previous data while good is nil (state recreated)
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
	return &Multi{cfg: cfg, states: map[string]*state{}, winner: map[string]string{}, skipped: map[string]string{}}
}

// Fetch fetches all sources and returns the merged snapshot. Unhealthy sources
// are reported in Snapshot.Sources with Held set; their nodes keep the last
// good data. It fails only when there is no source at all.
func (m *Multi) Fetch(ctx context.Context) (core.Snapshot, error) {
	if len(m.cfg.Static) == 0 && m.cfg.Export == nil {
		return core.Snapshot{}, errors.New("source: no sources available")
	}
	active := map[string]bool{}
	var work []*state
	for _, sp := range m.cfg.Static {
		active[sp.Key] = true
		st := m.states[sp.Key]
		if st == nil || st.spec.URL != sp.URL || st.fed {
			ns := &state{f: New(sp.URL, m.cfg.Client), code: initialCode}
			ns.f.lenient = true
			if st != nil { // same key, new URL: the old ids and count still guard the new data
				ns.count, ns.ref, ns.code = st.count, st.idRef(), st.code
			}
			st = ns
			m.states[sp.Key] = st
		}
		st.spec = sp
		work = append(work, st)
	}
	for k, st := range m.states {
		if !st.fed && !active[k] {
			delete(m.states, k)
		}
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrent)
	for _, st := range work {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			m.refresh(ctx, st)
		}()
	}
	if m.cfg.Export != nil {
		m.refreshExport(ctx, active)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return core.Snapshot{}, err
	}
	for _, st := range m.states {
		if st.fed {
			work = append(work, st)
		}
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
	snap, x, nv, notModified, err := st.f.get(cctx, st.val)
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
		if m.accept(st, snap, x) {
			st.val = nv
		}
	}
}

// accept applies the plausibility guards to freshly fetched data and, if it
// passes, makes it the source's last good data.
func (m *Multi) accept(st *state, snap core.Snapshot, x *parseExtra) bool {
	if x != nil {
		off := naiveOffset(snap.Nodes, x.naive, snap.Timestamp)
		for id := range x.naive {
			n := snap.Nodes[id]
			n.LastSeen = n.LastSeen.Add(off)
			snap.Nodes[id] = n
		}
		if off != st.naiveOff {
			m.cfg.Log.Info("source times without zone: offset changed", "source", st.spec.Key, "from", st.naiveOff, "to", off)
			st.naiveOff = off
		}
		if n := len(snap.Nodes); n >= minOverlapIDs && 5*len(x.unusable) > n {
			st.fail(core.HeldParseError, fmt.Errorf("%d of %d nodes have no usable last-seen time", len(x.unusable), n))
			return false
		}
		if len(x.unusable) != len(st.unusable) || x.invalid != st.invalid {
			m.cfg.Log.Debug("source nodes skipped or held", "source", st.spec.Key, "unusable_time", len(x.unusable), "invalid_id", x.invalid)
		}
	}
	n := len(snap.Nodes)
	if st.fed && n > m.cfg.MaxNodesPerSource {
		st.fail(core.HeldCap, fmt.Errorf("too many nodes (%d, limit %d)", n, m.cfg.MaxNodesPerSource))
		return false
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
			return false
		}
		m.cfg.Log.Warn("source data accepted after repeated rejection", "source", st.spec.Key, "host", hostOf(st.spec.URL), "reason", why.Error())
	}
	st.rejects = 0
	st.good, st.ref, st.count, st.err, st.errCode = &snap, nil, n, nil, ""
	st.unusable, st.invalid = nil, 0
	if x != nil {
		st.unusable, st.invalid = x.unusable, x.invalid
	}
	return true
}

// merge builds the snapshot at time T. Every node's LastSeen is shifted by
// T minus the source's own timestamp, so offline age is measured against the
// source's clock (T - LastSeen' = sourceTimestamp - LastSeen).
func (m *Multi) merge(work []*state, T time.Time) core.Snapshot {
	sort.Slice(work, func(i, j int) bool { return work[i].spec.Key < work[j].spec.Key })
	out := core.Snapshot{
		Timestamp: T, Nodes: map[string]core.Node{}, Mesh: map[string][]string{},
		Sources: make(map[string]core.SourceInfo, len(work)), HeldNodes: map[string]bool{},
	}
	meshSets := map[string]map[string]bool{}
	fedNodes := 0
	dups := map[string]bool{}
	// Ids of the operator-configured sources; federation sources cannot provide them.
	own := map[string]bool{}
	for _, st := range work {
		if !st.fed {
			for id := range st.idRef() {
				own[id] = true
			}
		}
	}
	for _, st := range work {
		key := st.spec.Key
		code, detail := m.unhealthy(st, T)
		if st.fed && st.good != nil && code == "" {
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
		info := core.SourceInfo{Name: st.spec.Name, Community: st.spec.Community, Held: held, Reason: code}
		if st.good != nil {
			info.Timestamp = st.good.Timestamp
		}
		if st.good == nil || code == core.HeldCap {
			out.Sources[key] = info
			continue
		}
		info.Nodes, info.Unusable, info.InvalidIDs = len(st.good.Nodes), len(st.unusable), st.invalid
		out.Sources[key] = info
		shift := T.Sub(st.good.Timestamp)
		for id, n := range st.good.Nodes {
			if st.fed && own[id] {
				continue
			}
			n.Source, n.Community = key, st.spec.Name
			bad := st.unusable[id]
			if bad || n.LastSeen.After(st.good.Timestamp) {
				n.LastSeen = st.good.Timestamp // no LastSeen in the source's future
			}
			n.LastSeen = n.LastSeen.Add(shift)
			if old, dup := out.Nodes[id]; dup {
				dups[id] = true
				oldHeld := out.Sources[old.Source].Held
				oldBad := out.HeldNodes[id]
				switch {
				case bad && !oldBad:
					continue // a usable time wins
				case !bad && oldBad:
				case m.winner[id] == old.Source && !oldHeld:
					continue // sticky: the previous winner stays while healthy
				case m.winner[id] == key && !held:
				case (held && !oldHeld) || (held == oldHeld && !n.LastSeen.After(old.LastSeen)):
					continue
				}
			}
			out.Nodes[id] = n
			if bad {
				out.HeldNodes[id] = true
			} else {
				delete(out.HeldNodes, id)
			}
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
	if st.fed {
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
	case st.fed:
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
