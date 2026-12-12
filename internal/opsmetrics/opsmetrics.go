// Package opsmetrics collects operational metrics of the service itself and
// serves them in the Prometheus text format. Labels are low-cardinality only
// (channel, kind, result); never addresses, tokens, hostnames or ids.
package opsmetrics

import (
	"net/http"
	"runtime"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
	"github.com/freifunkMUC/node-alert/internal/promtext"
)

// Cycle results.
const (
	CycleOK           = "ok"
	CycleFetchError   = "fetch_error"
	CycleStale        = "stale"
	CycleFuture       = "future"
	CycleRejectedDrop = "rejected_drop"
	CycleStoreError   = "store_error" // the store failed while evaluating accepted data
)

var cycleResults = []string{CycleOK, CycleFetchError, CycleStale, CycleFuture, CycleRejectedDrop, CycleStoreError}

// Send results.
const (
	SendOK      = "ok"
	SendError   = "error"
	SendTimeout = "timeout"
)

// States are the node state counts of the last cycle.
type States struct{ Online, Offline, Sent, Suppressed, Pending int }

// Updates counts subscribed nodes by firmware status in the last cycle.
type Updates struct{ Current, Available, Unknown int }

type fwStat struct {
	ok, failed uint64
	lastOK     time.Time
}

type sendKey struct{ channel, kind, result string }

// Registry holds the counters and gauges. All methods are safe for concurrent
// use and for a nil receiver (no-ops).
type Registry struct {
	start time.Time

	mu           sync.Mutex
	sends        map[sendKey]uint64
	cycles       map[string]uint64
	lastCycle    time.Time
	lastOK       time.Time
	dataTime     time.Time
	snapNodes    int
	subscribed   int
	states       States
	outageDomain int
	outageGlobal bool
	warmup       bool
	fw           map[string]*fwStat
	updates      Updates
	updatesSet   bool

	// Several sources only: aggregates, never one series per source (federation
	// has ~200 sources; per-source detail is in the logs).
	multi                      bool
	srcTotal, srcHealthy       int
	srcHeld                    map[string]int
	heldUnhealthy, heldUnknown int
}

// New creates a Registry.
func New() *Registry {
	return &Registry{start: time.Now(), sends: map[sendKey]uint64{}, cycles: map[string]uint64{}}
}

// Send counts one delivery attempt.
func (r *Registry) Send(channel, kind, result string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.sends[sendKey{channel, kind, result}]++
	r.mu.Unlock()
}

// Firmware counts one manifest fetch of a branch.
func (r *Registry) Firmware(branch string, ok bool, at time.Time) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fw == nil {
		r.fw = map[string]*fwStat{}
	}
	f := r.fw[branch]
	if f == nil {
		f = &fwStat{}
		r.fw[branch] = f
	}
	if ok {
		f.ok++
		f.lastOK = at
	} else {
		f.failed++
	}
}

// FirmwareStates records the firmware status of the subscribed nodes.
func (r *Registry) FirmwareStates(u Updates) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.updates, r.updatesSet = u, true
	r.mu.Unlock()
}

// SourceHealth records how many sources the last fetch had and how many were healthy.
func (r *Registry) SourceHealth(total, healthy int, heldByReason map[string]int) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.multi, r.srcTotal, r.srcHealthy, r.srcHeld = true, total, healthy, heldByReason
	r.mu.Unlock()
}

// HeldNodes records subscribed nodes left untouched in the last cycle because
// their source was unhealthy or unknown.
func (r *Registry) HeldNodes(unhealthy, unknown int) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.heldUnhealthy, r.heldUnknown = unhealthy, unknown
	r.mu.Unlock()
}

// Cycle counts a finished cycle; the last-cycle timestamp always moves, the
// last-successful one only for CycleOK.
func (r *Registry) Cycle(result string, at time.Time) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.cycles[result]++
	r.lastCycle = at
	if result == CycleOK {
		r.lastOK = at
	}
	r.mu.Unlock()
}

// Data records the generation time and node count of the latest fetched snapshot.
func (r *Registry) Data(ts time.Time, nodes int) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.dataTime, r.snapNodes = ts, nodes
	r.mu.Unlock()
}

// Evaluated records the results of a completed evaluation.
func (r *Registry) Evaluated(subscribed int, s States, outageDomains int, outageGlobal, warm bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.subscribed, r.states, r.outageDomain, r.outageGlobal, r.warmup = subscribed, s, outageDomains, outageGlobal, !warm
	r.mu.Unlock()
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func ts(t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return float64(t.UnixNano()) / 1e9
}

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "devel"
}

// Handler serves the metrics; store statistics are read at scrape time.
func (r *Registry) Handler(st core.Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		stats, err := st.Stats(req.Context())
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", promtext.ContentType)
		r.write(promtext.New(w), stats)
	})
}

func (r *Registry) write(p *promtext.Writer, stats core.StoreStats) {
	if r == nil {
		r = New()
	}
	r.mu.Lock()
	sends := make([]sendKey, 0, len(r.sends))
	sendN := make(map[sendKey]uint64, len(r.sends))
	for k, v := range r.sends {
		sends = append(sends, k)
		sendN[k] = v
	}
	cycles := make(map[string]uint64, len(r.cycles))
	for k, v := range r.cycles {
		cycles[k] = v
	}
	last, lastOK, data := r.lastCycle, r.lastOK, r.dataTime
	snapNodes, subscribed, states := r.snapNodes, r.subscribed, r.states
	od, og, warm := r.outageDomain, r.outageGlobal, r.warmup
	fw := make(map[string]fwStat, len(r.fw))
	for k, v := range r.fw {
		fw[k] = *v
	}
	upd, updSet := r.updates, r.updatesSet
	multi, srcTotal, srcHealthy, heldU, heldK := r.multi, r.srcTotal, r.srcHealthy, r.heldUnhealthy, r.heldUnknown
	srcHeld := r.srcHeld
	r.mu.Unlock()

	sort.Slice(sends, func(i, j int) bool {
		a, b := sends[i], sends[j]
		if a.channel != b.channel {
			return a.channel < b.channel
		}
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		return a.result < b.result
	})
	for _, k := range sends {
		p.Sample("node_alert_sends_total", "counter", "Delivery attempts by channel, event kind and result.",
			promtext.Labels{"channel": k.channel, "kind": k.kind, "result": k.result}, float64(sendN[k]))
	}
	for _, res := range cycleResults {
		p.Sample("node_alert_cycles_total", "counter", "Monitor cycles by result.",
			promtext.Labels{"result": res}, float64(cycles[res]))
	}
	g := func(name, help string, l promtext.Labels, v float64) { p.Sample(name, "gauge", help, l, v) }
	g("node_alert_last_cycle_timestamp_seconds", "Unix time of the last finished cycle.", nil, ts(last))
	g("node_alert_last_successful_cycle_timestamp_seconds", "Unix time of the last cycle that evaluated accepted data.", nil, ts(lastOK))
	g("node_alert_data_timestamp_seconds", "Generation time of the latest fetched map data.", nil, ts(data))
	g("node_alert_snapshot_nodes", "Nodes in the latest fetched snapshot.", nil, float64(snapNodes))
	g("node_alert_subscribed_nodes", "Distinct subscribed nodes in the last cycle.", nil, float64(subscribed))
	for _, s := range []struct {
		name string
		n    int
	}{{"online", states.Online}, {"offline", states.Offline}, {"sent", states.Sent}, {"suppressed", states.Suppressed}, {"pending", states.Pending}} {
		g("node_alert_states", "Subscribed nodes by state in the last cycle.", promtext.Labels{"state": s.name}, float64(s.n))
	}
	g("node_alert_mass_outage_active", "Domains in mass outage (scope domain) or 0/1 (scope global).", promtext.Labels{"scope": "domain"}, float64(od))
	g("node_alert_mass_outage_active", "Domains in mass outage (scope domain) or 0/1 (scope global).", promtext.Labels{"scope": "global"}, b2f(og))
	g("node_alert_warmup", "1 while the history is too short for offline alerts.", nil, b2f(warm))

	if multi {
		for _, x := range []struct {
			state string
			n     int
		}{{"total", srcTotal}, {"healthy", srcHealthy}, {"held", srcTotal - srcHealthy}} {
			g("node_alert_sources", "Data sources in the last fetch by state (held: data unusable, nodes untouched).", promtext.Labels{"state": x.state}, float64(x.n))
		}
		for _, reason := range core.HeldReasons {
			g("node_alert_held_sources", "Held sources in the last fetch by reason.", promtext.Labels{"reason": reason}, float64(srcHeld[reason]))
		}
		g("node_alert_held_nodes", "Subscribed nodes left untouched in the last cycle, by reason.", promtext.Labels{"reason": "source_unhealthy"}, float64(heldU))
		g("node_alert_held_nodes", "Subscribed nodes left untouched in the last cycle, by reason.", promtext.Labels{"reason": "source_unknown"}, float64(heldK))
	}

	branches := make([]string, 0, len(fw))
	for b := range fw {
		branches = append(branches, b)
	}
	sort.Strings(branches)
	for _, b := range branches {
		l := func(res string) promtext.Labels { return promtext.Labels{"branch": b, "result": res} }
		p.Sample("node_alert_firmware_fetches_total", "counter", "Firmware manifest fetches by branch and result.", l("ok"), float64(fw[b].ok))
		p.Sample("node_alert_firmware_fetches_total", "counter", "Firmware manifest fetches by branch and result.", l("error"), float64(fw[b].failed))
		g("node_alert_firmware_manifest_fetch_timestamp_seconds", "Unix time of the last successful manifest fetch.", promtext.Labels{"branch": b}, ts(fw[b].lastOK))
	}
	if updSet {
		for _, s := range []struct {
			name string
			n    int
		}{{"current", upd.Current}, {"available", upd.Available}, {"unknown", upd.Unknown}} {
			g("node_alert_firmware_nodes", "Subscribed nodes by firmware status in the last cycle.", promtext.Labels{"status": s.name}, float64(s.n))
		}
	}

	chans := make([]string, 0, len(stats.Subscribers))
	for c := range stats.Subscribers {
		chans = append(chans, string(c))
	}
	sort.Strings(chans)
	for _, c := range chans {
		g("node_alert_subscribers", "Subscribers by channel.", promtext.Labels{"channel": c}, float64(stats.Subscribers[core.Channel(c)]))
	}
	g("node_alert_subscriptions", "Node subscriptions.", nil, float64(stats.Subscriptions))
	g("node_alert_pending_requests", "Unconfirmed subscription requests.", nil, float64(stats.Pending))
	g("node_alert_scrape_tokens", "Subscribers with a scrape token.", nil, float64(stats.ScrapeTokens))

	g("node_alert_build_info", "Build information.", promtext.Labels{"version": version()}, 1)
	g("node_alert_process_start_time_seconds", "Unix time the process started.", nil, ts(r.start))
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	g("node_alert_go_goroutines", "Number of goroutines.", nil, float64(runtime.NumGoroutine()))
	g("node_alert_go_memstats_heap_alloc_bytes", "Heap bytes allocated and in use.", nil, float64(ms.HeapAlloc))
}
