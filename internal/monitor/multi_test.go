package monitor

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
	"github.com/freifunkMUC/node-alert/internal/opsmetrics"
)

func mnode(id, src string, lastSeen time.Time) core.Node {
	return core.Node{ID: id, Hostname: "h-" + id, Domain: "d", Source: src, LastSeen: lastSeen}
}

func msnap(ts time.Time, held map[string]bool, nodes ...core.Node) core.Snapshot {
	s := snapAt(ts, nodes...)
	s.Sources = map[string]core.SourceInfo{}
	for _, n := range nodes {
		s.Sources[n.Source] = core.SourceInfo{Held: held[n.Source], Nodes: 1}
	}
	for k, h := range held {
		if _, ok := s.Sources[k]; !ok {
			s.Sources[k] = core.SourceInfo{Held: h}
		}
	}
	return s
}

func TestMultiHeldSourceDoesNotAlertHealthyDoes(t *testing.T) {
	e := newEnv()
	e.st.sub("aa0000000001", 1, core.ChannelEmail)
	e.st.sub("bb0000000001", 2, core.ChannelEmail)
	e.cycle(t, msnap(t0, nil, mnode("aa0000000001", "a", t0), mnode("bb0000000001", "b", t0)))
	t2 := t0.Add(20 * time.Minute)
	e.cycle(t, msnap(t2, map[string]bool{"b": true}, mnode("aa0000000001", "a", t0), mnode("bb0000000001", "b", t0)))
	if e.s.count(core.EventOffline, "aa0000000001") != 1 {
		t.Error("healthy source must alert")
	}
	if e.s.count(core.EventOffline, "bb0000000001") != 0 || !e.st.states["bb0000000001"].Online {
		t.Errorf("held source changed state: %+v", e.st.states["bb0000000001"])
	}
	if e.st.states["bb0000000001"].Source != "b" {
		t.Error("source not stored")
	}
	// The source recovers: the node is offline now and alerts.
	e.cycle(t, msnap(t2.Add(time.Minute), nil, mnode("aa0000000001", "a", t0), mnode("bb0000000001", "b", t0)))
	if e.s.count(core.EventOffline, "bb0000000001") != 1 {
		t.Error("alert after recovery of the source")
	}
}

func TestMultiMissingNode(t *testing.T) {
	e := newEnv()
	ids := []string{"aa0000000001", "bb0000000001", "cc0000000001", "dd0000000001"}
	for i, id := range ids {
		e.st.sub(id, int64(i+1), core.ChannelEmail)
	}
	e.cycle(t, msnap(t0, nil, mnode(ids[0], "a", t0), mnode(ids[1], "b", t0), mnode(ids[2], "c", t0), mnode("ee0000000001", "a", t0)))
	// dd has state without source (stored before multi mode); no LegacySource: held.
	e.st.states[ids[3]] = core.NodeState{NodeID: ids[3], Online: true, ChangedAt: t0}
	t2 := t0.Add(20 * time.Minute)
	e.cycle(t, msnap(t2, map[string]bool{"b": true}, mnode("ee0000000001", "a", t2), mnode("ff0000000001", "b", t2), mnode("gg0000000001", "c", t2)))
	for id, want := range map[string]int{ids[0]: 1, ids[1]: 0, ids[2]: 1, ids[3]: 0} {
		if got := e.s.count(core.EventOffline, id); got != want {
			t.Errorf("%s: offline alerts %d, want %d", id, got, want)
		}
	}
	// With LEGACY_SOURCE the old state counts as that source.
	e.m.cfg.LegacySource = "a"
	e.cycle(t, msnap(t2.Add(time.Minute), nil, mnode("ee0000000001", "a", t2.Add(time.Minute))))
	if e.s.count(core.EventOffline, ids[3]) != 1 {
		t.Error("legacy node of a healthy source must go offline")
	}
	if e.st.states[ids[3]].Source != "a" {
		t.Errorf("legacy source not persisted: %+v", e.st.states[ids[3]])
	}
}

func TestMultiMassOutagePerSource(t *testing.T) {
	e := newEnv()
	ids := []string{"a1", "a2", "a3", "b1", "b2", "b3", "b4", "b5", "b6"}
	build := func(ts time.Time, offline ...string) core.Snapshot {
		var nodes []core.Node
		for _, id := range ids {
			seen := ts
			for _, o := range offline {
				if o == id {
					seen = t0
				}
			}
			nodes = append(nodes, mnode(id+"0000000000", id[:1], seen))
		}
		return msnap(ts, nil, nodes...)
	}
	for i, id := range ids {
		e.st.sub(id+"0000000000", int64(i+1), core.ChannelEmail)
	}
	e.cycle(t, build(t0))
	t1 := t0.Add(16 * time.Minute) // warm, a1..b1 past OfflineAfter
	e.cycle(t, build(t1, "a1", "a2", "a3", "b1"))
	// the same ids were fine until t0 and offline now: source a is a mass outage
	// (3 of 3), source b is not (1 of 6), and globally 4 of 9 stays below the ratio.
	if e.s.count(core.EventOffline, "a10000000000") != 0 {
		t.Error("mass outage of source a must suppress alerts")
	}
	if e.s.count(core.EventOffline, "b10000000000") != 1 {
		t.Error("source b is not in a mass outage")
	}
}

func TestMultiFirmwareOnlyForListedSources(t *testing.T) {
	chk := newChecker()
	chk.set("aa0000000001", "v1", "v2", t0)
	chk.set("bb0000000001", "v1", "v2", t0)
	e := updEnv(chk, 0)
	e.m.cfg.FirmwareSources = []string{"a"}
	for i, id := range []string{"aa0000000001", "bb0000000001"} {
		e.st.sub(id, int64(i+1), core.ChannelEmail)
		_ = e.st.SetNotifyUpdates(ctx, int64(i+1), true)
	}
	n1, n2 := mnode("aa0000000001", "a", t0), mnode("bb0000000001", "b", t0)
	n1.Stats, n2.Stats = &core.NodeStats{}, &core.NodeStats{}
	e.cycle(t, msnap(t0, nil, n1, n2))
	if e.s.count(core.EventUpdate, "aa0000000001") != 1 || e.s.count(core.EventUpdate, "bb0000000001") != 0 {
		t.Errorf("update notices a=%d b=%d", e.s.count(core.EventUpdate, "aa0000000001"), e.s.count(core.EventUpdate, "bb0000000001"))
	}
}

func TestMultiNoHealthySourceIsStaleAndDataAgeIsSourceTime(t *testing.T) {
	e := newEnv()
	reg := opsmetrics.New()
	e.m.cfg.Metrics = reg
	scrape := func() string {
		rec := httptest.NewRecorder()
		reg.Handler(e.st).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return rec.Body.String()
	}
	srcTs := t0.Add(-3 * time.Minute)
	s := msnap(t0, nil, mnode("aa0000000001", "a", t0), mnode("bb0000000001", "b", t0))
	for k, si := range s.Sources {
		si.Timestamp = srcTs
		s.Sources[k] = si
	}
	e.cycle(t, s)
	b := scrape()
	if !strings.Contains(b, "node_alert_data_timestamp_seconds "+strconvF(srcTs)) {
		t.Errorf("data timestamp must be the source's, not the fetch time:\n%s", b)
	}
	s = msnap(t0.Add(time.Minute), map[string]bool{"a": true, "b": true}, mnode("aa0000000001", "a", t0), mnode("bb0000000001", "b", t0))
	for k, si := range s.Sources {
		si.Reason = core.HeldStale
		s.Sources[k] = si
	}
	e.cycle(t, s)
	b = scrape()
	for _, want := range []string{`node_alert_cycles_total{result="stale"} 1`, `node_alert_held_sources{reason="stale"} 2`, `node_alert_sources{state="healthy"} 0`} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %q", want)
		}
	}
	if !strings.Contains(b, "node_alert_data_timestamp_seconds "+strconvF(srcTs)) {
		t.Error("data timestamp must stay at the last healthy time")
	}
}

func strconvF(t time.Time) string { return strconv.FormatFloat(float64(t.UnixNano())/1e9, 'g', -1, 64) }

func TestMultiNodeWithUnusableTimeGetsNoAlert(t *testing.T) {
	e := newEnv()
	e.st.sub("aa0000000001", 1, core.ChannelEmail)
	e.cycle(t, msnap(t0, nil, mnode("aa0000000001", "a", t0)))
	// lastseen turns empty for one cycle (kept present, held per node)
	t1 := t0.Add(20 * time.Minute)
	s := msnap(t1, nil, mnode("aa0000000001", "a", t1))
	s.HeldNodes = map[string]bool{"aa0000000001": true}
	n := s.Nodes["aa0000000001"]
	n.LastSeen = time.Time{}
	s.Nodes["aa0000000001"] = n
	e.cycle(t, s)
	if e.s.total() != 0 || !e.st.states["aa0000000001"].Online {
		t.Fatalf("held node changed: %+v", e.st.states["aa0000000001"])
	}
	// back to normal: still online, nothing sent
	t2 := t1.Add(time.Minute)
	e.cycle(t, msnap(t2, nil, mnode("aa0000000001", "a", t2)))
	if e.s.total() != 0 {
		t.Error("no message expected")
	}
}
