package monitor

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
	"github.com/freifunkMUC/node-alert/internal/opsmetrics"
)

var ctx = context.Background()

type fakeChecker struct {
	info  map[string]core.UpdateInfo
	known map[string]bool
}

func newChecker() *fakeChecker {
	return &fakeChecker{info: map[string]core.UpdateInfo{}, known: map[string]bool{}}
}

func (c *fakeChecker) set(id, current, available string, released time.Time) {
	c.info[id] = core.UpdateInfo{Current: current, Available: available, Branch: "parker", Released: released}
	c.known[id] = true
}

func (c *fakeChecker) Check(n core.Node) (core.UpdateInfo, bool) {
	return c.info[n.ID], c.known[n.ID]
}

func updEnv(chk core.UpdateChecker, outdated time.Duration) *env {
	e := newEnv()
	cfg := testCfg()
	cfg.Updates, cfg.UpdateOutdatedAfter = chk, outdated
	e.m = New(cfg, e.st, e.f, map[core.Channel]core.Sender{core.ChannelEmail: e.s},
		core.Texts{Site: "T", URLs: core.URLs{Base: "https://x"}, HelpURL: "https://help.example/update"}, nil)
	return e
}

func updNode(id string, ts time.Time, autoupdater bool) core.Node {
	n := node(id, "d", time.Minute, ts)
	n.Stats = &core.NodeStats{AutoupdaterEnabled: autoupdater}
	return n
}

func TestUpdateNoticeOnce(t *testing.T) {
	chk := newChecker()
	chk.set("aa0000000001", "v1", "v2026.11.3-parker15", t0)
	e := updEnv(chk, 0)
	e.st.sub("aa0000000001", 1, core.ChannelEmail)
	e.st.sub("aa0000000001", 2, core.ChannelEmail)
	if err := e.st.SetNotifyUpdates(ctx, 1, true); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		ts := t0.Add(time.Duration(i) * time.Minute)
		e.cycle(t, snapAt(ts, updNode("aa0000000001", ts, false)))
	}
	if got := e.s.count(core.EventUpdate, "aa0000000001"); got != 1 {
		t.Fatalf("update notices = %d, want 1 (opted-in subscriber only, once)", got)
	}
	if e.s.countTo(core.EventUpdate, "s2") != 0 {
		t.Error("subscriber without opt-in notified")
	}
	// A newer version is announced again, an older or identical one is not.
	chk.set("aa0000000001", "v1", "v2026.11.3-parker16", t0)
	ts := t0.Add(5 * time.Minute)
	e.cycle(t, snapAt(ts, updNode("aa0000000001", ts, false)))
	chk.set("aa0000000001", "v1", "v2026.11.3-parker15", t0)
	ts = t0.Add(6 * time.Minute)
	e.cycle(t, snapAt(ts, updNode("aa0000000001", ts, false)))
	if got := e.s.count(core.EventUpdate, "aa0000000001"); got != 2 {
		t.Fatalf("update notices = %d, want 2", got)
	}
}

func TestUpdateNoticeNewOptIn(t *testing.T) {
	chk := newChecker()
	chk.set("aa0000000001", "v1", "v2026.11.3-parker15", t0)
	e := updEnv(chk, 0)
	e.st.sub("aa0000000001", 1, core.ChannelEmail)
	e.cycle(t, snapAt(t0, updNode("aa0000000001", t0, false)))
	if e.s.total() != 0 {
		t.Fatal("sent without opt-in")
	}
	_ = e.st.SetNotifyUpdates(ctx, 1, true)
	ts := t0.Add(time.Minute)
	e.cycle(t, snapAt(ts, updNode("aa0000000001", ts, false)))
	if e.s.count(core.EventUpdate, "aa0000000001") != 1 {
		t.Fatal("opting in later must announce the pending update")
	}
}

func TestUpdateDisabledWithoutChecker(t *testing.T) {
	e := updEnv(nil, 0)
	e.st.sub("aa0000000001", 1, core.ChannelEmail)
	_ = e.st.SetNotifyUpdates(ctx, 1, true)
	e.cycle(t, snapAt(t0, updNode("aa0000000001", t0, false)))
	if e.s.total() != 0 {
		t.Fatal("sent with the feature disabled")
	}
}

func TestUpdateSkipsUnsureUpToDateAndOffline(t *testing.T) {
	chk := newChecker()
	chk.set("aa0000000002", "v2", "", t0) // up to date
	chk.set("aa0000000003", "v1", "v2", t0)
	// aa0000000001: unknown to the checker
	e := updEnv(chk, 0)
	for i, id := range []string{"aa0000000001", "aa0000000002", "aa0000000003"} {
		e.st.sub(id, int64(i+1), core.ChannelEmail)
		_ = e.st.SetNotifyUpdates(ctx, int64(i+1), true)
	}
	off := updNode("aa0000000003", t0, false)
	off.LastSeen = t0.Add(-time.Hour)
	e.cycle(t, snapAt(t0, updNode("aa0000000001", t0, false), updNode("aa0000000002", t0, false), off))
	if n := e.s.count(core.EventUpdate, "aa0000000001") + e.s.count(core.EventUpdate, "aa0000000002") + e.s.count(core.EventUpdate, "aa0000000003"); n != 0 {
		t.Fatalf("%d update notices, want none", n)
	}
}

func TestUpdateAutoupdaterEnabledOnlyWhenLongOutdated(t *testing.T) {
	const id = "aa0000000001"
	chk := newChecker()
	chk.set(id, "v1", "v2", t0.Add(-3*24*time.Hour))
	e := updEnv(chk, 14*24*time.Hour)
	e.st.sub(id, 1, core.ChannelEmail)
	_ = e.st.SetNotifyUpdates(ctx, 1, true)
	e.cycle(t, snapAt(t0, updNode(id, t0, true)))
	if e.s.total() != 0 {
		t.Fatal("notified 3 days after release although the autoupdater is on")
	}
	chk.set(id, "v1", "v2", t0.Add(-15*24*time.Hour))
	ts := t0.Add(time.Minute)
	e.cycle(t, snapAt(ts, updNode(id, ts, true)))
	if e.s.count(core.EventUpdate, id) != 1 {
		t.Fatal("not notified 15 days after release")
	}
	// Without a configured delay the autoupdater case never notifies.
	e2 := updEnv(chk, 0)
	e2.st.sub(id, 1, core.ChannelEmail)
	_ = e2.st.SetNotifyUpdates(ctx, 1, true)
	e2.cycle(t, snapAt(t0, updNode(id, t0, true)))
	if e2.s.total() != 0 {
		t.Fatal("notified with delay disabled")
	}
}

func TestUpdateRetryAndGiveUp(t *testing.T) {
	const id = "aa0000000001"
	chk := newChecker()
	chk.set(id, "v1", "v2", t0)
	e := updEnv(chk, 0)
	e.st.sub(id, 1, core.ChannelEmail)
	_ = e.st.SetNotifyUpdates(ctx, 1, true)
	e.s.fail = true
	e.cycle(t, snapAt(t0, updNode(id, t0, false)))
	e.s.fail = false
	ts := t0.Add(time.Minute)
	e.cycle(t, snapAt(ts, updNode(id, ts, false)))
	ts = t0.Add(2 * time.Minute)
	e.cycle(t, snapAt(ts, updNode(id, ts, false)))
	if got := e.s.count(core.EventUpdate, id); got != 2 { // one failed attempt, one delivery, then quiet
		t.Fatalf("sends = %d, want 2", got)
	}
	if e.st.notices[core.NoticeKey{SubscriberID: 1, NodeID: id}] != "v2" {
		t.Error("notice not recorded after delivery")
	}

	// A permanently failing channel is dropped after maxAttempts cycles.
	e = updEnv(chk, 0)
	e.st.sub(id, 1, core.ChannelEmail)
	_ = e.st.SetNotifyUpdates(ctx, 1, true)
	e.s.fail = true
	for i := range maxAttempts + 3 {
		ts := t0.Add(time.Duration(i) * time.Minute)
		e.cycle(t, snapAt(ts, updNode(id, ts, false)))
	}
	if got := e.s.count(core.EventUpdate, id); got != maxAttempts {
		t.Fatalf("attempts = %d, want %d", got, maxAttempts)
	}
}

func TestUpdateStaleDataSendsNothing(t *testing.T) {
	const id = "aa0000000001"
	chk := newChecker()
	chk.set(id, "v1", "v2", t0)
	e := updEnv(chk, 0)
	e.st.sub(id, 1, core.ChannelEmail)
	_ = e.st.SetNotifyUpdates(ctx, 1, true)
	e.f.snap = snapAt(t0, updNode(id, t0, false))
	if err := e.m.Cycle(ctx, t0.Add(time.Hour)); err != nil { // data an hour old
		t.Fatal(err)
	}
	if e.s.total() != 0 {
		t.Fatal("update notice sent from stale data")
	}
}

func TestUpdateSuppressedInMassOutage(t *testing.T) {
	chk := newChecker()
	e := updEnv(chk, 0)
	before := core.Snapshot{Timestamp: t0, Nodes: map[string]core.Node{}}
	after := core.Snapshot{Timestamp: t0.Add(20 * time.Minute), Nodes: map[string]core.Node{}}
	for d, c := range map[string][2]int{"a": {3, 1}, "b": {1, 5}} {
		for id, n := range massSnap(after.Timestamp, d, c[0], c[1]).Nodes {
			if id == "a-stay0" || id == "b-stay0" {
				n.Stats = &core.NodeStats{}
			}
			after.Nodes[id] = n
			b := n
			b.LastSeen = t0
			before.Nodes[id] = b
			e.st.sub(id, int64(len(e.st.subs)+1), core.ChannelEmail)
		}
	}
	for i := range int64(len(e.st.subs)) {
		_ = e.st.SetNotifyUpdates(ctx, i+1, true)
	}
	e.cycle(t, before)
	chk.set("a-stay0", "v1", "v2", t0) // the firmware release appears during the outage
	chk.set("b-stay0", "v1", "v2", t0)
	e.cycle(t, after)
	if e.s.count(core.EventUpdate, "a-stay0") != 0 {
		t.Error("update notice sent inside a mass outage")
	}
	if e.s.count(core.EventUpdate, "b-stay0") != 1 {
		t.Error("update notice missing outside the outage")
	}
}

func TestUpdateMetrics(t *testing.T) {
	chk := newChecker()
	chk.set("aa0000000001", "v1", "v2", t0)
	chk.set("aa0000000002", "v2", "", t0)
	e := updEnv(chk, 0)
	reg := opsmetrics.New()
	e.m.cfg.Metrics = reg
	for i, id := range []string{"aa0000000001", "aa0000000002", "aa0000000003"} {
		e.st.sub(id, int64(i+1), core.ChannelEmail)
	}
	e.cycle(t, snapAt(t0, updNode("aa0000000001", t0, false), updNode("aa0000000002", t0, false), updNode("aa0000000003", t0, false)))
	rec := httptest.NewRecorder()
	reg.Handler(e.st).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	for _, want := range []string{
		`node_alert_firmware_nodes{status="available"} 1`, `node_alert_firmware_nodes{status="current"} 1`, `node_alert_firmware_nodes{status="unknown"} 1`,
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}
