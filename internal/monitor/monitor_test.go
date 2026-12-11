package monitor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
	"github.com/freifunkMUC/node-alert/internal/opsmetrics"
)

// fakeStore is a minimal in-memory core.Store.
type fakeStore struct {
	mu      sync.Mutex
	subs    map[string][]core.Subscriber // by node
	states  map[string]core.NodeState
	puts    int
	notices map[core.NoticeKey]string

	expired []core.Pending  // returned (once) by DeleteExpiredPending
	byAddr  map[string]bool // channel/address pairs with a subscriber
}

func newStore() *fakeStore {
	return &fakeStore{subs: map[string][]core.Subscriber{}, states: map[string]core.NodeState{}, byAddr: map[string]bool{}}
}

func (s *fakeStore) sub(node string, id int64, ch core.Channel) {
	s.subs[node] = append(s.subs[node], core.Subscriber{ID: id, Recipient: core.Recipient{Channel: ch, Address: fmt.Sprint("s", id)}, ManageToken: fmt.Sprint("tok", id)})
}

func (s *fakeStore) SubscribedNodeIDs(context.Context) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for id := range s.subs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}
func (s *fakeStore) SubscribersForNode(_ context.Context, id string) ([]core.Subscriber, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]core.Subscriber(nil), s.subs[id]...), nil
}
func (s *fakeStore) NodeStates(context.Context) (map[string]core.NodeState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]core.NodeState{}
	for k, v := range s.states {
		m[k] = v
	}
	return m, nil
}
func (s *fakeStore) PutNodeState(_ context.Context, ns core.NodeState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.states[ns.NodeID] = ns
	s.puts++
	return nil
}
func (s *fakeStore) PruneNodeStates(context.Context) (int, error) { return 0, nil }
func (s *fakeStore) DeleteExpiredPending(context.Context, time.Time) ([]core.Pending, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.expired
	s.expired = nil
	return e, nil
}

var errUnused = errors.New("unused")

func (s *fakeStore) CreatePending(context.Context, core.Pending) error { return errUnused }
func (s *fakeStore) GetPending(context.Context, string) (core.Pending, error) {
	return core.Pending{}, errUnused
}
func (s *fakeStore) CountPendingForAddress(context.Context, core.Channel, string, time.Time) (int, error) {
	return 0, errUnused
}
func (s *fakeStore) ConfirmPending(context.Context, string, string, string, time.Time, int) (core.Subscriber, error) {
	return core.Subscriber{}, errUnused
}
func (s *fakeStore) SubscriberByManageToken(context.Context, string) (core.Subscriber, error) {
	return core.Subscriber{}, errUnused
}
func (s *fakeStore) SubscriberByAddress(_ context.Context, ch core.Channel, a string) (core.Subscriber, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byAddr[string(ch)+"/"+a] {
		return core.Subscriber{ID: 1}, nil
	}
	return core.Subscriber{}, core.ErrNotFound
}
func (s *fakeStore) DeleteSubscriber(context.Context, int64) error { return errUnused }
func (s *fakeStore) NodeIDs(context.Context, int64) ([]string, error) {
	return nil, errUnused
}
func (s *fakeStore) AddSubscription(context.Context, int64, string, time.Time, int) error {
	return errUnused
}
func (s *fakeStore) RemoveSubscription(context.Context, int64, string) error { return errUnused }
func (s *fakeStore) RotateManageToken(context.Context, int64, string) (core.Subscriber, error) {
	return core.Subscriber{}, errUnused
}
func (s *fakeStore) Close() error { return nil }

type sent struct {
	kind core.EventKind
	node string
	to   string
}

type fakeSender struct {
	ch      core.Channel
	mu      sync.Mutex
	got     []sent
	fail    bool
	failTo  map[string]bool // addresses whose sends fail
	cur, hi atomic.Int32
	delay   time.Duration
	forgot  []core.Recipient
}

func (f *fakeSender) Channel() core.Channel { return f.ch }
func (f *fakeSender) ValidateAddress(context.Context, string) (string, error) {
	return "", nil
}
func (f *fakeSender) Prepare(context.Context, *core.Recipient) error { return nil }
func (f *fakeSender) Forget(_ context.Context, r core.Recipient) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forgot = append(f.forgot, r)
	return nil
}
func (f *fakeSender) Send(_ context.Context, r core.Recipient, m core.Message) error {
	n := f.cur.Add(1)
	for {
		h := f.hi.Load()
		if n <= h || f.hi.CompareAndSwap(h, n) {
			break
		}
	}
	time.Sleep(f.delay)
	f.cur.Add(-1)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, sent{kind: m.Kind, node: m.Node.ID, to: r.Address})
	if f.fail || f.failTo[r.Address] {
		return errors.New("boom")
	}
	return nil
}

// count returns the number of recorded messages of a kind for a node.
func (f *fakeSender) count(k core.EventKind, node string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, s := range f.got {
		if s.kind == k && s.node == node {
			n++
		}
	}
	return n
}

// countTo returns the number of recorded messages of a kind to an address.
func (f *fakeSender) countTo(k core.EventKind, addr string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, s := range f.got {
		if s.kind == k && s.to == addr {
			n++
		}
	}
	return n
}
func (f *fakeSender) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.got)
}

type fakeFetcher struct {
	snap core.Snapshot
	err  error
}

func (f *fakeFetcher) Fetch(context.Context) (core.Snapshot, error) { return f.snap, f.err }

var t0 = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func testCfg() Config {
	return Config{
		Interval: time.Minute, OfflineAfter: 15 * time.Minute, StaleAfter: 10 * time.Minute,
		MassOutageWindow: 10 * time.Minute, MassOutageMin: 3, MassOutageRatio: 0.5,
		SendTimeout: time.Second,
	}
}

type env struct {
	st *fakeStore
	f  *fakeFetcher
	s  *fakeSender
	m  *Monitor
}

func newEnv() *env {
	e := &env{st: newStore(), f: &fakeFetcher{}, s: &fakeSender{ch: core.ChannelEmail}}
	e.m = New(testCfg(), e.st, e.f, map[core.Channel]core.Sender{core.ChannelEmail: e.s},
		core.Texts{Site: "T", URLs: core.URLs{Base: "https://x"}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return e
}

func snapAt(ts time.Time, nodes ...core.Node) core.Snapshot {
	s := core.Snapshot{Timestamp: ts, Nodes: map[string]core.Node{}}
	for _, n := range nodes {
		s.Nodes[n.ID] = n
	}
	return s
}

func node(id, dom string, seenAgo time.Duration, ts time.Time) core.Node {
	return core.Node{ID: id, Hostname: "h-" + id, Domain: dom, LastSeen: ts.Add(-seenAgo)}
}

func (e *env) cycle(t *testing.T, snap core.Snapshot) {
	t.Helper()
	e.f.snap = snap
	if err := e.m.Cycle(context.Background(), snap.Timestamp.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
}

func TestInitialStateSilent(t *testing.T) {
	e := newEnv()
	e.st.sub("a", 1, core.ChannelEmail)
	e.st.sub("b", 2, core.ChannelEmail)
	e.cycle(t, snapAt(t0, node("a", "d", time.Minute, t0), node("b", "d", time.Hour, t0)))
	if e.s.total() != 0 {
		t.Fatal("messages sent")
	}
	if a := e.st.states["a"]; !a.Online || !a.ChangedAt.Equal(t0) {
		t.Errorf("a = %+v", a)
	}
	if b := e.st.states["b"]; b.Online || !b.ChangedAt.Equal(t0.Add(-time.Hour)) {
		t.Errorf("b = %+v", b)
	}
}

func TestOfflineAndRecovery(t *testing.T) {
	e := newEnv()
	e.st.sub("a", 1, core.ChannelEmail)
	e.st.sub("a", 2, core.ChannelEmail)
	e.cycle(t, snapAt(t0, node("a", "d", 0, t0)))
	puts := e.st.puts

	// unchanged: no write
	t1 := t0.Add(time.Minute)
	e.cycle(t, snapAt(t1, core.Node{ID: "a", Hostname: "h-a", Domain: "d", LastSeen: t0}))
	if e.st.puts != puts {
		t.Error("PutNodeState without change")
	}

	// offline
	t2 := t0.Add(20 * time.Minute)
	e.cycle(t, snapAt(t2, core.Node{ID: "a", Hostname: "h-a", Domain: "d", LastSeen: t0}))
	if e.s.count(core.EventOffline, "a") != 2 {
		t.Fatalf("offline msgs = %d", e.s.count(core.EventOffline, "a"))
	}
	if st := e.st.states["a"]; st.Online || st.Alert != core.AlertSent || !st.ChangedAt.Equal(t0) {
		t.Errorf("state = %+v", st)
	}
	// still offline: no repeat
	e.cycle(t, snapAt(t2.Add(time.Minute), core.Node{ID: "a", Hostname: "h-a", Domain: "d", LastSeen: t0}))
	if e.s.total() != 2 {
		t.Errorf("repeat message, total %d", e.s.total())
	}
	// recovery
	t3 := t0.Add(30 * time.Minute)
	e.cycle(t, snapAt(t3, node("a", "d", 0, t3)))
	if e.s.count(core.EventOnline, "a") != 2 {
		t.Errorf("online msgs = %d", e.s.count(core.EventOnline, "a"))
	}
	if st := e.st.states["a"]; !st.Online || st.Alert != core.AlertNone || !st.ChangedAt.Equal(t3) {
		t.Errorf("state = %+v", st)
	}
}

// offlineSnap is a snapshot at t0+20m+extra where node a (domain d) was last seen at t0.
func offlineSnap(extra time.Duration) core.Snapshot {
	return snapAt(t0.Add(20*time.Minute+extra), core.Node{ID: "a", Hostname: "h-a", Domain: "d", LastSeen: t0})
}

func TestPendingRetryThenSuccess(t *testing.T) {
	e := newEnv()
	e.s.fail = true
	e.st.sub("a", 1, core.ChannelEmail)
	e.cycle(t, snapAt(t0, node("a", "d", 0, t0)))
	e.cycle(t, offlineSnap(0))
	if st := e.st.states["a"]; st.Alert != core.AlertPending || st.Attempts != 1 {
		t.Fatalf("state %+v", st)
	}
	e.cycle(t, offlineSnap(time.Minute))
	if st := e.st.states["a"]; st.Alert != core.AlertPending || st.Attempts != 2 {
		t.Fatalf("state %+v", st)
	}
	e.s.fail = false
	e.cycle(t, offlineSnap(2*time.Minute))
	if st := e.st.states["a"]; st.Alert != core.AlertSent || st.Attempts != 0 {
		t.Fatalf("state %+v", st)
	}
	if n := e.s.count(core.EventOffline, "a"); n != 3 {
		t.Errorf("attempts %d", n)
	}
	e.cycle(t, offlineSnap(3*time.Minute))
	if n := e.s.count(core.EventOffline, "a"); n != 3 {
		t.Errorf("repeat after success: %d", n)
	}
}

func TestPendingPartialSuccessIsSent(t *testing.T) {
	e := newEnv()
	e.st.sub("a", 1, core.ChannelMatrix) // no sender
	e.st.sub("a", 2, core.ChannelEmail)
	e.cycle(t, snapAt(t0, node("a", "d", 0, t0)))
	e.cycle(t, offlineSnap(0))
	if e.st.states["a"].Alert != core.AlertSent {
		t.Errorf("state %+v", e.st.states["a"])
	}
}

func TestPendingGiveUp(t *testing.T) {
	e := newEnv()
	e.s.fail = true
	e.st.sub("a", 1, core.ChannelEmail)
	e.cycle(t, snapAt(t0, node("a", "d", 0, t0)))
	for i := range 9 {
		e.cycle(t, offlineSnap(time.Duration(i)*time.Minute))
		if st := e.st.states["a"]; st.Alert != core.AlertPending || st.Attempts != i+1 {
			t.Fatalf("cycle %d: %+v", i, st)
		}
	}
	e.cycle(t, offlineSnap(9*time.Minute))
	if st := e.st.states["a"]; st.Alert != core.AlertSent {
		t.Fatalf("state %+v", st)
	}
	n := e.s.total()
	e.cycle(t, offlineSnap(10*time.Minute))
	if e.s.total() != n {
		t.Error("retry after giving up")
	}
}

func TestRecoveryWhilePendingSilent(t *testing.T) {
	e := newEnv()
	e.s.fail = true
	e.st.sub("a", 1, core.ChannelEmail)
	e.cycle(t, snapAt(t0, node("a", "d", 0, t0)))
	e.cycle(t, offlineSnap(0))
	n := e.s.total()
	e.s.fail = false
	t3 := t0.Add(30 * time.Minute)
	e.cycle(t, snapAt(t3, node("a", "d", 0, t3)))
	if e.s.total() != n {
		t.Error("message sent on recovery of pending node")
	}
	if st := e.st.states["a"]; !st.Online || st.Alert != core.AlertNone || st.Attempts != 0 {
		t.Errorf("state %+v", st)
	}
}

// massSnap builds n nodes in dom that went offline just now plus quiet nodes.
func massSnap(ts time.Time, dom string, gone, stay int) core.Snapshot {
	s := core.Snapshot{Timestamp: ts, Nodes: map[string]core.Node{}}
	for i := range gone {
		id := fmt.Sprintf("%s-gone%d", dom, i)
		s.Nodes[id] = core.Node{ID: id, Hostname: id, Domain: dom, LastSeen: ts.Add(-20 * time.Minute)}
	}
	for i := range stay {
		id := fmt.Sprintf("%s-stay%d", dom, i)
		s.Nodes[id] = core.Node{ID: id, Hostname: id, Domain: dom, LastSeen: ts}
	}
	return s
}

func TestMassOutage(t *testing.T) {
	tests := []struct {
		name     string
		doms     map[string][2]int // domain -> gone, stay
		wantSent map[string]bool   // node -> alert expected
	}{
		{"domain outage suppresses only that domain",
			map[string][2]int{"a": {3, 1}, "b": {1, 5}},
			map[string]bool{"a-gone0": false, "b-gone0": true}},
		{"empty domain is a domain",
			map[string][2]int{"": {3, 1}},
			map[string]bool{"-gone0": false}},
		{"below min is no outage",
			map[string][2]int{"a": {2, 0}},
			map[string]bool{"a-gone0": true}},
		{"below ratio is no outage",
			map[string][2]int{"a": {3, 10}},
			map[string]bool{"a-gone0": true}},
		{"global outage covers all domains",
			map[string][2]int{"a": {2, 0}, "b": {2, 0}, "c": {2, 0}},
			map[string]bool{"a-gone0": false, "b-gone0": false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv()
			// Before: everything online at t0 (nodes seen at t0).
			before := core.Snapshot{Timestamp: t0, Nodes: map[string]core.Node{}}
			after := core.Snapshot{Timestamp: t0.Add(20 * time.Minute), Nodes: map[string]core.Node{}}
			for d, c := range tt.doms {
				s := massSnap(after.Timestamp, d, c[0], c[1])
				for id, n := range s.Nodes {
					after.Nodes[id] = n
					b := n
					b.LastSeen = t0
					before.Nodes[id] = b
					e.st.sub(id, int64(len(e.st.subs)+1), core.ChannelEmail)
				}
			}
			// gone nodes last seen at T-20m = t0, i.e. just past the offline edge (T-15m)
			// minus 5m: inside the window (10m).
			e.cycle(t, before)
			e.cycle(t, after)
			for id, want := range tt.wantSent {
				got := e.s.count(core.EventOffline, id) > 0
				if got != want {
					t.Errorf("%s: sent=%v want %v", id, got, want)
				}
				if !want && e.st.states[id].Alert != core.AlertSuppressed {
					t.Errorf("%s: alert = %v", id, e.st.states[id].Alert)
				}
			}
		})
	}
}

func TestNoRecoveryAfterSuppressed(t *testing.T) {
	e := newEnv()
	e.st.sub("a-gone0", 1, core.ChannelEmail)
	t1 := t0.Add(20 * time.Minute)
	before := snapAt(t0, node("a-gone0", "a", 0, t0))
	for i := range 4 {
		before.Nodes[fmt.Sprint("o", i)] = core.Node{ID: fmt.Sprint("o", i), Domain: "a", LastSeen: t0}
	}
	e.cycle(t, before)
	after := massSnap(t1, "a", 3, 0)
	e.cycle(t, after)
	if e.st.states["a-gone0"].Alert != core.AlertSuppressed {
		t.Fatalf("state %+v", e.st.states["a-gone0"])
	}
	// the stored state exists for a-gone0 only if it was in before; it was not, so seed.
	e.st.states["a-gone0"] = core.NodeState{NodeID: "a-gone0", Online: false, Alert: core.AlertSuppressed, ChangedAt: t0}
	t2 := t1.Add(10 * time.Minute)
	e.cycle(t, snapAt(t2, node("a-gone0", "a", 0, t2), node("o1", "a", 0, t2), node("o2", "a", 0, t2)))
	if e.s.total() != 0 {
		t.Error("message sent after suppressed outage")
	}
	if st := e.st.states["a-gone0"]; !st.Online || st.Alert != core.AlertNone {
		t.Errorf("state %+v", st)
	}
}

func TestStale(t *testing.T) {
	e := newEnv()
	e.st.sub("a", 1, core.ChannelEmail)
	e.cycle(t, snapAt(t0, node("a", "d", 0, t0)))
	puts := e.st.puts
	old := snapAt(t0.Add(-time.Hour))
	e.f.snap = old
	if err := e.m.Cycle(context.Background(), t0); err != nil {
		t.Fatal(err)
	}
	if e.st.puts != puts || e.s.total() != 0 {
		t.Error("stale data changed state")
	}
	if e.m.Latest().Timestamp != old.Timestamp {
		t.Error("Latest not updated for stale data")
	}
}

func TestFetchError(t *testing.T) {
	e := newEnv()
	e.cycle(t, snapAt(t0))
	e.f.err = errors.New("down")
	if err := e.m.Cycle(context.Background(), t0); err == nil {
		t.Fatal("want error")
	}
	if e.m.Latest().Timestamp != t0 {
		t.Error("Latest changed")
	}
}

func TestLatestNilBeforeFetch(t *testing.T) {
	if newEnv().m.Latest() != nil {
		t.Fatal("want nil")
	}
}

func TestMissingNode(t *testing.T) {
	e := newEnv()
	e.st.sub("a", 1, core.ChannelEmail)
	e.cycle(t, snapAt(t0, node("a", "d", 0, t0)))
	t1 := t0.Add(12 * time.Minute) // past the warm-up
	e.cycle(t, snapAt(t1, node("z", "d", 0, t1)))
	if e.s.count(core.EventOffline, "a") != 1 {
		t.Fatal("no offline alert for missing node")
	}
	st := e.st.states["a"]
	if st.Online || st.Hostname != "h-a" || st.Domain != "d" || !st.ChangedAt.Equal(t1.Add(-15*time.Minute)) {
		t.Errorf("state %+v", st)
	}
}

func TestMissingNodeNoState(t *testing.T) {
	e := newEnv()
	e.st.sub("a", 1, core.ChannelEmail)
	e.cycle(t, snapAt(t0))
	if e.s.total() != 0 || e.st.states["a"].Online {
		t.Errorf("%+v", e.st.states["a"])
	}
}

func TestHostnameChange(t *testing.T) {
	e := newEnv()
	e.st.sub("a", 1, core.ChannelEmail)
	e.cycle(t, snapAt(t0, node("a", "d", 0, t0)))
	n := node("a", "d", 0, t0.Add(time.Minute))
	n.Hostname = "renamed"
	e.cycle(t, snapAt(t0.Add(time.Minute), n))
	if e.st.states["a"].Hostname != "renamed" || !e.st.states["a"].Online {
		t.Errorf("%+v", e.st.states["a"])
	}
}

func TestMissingSender(t *testing.T) {
	e := newEnv()
	e.st.sub("a", 1, core.ChannelMatrix)
	e.st.sub("a", 2, core.ChannelEmail)
	e.cycle(t, snapAt(t0, node("a", "d", 0, t0)))
	e.cycle(t, snapAt(t0.Add(20*time.Minute), core.Node{ID: "a", Hostname: "h-a", Domain: "d", LastSeen: t0}))
	if e.s.count(core.EventOffline, "a") != 1 || e.st.states["a"].Alert != core.AlertSent {
		t.Errorf("sent=%d state=%+v", e.s.count(core.EventOffline, "a"), e.st.states["a"])
	}
}

func TestConcurrencyBounded(t *testing.T) {
	e := newEnv()
	e.s.delay = 5 * time.Millisecond
	before := snapAt(t0)
	after := snapAt(t0.Add(20 * time.Minute))
	for i := range 40 {
		id := fmt.Sprint("n", i)
		e.st.sub(id, int64(i+1), core.ChannelEmail)
		before.Nodes[id] = core.Node{ID: id, Domain: fmt.Sprint("d", i), LastSeen: t0}
		after.Nodes[id] = core.Node{ID: id, Domain: fmt.Sprint("d", i), LastSeen: t0}
	}
	// Each node in its own domain: recent=1 < min 3, but global would be 40: raise min.
	e.m.cfg.MassOutageMin = 1000
	e.cycle(t, before)
	e.cycle(t, after)
	if e.s.total() != 40 {
		t.Fatalf("total %d", e.s.total())
	}
	if h := e.s.hi.Load(); h > maxConcurrentSends || h < 2 {
		t.Errorf("max concurrency %d", h)
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	e := newEnv()
	e.f.snap = snapAt(time.Now())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.m.Run(ctx) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run did not stop")
	}
	if e.m.Latest() == nil {
		t.Error("no first cycle")
	}
}

func TestFutureTimestampRejected(t *testing.T) {
	e := newEnv()
	e.st.sub("a", 1, core.ChannelEmail)
	e.cycle(t, snapAt(t0, node("a", "d", 0, t0)))
	puts := e.st.puts
	fut := snapAt(t0.Add(time.Hour), node("a", "d", time.Hour, t0.Add(time.Hour)))
	e.f.snap = fut
	if err := e.m.Cycle(context.Background(), t0); err != nil {
		t.Fatal(err)
	}
	if e.st.puts != puts || e.m.Latest().Timestamp != t0 {
		t.Error("future data was used")
	}
}

func TestNodeCountDropRejected(t *testing.T) {
	e := newEnv()
	before := snapAt(t0)
	for i := range 10 {
		id := fmt.Sprint("n", i)
		e.st.sub(id, int64(i+1), core.ChannelEmail)
		before.Nodes[id] = core.Node{ID: id, Domain: "d", LastSeen: t0}
	}
	e.cycle(t, before)
	t1 := t0.Add(time.Minute)
	few := snapAt(t1, core.Node{ID: "n0", Domain: "d", LastSeen: t1})
	e.cycle(t, few)
	if e.m.Latest().Timestamp != t0 {
		t.Error("Latest replaced by truncated snapshot")
	}
	if e.st.states["n1"].Online != true {
		t.Error("state changed")
	}
	// exactly half is fine
	half := snapAt(t1)
	for i := range 5 {
		half.Nodes[fmt.Sprint("n", i)] = core.Node{ID: fmt.Sprint("n", i), Domain: "d", LastSeen: t1}
	}
	e.cycle(t, half)
	if e.m.Latest().Timestamp != t1 {
		t.Error("half-size snapshot rejected")
	}
}

// Nodes that vanish from the data count towards a mass outage.
func TestAbsentNodesCountForOutage(t *testing.T) {
	e := newEnv()
	before := snapAt(t0)
	for i := range 6 {
		id := fmt.Sprint("n", i)
		e.st.sub(id, int64(i+1), core.ChannelEmail)
		before.Nodes[id] = core.Node{ID: id, Hostname: id, Domain: "d", LastSeen: t0}
	}
	before.Nodes["keep"] = core.Node{ID: "keep", Domain: "d", LastSeen: t0}
	e.cycle(t, before)
	t1 := t0.Add(12 * time.Minute)
	after := snapAt(t1, core.Node{ID: "keep", Domain: "d", LastSeen: t1})
	e.cycle(t, after) // 6 of 7 vanished; count drop guard would reject, so repeat below
	if e.m.Latest().Timestamp != t0 {
		t.Fatal("expected count-drop rejection")
	}
	e.m.lastCount = 1 // pretend the smaller map was the last accepted one
	e.cycle(t, after)
	if e.s.total() != 0 {
		t.Fatalf("alerts during outage: %d", e.s.total())
	}
	if st := e.st.states["n0"]; st.Alert != core.AlertSuppressed || st.Domain != "d" {
		t.Errorf("state %+v", st)
	}
}

func TestWarmUpSuppressesThenReleases(t *testing.T) {
	e := newEnv()
	e.st.sub("a", 1, core.ChannelEmail)
	e.cycle(t, snapAt(t0, node("a", "d", 0, t0)))
	// 5m later: node absent, history covers less than the window.
	t1 := t0.Add(5 * time.Minute)
	e.cycle(t, snapAt(t1, node("z", "d", 0, t1)))
	if e.s.total() != 0 || e.st.states["a"].Alert != core.AlertSuppressed {
		t.Fatalf("warm-up: sent %d, state %+v", e.s.total(), e.st.states["a"])
	}
	// warm now, no outage: released with the original offline time.
	t2 := t0.Add(12 * time.Minute)
	e.cycle(t, snapAt(t2, node("z", "d", 0, t2)))
	if e.s.count(core.EventOffline, "a") != 1 {
		t.Fatalf("released alerts = %d", e.s.count(core.EventOffline, "a"))
	}
	if st := e.st.states["a"]; st.Alert != core.AlertSent || st.Online {
		t.Errorf("state %+v", st)
	}
	// and recovery is announced because the alert went out
	t3 := t2.Add(time.Minute)
	e.cycle(t, snapAt(t3, node("a", "d", 0, t3), node("z", "d", 0, t3)))
	if e.s.count(core.EventOnline, "a") != 1 {
		t.Error("no recovery after released alert")
	}
}

func TestSuppressedStaysWhileOutageLasts(t *testing.T) {
	e := newEnv()
	e.st.states["a"] = core.NodeState{NodeID: "a", Domain: "d", Alert: core.AlertSuppressed, ChangedAt: t0}
	e.st.sub("a", 1, core.ChannelEmail)
	e.cycle(t, snapAt(t0))
	e.m.firstT = t0.Add(-time.Hour) // warm
	e.m.cfg.MassOutageMin = 1
	e.m.cfg.MassOutageRatio = 0.1
	t1 := t0.Add(12 * time.Minute)
	// "a" and another node of the domain vanished: outage
	e.m.hist["b"] = seen{domain: "d", at: t1.Add(-20 * time.Minute)}
	e.cycle(t, snapAt(t1, node("z", "d", 0, t1)))
	if e.s.total() != 0 || e.st.states["a"].Alert != core.AlertSuppressed {
		t.Errorf("sent %d state %+v", e.s.total(), e.st.states["a"])
	}
}

func TestForgetExpiredMatrixPending(t *testing.T) {
	e := newEnv()
	ms := &fakeSender{ch: core.ChannelMatrix}
	e.m.senders[core.ChannelMatrix] = ms
	rec := func(addr, room string) core.Pending {
		return core.Pending{Recipient: core.Recipient{Channel: core.ChannelMatrix, Address: addr, RoomID: room}}
	}
	e.st.expired = []core.Pending{rec("@free:x", "!1"), rec("@free:x", "!1"), rec("@used:x", "!2"), rec("@noroom:x", "")}
	e.st.byAddr["matrix/@used:x"] = true
	e.cycle(t, snapAt(t0))
	if len(ms.forgot) != 1 || ms.forgot[0].RoomID != "!1" {
		t.Errorf("forgot %+v", ms.forgot)
	}
}

func TestMetrics(t *testing.T) {
	e := newEnv()
	reg := opsmetrics.New()
	e.m.cfg.Metrics = reg
	e.st.sub("a", 1, core.ChannelEmail)
	scrape := func() string {
		rec := httptest.NewRecorder()
		reg.Handler(e.st).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return rec.Body.String()
	}
	has := func(body, want string) {
		t.Helper()
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
	e.cycle(t, snapAt(t0, node("a", "d", 0, t0)))
	b := scrape()
	has(b, `node_alert_cycles_total{result="ok"} 1`)
	has(b, `node_alert_snapshot_nodes 1`)
	has(b, `node_alert_subscribed_nodes 1`)
	has(b, `node_alert_states{state="online"} 1`)
	has(b, `node_alert_warmup 1`)

	e.f.err = errors.New("boom")
	_ = e.m.Cycle(context.Background(), t0.Add(time.Minute))
	e.f.err = nil
	e.f.snap = snapAt(t0.Add(-time.Hour), node("a", "d", 0, t0))
	_ = e.m.Cycle(context.Background(), t0.Add(2*time.Minute))
	b = scrape()
	has(b, `node_alert_cycles_total{result="fetch_error"} 1`)
	has(b, `node_alert_cycles_total{result="stale"} 1`)

	// node goes offline after warm-up: one offline send
	e.cycle(t, snapAt(t0.Add(20*time.Minute), node("a", "d", 0, t0.Add(20*time.Minute))))
	e.cycle(t, snapAt(t0.Add(40*time.Minute), node("a", "d", 30*time.Minute, t0.Add(40*time.Minute))))
	b = scrape()
	has(b, `node_alert_sends_total{channel="email",kind="offline",result="ok"} 1`)
	has(b, `node_alert_states{state="offline"} 1`)
	has(b, `node_alert_states{state="sent"} 1`)

	e.s.fail = true
	e.cycle(t, snapAt(t0.Add(41*time.Minute), node("a", "d", 0, t0.Add(41*time.Minute))))
	has(scrape(), `node_alert_cycles_total{result="ok"} 4`)
}

// twoSubs sets up node a with subscribers 1 and 2 where s1's sends fail.
func twoSubs(t *testing.T) *env {
	e := newEnv()
	e.st.sub("a", 1, core.ChannelEmail)
	e.st.sub("a", 2, core.ChannelEmail)
	e.s.failTo = map[string]bool{"s1": true}
	e.cycle(t, snapAt(t0, node("a", "d", 0, t0)))
	return e
}

func TestOfflinePartialFailureRetriesOnlyFailed(t *testing.T) {
	e := twoSubs(t)
	e.cycle(t, offlineSnap(0))
	st := e.st.states["a"]
	if st.Alert != core.AlertSent || st.Attempts != 0 || !slices.Equal(st.Retry, []int64{1}) || st.RetryKind != core.EventOffline {
		t.Fatalf("state %+v", st)
	}
	e.cycle(t, offlineSnap(time.Minute))
	if e.s.countTo(core.EventOffline, "s2") != 1 || e.s.countTo(core.EventOffline, "s1") != 2 {
		t.Errorf("s1=%d s2=%d", e.s.countTo(core.EventOffline, "s1"), e.s.countTo(core.EventOffline, "s2"))
	}
	if st := e.st.states["a"]; st.Attempts != 1 || !slices.Equal(st.Retry, []int64{1}) {
		t.Fatalf("state %+v", st)
	}
	e.s.failTo = nil
	e.cycle(t, offlineSnap(2*time.Minute))
	if st := e.st.states["a"]; len(st.Retry) != 0 || st.RetryKind != "" || st.Attempts != 0 || st.Alert != core.AlertSent {
		t.Fatalf("state %+v", st)
	}
	n := e.s.total()
	e.cycle(t, offlineSnap(3*time.Minute))
	if e.s.total() != n {
		t.Error("send after retry succeeded")
	}
}

func TestOfflineRetryGivesUpAfterTenAttempts(t *testing.T) {
	e := twoSubs(t)
	e.cycle(t, offlineSnap(0))
	for i := 1; i < 10; i++ {
		e.cycle(t, offlineSnap(time.Duration(i)*time.Minute))
		if st := e.st.states["a"]; st.Attempts != i || len(st.Retry) != 1 {
			t.Fatalf("cycle %d: %+v", i, st)
		}
	}
	e.cycle(t, offlineSnap(10*time.Minute))
	if st := e.st.states["a"]; len(st.Retry) != 0 || st.Attempts != 0 || st.Alert != core.AlertSent {
		t.Fatalf("state %+v", st)
	}
	n := e.s.total()
	e.cycle(t, offlineSnap(11*time.Minute))
	if e.s.total() != n {
		t.Error("retry after giving up")
	}
}

func TestRecoveryClearsOfflineRetry(t *testing.T) {
	e := twoSubs(t)
	e.cycle(t, offlineSnap(0))
	e.s.failTo = nil
	t3 := t0.Add(30 * time.Minute)
	e.cycle(t, snapAt(t3, node("a", "d", 0, t3)))
	st := e.st.states["a"]
	if !st.Online || len(st.Retry) != 0 || st.RetryKind != "" {
		t.Fatalf("state %+v", st)
	}
	if e.s.countTo(core.EventOffline, "s1") != 1 {
		t.Error("offline resent after recovery")
	}
}

func TestOnlinePartialFailureRetried(t *testing.T) {
	e := twoSubs(t)
	e.cycle(t, offlineSnap(0))
	e.s.failTo = nil
	e.cycle(t, offlineSnap(time.Minute)) // offline retry succeeds
	e.s.failTo = map[string]bool{"s1": true}
	t3 := t0.Add(30 * time.Minute)
	e.cycle(t, snapAt(t3, node("a", "d", 0, t3)))
	st := e.st.states["a"]
	if !st.Online || !slices.Equal(st.Retry, []int64{1}) || st.RetryKind != core.EventOnline {
		t.Fatalf("state %+v", st)
	}
	e.s.failTo = nil
	e.cycle(t, snapAt(t3.Add(time.Minute), node("a", "d", 0, t3.Add(time.Minute))))
	if e.s.countTo(core.EventOnline, "s1") != 2 || e.s.countTo(core.EventOnline, "s2") != 1 {
		t.Errorf("s1=%d s2=%d", e.s.countTo(core.EventOnline, "s1"), e.s.countTo(core.EventOnline, "s2"))
	}
	if st := e.st.states["a"]; len(st.Retry) != 0 || st.RetryKind != "" || st.Attempts != 0 {
		t.Fatalf("state %+v", st)
	}
}

func TestOnlineRetryClearedWhenOfflineAgain(t *testing.T) {
	e := twoSubs(t)
	e.cycle(t, offlineSnap(0))
	e.s.failTo = nil
	e.cycle(t, offlineSnap(time.Minute))
	e.s.failTo = map[string]bool{"s1": true}
	t3 := t0.Add(30 * time.Minute)
	e.cycle(t, snapAt(t3, node("a", "d", 0, t3)))
	t4 := t3.Add(20 * time.Minute)
	e.cycle(t, snapAt(t4, core.Node{ID: "a", Hostname: "h-a", Domain: "d", LastSeen: t3}))
	if st := e.st.states["a"]; st.Online || st.RetryKind == core.EventOnline {
		t.Fatalf("state %+v", st)
	}
	if e.s.countTo(core.EventOnline, "s1") != 1 {
		t.Error("online retried after node went offline again")
	}
}

func TestRetryDropsUnsubscribed(t *testing.T) {
	e := twoSubs(t)
	e.cycle(t, offlineSnap(0))
	e.st.subs["a"] = e.st.subs["a"][1:] // subscriber 1 unsubscribed
	n := e.s.total()
	e.cycle(t, offlineSnap(time.Minute))
	if e.s.total() != n {
		t.Error("sent to unsubscribed id")
	}
	if st := e.st.states["a"]; len(st.Retry) != 0 || st.RetryKind != "" || st.Attempts != 0 {
		t.Fatalf("state %+v", st)
	}
}
