package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

// fakeStore is a minimal in-memory core.Store.
type fakeStore struct {
	mu      sync.Mutex
	pending map[string]core.Pending
	subs    map[int64]core.Subscriber
	nodes   map[int64]map[string]bool
	nextID  int64
	scrape  map[int64]scrapeTok
}

func newFakeStore() *fakeStore {
	return &fakeStore{pending: map[string]core.Pending{}, subs: map[int64]core.Subscriber{}, nodes: map[int64]map[string]bool{}}
}

func (f *fakeStore) CreatePending(_ context.Context, p core.Pending) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending[p.Token] = p
	return nil
}

func (f *fakeStore) GetPending(_ context.Context, t string) (core.Pending, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.pending[t]
	if !ok {
		return p, core.ErrNotFound
	}
	return p, nil
}

func (f *fakeStore) CountPendingForAddress(_ context.Context, ch core.Channel, a string, since time.Time) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, p := range f.pending {
		if p.Channel == ch && p.Address == a && !p.CreatedAt.Before(since) {
			n++
		}
	}
	return n, nil
}

func (f *fakeStore) ConfirmPending(_ context.Context, t, addr, mt string, _ time.Time, maxNodes int) (core.Subscriber, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.pending[t]
	if !ok {
		return core.Subscriber{}, core.ErrNotFound
	}
	if addr != "" {
		p.Address = addr
	}
	var sub core.Subscriber
	for _, s := range f.subs {
		if s.Channel == p.Channel && s.Address == p.Address {
			sub = s
		}
	}
	if sub.ID == 0 {
		f.nextID++
		sub = core.Subscriber{ID: f.nextID, Recipient: p.Recipient, ManageToken: mt}
		f.subs[sub.ID] = sub
		f.nodes[sub.ID] = map[string]bool{}
	}
	if p.NotifyUpdates {
		sub.NotifyUpdates = true
		f.subs[sub.ID] = sub
	}
	for _, id := range p.NodeIDs {
		f.nodes[sub.ID][id] = true
	}
	if len(f.nodes[sub.ID]) > maxNodes {
		for _, id := range p.NodeIDs {
			delete(f.nodes[sub.ID], id)
		}
		return core.Subscriber{}, core.ErrLimit
	}
	delete(f.pending, t)
	return sub, nil
}

func (f *fakeStore) DeleteExpiredPending(context.Context, time.Time) ([]core.Pending, error) {
	return nil, nil
}

func (f *fakeStore) SubscriberByManageToken(_ context.Context, t string) (core.Subscriber, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.subs {
		if s.ManageToken == t {
			return s, nil
		}
	}
	return core.Subscriber{}, core.ErrNotFound
}

func (f *fakeStore) RotateManageToken(_ context.Context, id int64, nt string) (core.Subscriber, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.subs[id]
	if !ok {
		return core.Subscriber{}, core.ErrNotFound
	}
	s.ManageToken = nt
	f.subs[id] = s
	return s, nil
}

func (f *fakeStore) SubscriberByAddress(_ context.Context, ch core.Channel, a string) (core.Subscriber, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.subs {
		if s.Channel == ch && s.Address == a {
			return s, nil
		}
	}
	return core.Subscriber{}, core.ErrNotFound
}

func (f *fakeStore) DeleteSubscriber(_ context.Context, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.subs, id)
	delete(f.nodes, id)
	delete(f.scrape, id)
	return nil
}

func (f *fakeStore) NodeIDs(_ context.Context, id int64) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for n := range f.nodes[id] {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

func (f *fakeStore) AddSubscription(_ context.Context, id int64, n string, _ time.Time, maxNodes int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.nodes[id][n] && len(f.nodes[id]) >= maxNodes {
		return core.ErrLimit
	}
	f.nodes[id][n] = true
	return nil
}

func (f *fakeStore) RemoveSubscription(_ context.Context, id int64, n string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.nodes[id], n)
	return nil
}

func (f *fakeStore) SubscribersForNode(context.Context, string) ([]core.Subscriber, error) {
	return nil, nil
}
func (f *fakeStore) SubscribedNodeIDs(context.Context) ([]string, error) { return nil, nil }
func (f *fakeStore) NodeStates(context.Context) (map[string]core.NodeState, error) {
	return nil, nil
}
func (f *fakeStore) PutNodeState(context.Context, core.NodeState) error { return nil }
func (f *fakeStore) PruneNodeStates(context.Context) (int, error)       { return 0, nil }
func (f *fakeStore) Close() error                                       { return nil }

type fakeSnaps struct{ s *core.Snapshot }

func (f fakeSnaps) Latest() *core.Snapshot { return f.s }

type fakeSender struct {
	ch     core.Channel
	mu     sync.Mutex
	sent   []core.Message
	failed bool
	forgot int
}

func (f *fakeSender) Channel() core.Channel { return f.ch }
func (f *fakeSender) ValidateAddress(_ context.Context, a string) (string, error) {
	if !strings.Contains(a, "@") {
		return "", fmt.Errorf("%w: keine gültige E-Mail-Adresse", core.ErrInvalidAddress)
	}
	return strings.ToLower(a), nil
}
func (f *fakeSender) Prepare(context.Context, *core.Recipient) error { return nil }
func (f *fakeSender) Send(_ context.Context, _ core.Recipient, m core.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed {
		return errors.New("boom")
	}
	f.sent = append(f.sent, m)
	return nil
}
func (f *fakeSender) Forget(context.Context, core.Recipient) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forgot++
	return nil
}

type fakeTelegram struct{ fakeSender }

func (f *fakeTelegram) DeepLink(t string) string { return "https://t.me/bot?start=" + t }

type env struct {
	h     http.Handler
	srv   *server
	st    *fakeStore
	mail  *fakeSender
	tg    *fakeTelegram
	snaps fakeSnaps
}

func newEnv(t *testing.T, mut func(*Config)) *env {
	t.Helper()
	ts := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	snap := &core.Snapshot{Timestamp: ts, Nodes: map[string]core.Node{
		"aa0000000001": {ID: "aa0000000001", Hostname: "Alpha-Node", MAC: "aa:00:00:00:00:01", LastSeen: ts},
		"001122334455": {ID: "001122334455", Hostname: "beta-node", MAC: "00:11:22:33:44:55", LastSeen: ts.Add(-time.Hour)},
		"aabbccddeeff": {ID: "aabbccddeeff", Hostname: "gamma", LastSeen: ts},
	}, Mesh: map[string][]string{"aa0000000001": {"aabbccddeeff"}, "aabbccddeeff": {"aa0000000001"}}}
	e := &env{st: newFakeStore(), mail: &fakeSender{ch: core.ChannelEmail}, tg: &fakeTelegram{fakeSender{ch: core.ChannelTelegram}}}
	cfg := Config{SiteName: "Freifunk Test", PrivacyURL: "https://example.org/privacy", ImprintURL: "https://example.org/imprint",
		MaxNodes: 2, VerifyTTL: 24 * time.Hour, OfflineAfter: 10 * time.Minute}
	if mut != nil {
		mut(&cfg)
	}
	texts := core.Texts{Site: "Freifunk Test", URLs: core.URLs{Base: "https://alert.example.org"}}
	e.srv = newServer(cfg, e.st, map[core.Channel]core.Sender{core.ChannelEmail: e.mail, core.ChannelTelegram: e.tg}, fakeSnaps{snap}, texts, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.h = e.srv.handler()
	e.snaps = fakeSnaps{snap}
	return e
}

func (e *env) do(method, path string, form url.Values) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, path, body)
	r.RemoteAddr = "192.0.2.1:1234"
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e *env) code(t *testing.T, method, path string, form url.Values, want int) *httptest.ResponseRecorder {
	t.Helper()
	w := e.do(method, path, form)
	if w.Code != want {
		t.Fatalf("%s %s: got %d, want %d; body: %.300s", method, path, w.Code, want, w.Body.String())
	}
	return w
}

func sub(addr string, nodes ...string) url.Values {
	return url.Values{"node": nodes, "channel": {"email"}, "address": {addr}}
}

func TestSearch(t *testing.T) {
	e := newEnv(t, nil)
	for q, want := range map[string]string{
		"aa0000000001":      "Alpha-Node",
		"AA:00:00:00:00:01": "Alpha-Node",
		"aa-00-00-00-00-01": "Alpha-Node",
		"BETA":              "beta-node",
	} {
		body := e.code(t, "GET", "/search?q="+url.QueryEscape(q), nil, 200).Body.String()
		if !strings.Contains(body, want) {
			t.Errorf("q=%q: %s missing", q, want)
		}
	}
	body := e.code(t, "GET", "/search?q=node", nil, 200).Body.String()
	if strings.Index(body, "Alpha-Node") > strings.Index(body, "beta-node") || !strings.Contains(body, "offline") || !strings.Contains(body, "online") {
		t.Error("sorting or status missing")
	}
	if !strings.Contains(e.code(t, "GET", "/search?q=ab", nil, 200).Body.String(), "mindestens 3") {
		t.Error("short query not rejected")
	}
	if !strings.Contains(e.code(t, "GET", "/search?q=zzzzz", nil, 200).Body.String(), "Keine Knoten") {
		t.Error("no-hit message missing")
	}
}

func TestNoSnapshot(t *testing.T) {
	h := New(Config{MaxNodes: 1}, newFakeStore(), nil, fakeSnaps{}, core.Texts{}, nil)
	for _, p := range []string{"/search?q=abcd", "/readyz"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != 503 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	if w.Code != 200 {
		t.Error("healthz")
	}
}

func TestIndexAndFooter(t *testing.T) {
	e := newEnv(t, nil)
	b := e.code(t, "GET", "/", nil, 200).Body.String()
	for _, s := range []string{"Datenschutz", "Impressum", "gespeichert", "/static/bootstrap.min.css", "/static/app.css"} {
		if !strings.Contains(b, s) {
			t.Errorf("index lacks %q", s)
		}
	}
	e.code(t, "GET", "/static/bootstrap.min.css", nil, 200)
	e.code(t, "GET", "/static/app.css", nil, 200)
	e.code(t, "GET", "/static/missing.css", nil, 404)
	e.code(t, "GET", "/nope", nil, 404)
}

func TestSubscribeVerifyMessage(t *testing.T) {
	e := newEnv(t, nil)
	e.code(t, "POST", "/subscribe", sub("User@Example.org", "aa:00:00:00:00:01", "aa0000000001", "beta-x"), 400) // unknown node
	e.code(t, "POST", "/subscribe", sub("User@Example.org", "aa:00:00:00:00:01", "aa0000000001"), 200)
	if len(e.mail.sent) != 1 {
		t.Fatalf("sent %d", len(e.mail.sent))
	}
	m := e.mail.sent[0]
	if m.Kind != core.EventVerify || !strings.Contains(m.Text, "https://alert.example.org/confirm/") || !strings.Contains(m.Text, "Alpha-Node") || strings.Count(m.Text, "- ") != 1 {
		t.Errorf("verify message: %q", m.Text)
	}
	if len(e.st.pending) != 1 {
		t.Error("no pending row")
	}
	for _, p := range e.st.pending {
		if p.Address != "user@example.org" || p.ExpiresAt.Sub(p.CreatedAt) != 24*time.Hour {
			t.Errorf("pending: %+v", p)
		}
	}
}

func TestSubscribeValidation(t *testing.T) {
	e := newEnv(t, nil)
	if b := e.code(t, "POST", "/subscribe", sub("nonsense", "aa0000000001"), 400).Body.String(); !strings.Contains(b, "keine gültige E-Mail-Adresse") {
		t.Error("validation message not shown")
	}
	e.code(t, "POST", "/subscribe", url.Values{"channel": {"email"}, "address": {"a@b.de"}}, 400) // no nodes
	e.code(t, "POST", "/subscribe", sub("a@b.de", "aa0000000001", "001122334455", "aabbccddeeff"), 400)
	f := sub("a@b.de", "aa0000000001")
	f.Set("channel", "matrix")
	e.code(t, "POST", "/subscribe", f, 400)
	e.mail.failed = true
	if b := e.code(t, "POST", "/subscribe", sub("a@b.de", "aa0000000001"), 502).Body.String(); !strings.Contains(b, "Zustellung fehlgeschlagen") {
		t.Error("delivery failure page")
	}
}

func TestRateLimits(t *testing.T) {
	e := newEnv(t, nil)
	for i := 0; i < 3; i++ {
		e.code(t, "POST", "/subscribe", sub("a@b.de", "aa0000000001"), 200)
	}
	e.code(t, "POST", "/subscribe", sub("a@b.de", "aa0000000001"), 429) // per address
	for i := 0; i < 6; i++ {
		e.code(t, "POST", "/subscribe", sub(fmt.Sprintf("u%d@b.de", i), "aa0000000001"), 200)
	}
	e.code(t, "POST", "/subscribe", sub("zz@b.de", "aa0000000001"), 429) // per IP (10 so far)
}

func TestTrustProxyIP(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.TrustProxy = true })
	post := func(i int, xff string) int {
		r := httptest.NewRequest("POST", "/subscribe", strings.NewReader(sub(fmt.Sprintf("u%d@b.de", i), "aa0000000001").Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Forwarded-For", xff)
		r.RemoteAddr = "192.0.2.9:1"
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < 10; i++ {
		if c := post(i, fmt.Sprintf("spoof%d, 203.0.113.7", i)); c != 200 {
			t.Fatalf("request %d: %d", i, c)
		}
	}
	if c := post(10, "other, 203.0.113.7"); c != 429 {
		t.Errorf("last XFF entry not used: %d", c)
	}
	if c := post(11, "203.0.113.8"); c != 200 {
		t.Errorf("other client limited: %d", c)
	}
}

func TestTrustProxyIPMultipleHeaderLines(t *testing.T) {
	s := &server{cfg: Config{TrustProxy: true}}
	r := httptest.NewRequest("POST", "/subscribe", nil)
	r.Header.Add("X-Forwarded-For", "198.51.100.1")
	r.Header.Add("X-Forwarded-For", "203.0.113.7")
	if ip := s.clientIP(r); ip != "203.0.113.7" {
		t.Errorf("client IP %q, want the entry of the last line", ip)
	}
}

func TestExistingSubscriberLimit(t *testing.T) {
	e := newEnv(t, nil)
	e.code(t, "POST", "/subscribe", sub("a@b.de", "aa0000000001", "001122334455"), 200)
	var tok string
	for k := range e.st.pending {
		tok = k
	}
	e.code(t, "POST", "/confirm/"+tok, nil, 303)
	// No subscribe-time check: the response must not depend on existing subscriptions.
	e.code(t, "POST", "/subscribe", sub("a@b.de", "aabbccddeeff"), 200)
	var tok2 string
	for k := range e.st.pending {
		tok2 = k
	}
	if w := e.code(t, "POST", "/confirm/"+tok2, nil, 400); !strings.Contains(w.Body.String(), "höchstens 2 Knoten je Adresse") || !strings.Contains(w.Body.String(), "Verwalten-Link") {
		t.Errorf("limit page: %s", w.Body.String())
	}
	if ids, _ := e.st.NodeIDs(context.Background(), 1); len(ids) != 2 {
		t.Errorf("ids %v", ids)
	}
}

func TestTooManyNodesRejected(t *testing.T) {
	e := newEnv(t, nil)
	e.code(t, "POST", "/subscribe", sub("a@b.de", "aa0000000001", "001122334455", "aabbccddeeff"), 400)
	e.code(t, "POST", "/subscribe", sub("a@b.de", "aa0000000001", "aa0000000001", "nope"), 400)
}

func TestFindNodeIndex(t *testing.T) {
	e := newEnv(t, nil)
	e.code(t, "POST", "/subscribe", sub("a@b.de", "AA-00-00-00-00-01"), 200)
	for _, p := range e.st.pending {
		if len(p.NodeIDs) != 1 || p.NodeIDs[0] != "aa0000000001" {
			t.Errorf("pending %v", p.NodeIDs)
		}
	}
}

func TestLimiterKeys(t *testing.T) {
	if limitKey("2001:db8:1:2:aaaa::1") != limitKey("2001:db8:1:2:bbbb::9") {
		t.Error("same /64 must share a key")
	}
	if limitKey("2001:db8:1:3::1") == limitKey("2001:db8:1:2::1") {
		t.Error("different /64 must differ")
	}
	if limitKey("192.0.2.1") == limitKey("192.0.2.2") {
		t.Error("IPv4 per address")
	}
	if limitKey("::ffff:192.0.2.1") != "192.0.2.1" {
		t.Error("mapped IPv4")
	}
	l := newLimiter(1, time.Hour)
	now := time.Now()
	for i := 0; i < maxLimitKeys; i++ {
		if !l.allow(fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255), now) {
			t.Fatalf("key %d refused", i)
		}
	}
	// full table: new keys are still accepted, the oldest 10 % are evicted
	if !l.allow("192.0.2.200", now.Add(time.Second)) {
		t.Error("new key refused when table is full")
	}
	if n := len(l.hits); n > maxLimitKeys || n < maxLimitKeys-maxLimitKeys/10 {
		t.Errorf("table size %d", n)
	}
	for i := 0; i < 3*maxLimitKeys; i++ {
		if !l.allow(fmt.Sprintf("11.%d.%d.%d", i>>16, (i>>8)&255, i&255), now.Add(2*time.Second)) {
			t.Fatalf("flood key %d refused", i)
		}
		if len(l.hits) > maxLimitKeys {
			t.Fatalf("table grew to %d", len(l.hits))
		}
	}
	if !l.allow("192.0.2.200", now.Add(2*time.Hour)) {
		t.Error("expired keys must free space")
	}
}

func TestSearchRateLimit(t *testing.T) {
	e := newEnv(t, nil)
	for i := 0; i < searchLimit; i++ {
		e.code(t, "GET", "/search?q=alpha", nil, 200)
	}
	e.code(t, "GET", "/search?q=alpha", nil, 429)
}

func TestHostnameCleaned(t *testing.T) {
	e := newEnv(t, nil)
	snap := e.snaps.s
	snap.Nodes["aa0000000001"] = core.Node{ID: "aa0000000001", Hostname: "evil https://phish.example/x", LastSeen: snap.Timestamp}
	b := e.code(t, "GET", "/search?q=aa0000000001", nil, 200).Body.String()
	if strings.Contains(b, "https://phish") || !strings.Contains(b, "evil https---phish.example-x") {
		t.Errorf("hostname not cleaned: %.400s", b)
	}
}

func confirmed(t *testing.T, e *env) string {
	t.Helper()
	e.code(t, "POST", "/subscribe", sub("a@b.de", "aa0000000001"), 200)
	var tok string
	for k := range e.st.pending {
		tok = k
	}
	w := e.code(t, "GET", "/confirm/"+tok, nil, 200)
	if len(e.st.subs) != 0 || !strings.Contains(w.Body.String(), `method="post"`) {
		t.Fatal("GET confirmed or lacks button")
	}
	w = e.code(t, "POST", "/confirm/"+tok, nil, 303)
	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, "/manage/") || len(e.st.subs) != 1 {
		t.Fatalf("redirect %q", loc)
	}
	e.code(t, "POST", "/confirm/"+tok, nil, 404)
	return loc
}

func TestConfirmAndManage(t *testing.T) {
	e := newEnv(t, nil)
	loc := confirmed(t, e)
	b := e.code(t, "GET", loc, nil, 200).Body.String()
	if !strings.Contains(b, "a…@b.de") || strings.Contains(b, "a@b.de") || !strings.Contains(b, "Alpha-Node") {
		t.Errorf("manage page: %s", b)
	}
	e.code(t, "POST", loc+"/add", url.Values{"node": {"zzz"}}, 400)
	e.code(t, "POST", loc+"/add", url.Values{"node": {"node"}}, 400) // Alpha-Node and beta-node
	e.code(t, "POST", loc+"/add", url.Values{"node": {"00:11:22:33:44:55"}}, 303)
	e.code(t, "POST", loc+"/add", url.Values{"node": {"aabbccddeeff"}}, 400) // MaxNodes 2
	if ids, _ := e.st.NodeIDs(context.Background(), 1); len(ids) != 2 {
		t.Errorf("ids %v", ids)
	}
	e.code(t, "POST", loc+"/remove", url.Values{"node": {"001122334455"}}, 303)
	if ids, _ := e.st.NodeIDs(context.Background(), 1); len(ids) != 1 {
		t.Errorf("ids %v", ids)
	}
	e.code(t, "POST", loc+"/add", url.Values{"node": {"BETA-node"}}, 303) // by name, case ignored
	if ids, _ := e.st.NodeIDs(context.Background(), 1); len(ids) != 2 {
		t.Errorf("add by name: ids %v", ids)
	}
	e.code(t, "POST", loc+"/remove", url.Values{"node": {"001122334455"}}, 303)
	if ids, _ := e.st.NodeIDs(context.Background(), 1); len(ids) != 1 {
		t.Errorf("ids %v", ids)
	}
	e.mail.sent = nil
	e.code(t, "POST", loc+"/test", nil, 303)
	if len(e.mail.sent) != 1 || e.mail.sent[0].Kind != core.EventTest {
		t.Error("test message not sent")
	}
	e.code(t, "POST", loc+"/test", nil, 429)
	e.mail.sent = nil
	w := e.code(t, "POST", loc+"/rotate", nil, 303)
	nloc := w.Header().Get("Location")
	if nloc == loc || !strings.HasPrefix(nloc, "/manage/") || !strings.HasSuffix(nloc, "?m=rotated") {
		t.Fatalf("rotate redirect %q", nloc)
	}
	ntok := strings.TrimSuffix(strings.TrimPrefix(nloc, "/manage/"), "?m=rotated")
	if len(e.mail.sent) != 1 || !strings.Contains(e.mail.sent[0].Text, "/manage/"+ntok) || e.mail.sent[0].ActionURL != "https://alert.example.org/manage/"+ntok ||
		e.mail.sent[0].Subject != "Freifunk Test: neuer Verwalten-Link" || strings.Contains(e.mail.sent[0].Text, strings.TrimPrefix(loc, "/manage/")+"\n") {
		t.Errorf("rotate message %+v", e.mail.sent)
	}
	e.code(t, "GET", loc, nil, 404)
	e.code(t, "POST", loc+"/rotate", nil, 404)
	e.code(t, "GET", "/manage/"+ntok, nil, 200)
	loc = "/manage/" + ntok
	e.code(t, "POST", loc+"/delete", nil, 200)
	if len(e.st.subs) != 0 || e.mail.forgot != 1 {
		t.Error("not deleted or forgotten")
	}
	e.code(t, "GET", loc, nil, 404)
}

func TestTelegram(t *testing.T) {
	e := newEnv(t, nil)
	w := e.code(t, "POST", "/subscribe", url.Values{"node": {"aa0000000001"}, "channel": {"telegram"}}, 200)
	if !strings.Contains(w.Body.String(), "https://t.me/bot?start=") || len(e.tg.sent) != 0 {
		t.Error("deep link missing or message sent")
	}
	var tok string
	for k := range e.st.pending {
		tok = k
	}
	if !strings.Contains(e.code(t, "GET", "/confirm/"+tok, nil, 200).Body.String(), "in Telegram bestätigen") {
		t.Error("telegram note")
	}
	e.code(t, "POST", "/confirm/"+tok, nil, 400)
	if len(e.st.subs) != 0 {
		t.Error("telegram confirmed via web")
	}
}

func TestUnsubscribe(t *testing.T) {
	e := newEnv(t, nil)
	loc := confirmed(t, e)
	tok := strings.TrimPrefix(loc, "/manage/")
	e.code(t, "GET", "/unsubscribe/"+tok, nil, 200)
	if len(e.st.subs) != 1 {
		t.Fatal("GET deleted")
	}
	e.code(t, "POST", "/unsubscribe/"+tok, url.Values{"List-Unsubscribe": {"One-Click"}}, 200)
	if len(e.st.subs) != 0 || e.mail.forgot != 1 {
		t.Error("not unsubscribed")
	}
	e.code(t, "POST", "/unsubscribe/"+tok, nil, 404)
}

func TestHeadersAndUnknownTokens(t *testing.T) {
	e := newEnv(t, nil)
	w := e.code(t, "GET", "/", nil, 200)
	h := w.Header()
	if !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") || h.Get("Referrer-Policy") != "no-referrer" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers: %v", h)
	}
	if h.Get("Cache-Control") == "no-store" {
		t.Error("index must be cacheable")
	}
	for _, p := range []string{"/confirm/x", "/manage/x", "/unsubscribe/x"} {
		w := e.code(t, "GET", p, nil, 404)
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Robots-Tag") != "noindex" || w.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s headers: %v", p, w.Header())
		}
	}
	e.code(t, "POST", "/manage/x/delete", nil, 404)
	e.code(t, "POST", "/confirm/x", nil, 404)
}

func TestBodyLimit(t *testing.T) {
	e := newEnv(t, nil)
	f := url.Values{"node": {"aa0000000001"}, "channel": {"email"}, "address": {strings.Repeat("a", 70<<10)}}
	e.code(t, "POST", "/subscribe", f, 400)
}

type panicStore struct{ *fakeStore }

func (panicStore) SubscriberByManageToken(context.Context, string) (core.Subscriber, error) {
	panic("boom")
}

func TestPanicRecovery(t *testing.T) {
	h := New(Config{MaxNodes: 1}, panicStore{newFakeStore()}, nil, fakeSnaps{}, core.Texts{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/manage/x", nil))
	if w.Code != 500 || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("code %d", w.Code)
	}
}

func TestMeshPartners(t *testing.T) {
	e := newEnv(t, nil)
	body := e.code(t, "GET", "/search?q=alpha", nil, 200).Body.String()
	if !strings.Contains(body, "Teil eines Meshes mit 1 weiteren Knoten") || !strings.Contains(body, `value="aabbccddeeff"`) {
		t.Fatalf("mesh partner missing in search: %.500s", body)
	}
	e.code(t, "POST", "/subscribe", sub("op@example.org", "aa0000000001"), 200)
	tok := strings.TrimPrefix(e.mail.sent[len(e.mail.sent)-1].ActionURL, "https://alert.example.org/confirm/")
	loc := e.code(t, "POST", "/confirm/"+tok, url.Values{}, 303).Header().Get("Location")
	body = e.code(t, "GET", loc, nil, 200).Body.String()
	if !strings.Contains(body, "Weitere Knoten im Mesh") || !strings.Contains(body, "gamma") {
		t.Fatalf("mesh partner missing on manage page: %.800s", body)
	}
}

func TestFavicon(t *testing.T) {
	e := newEnv(t, nil)
	w := e.code(t, "GET", "/favicon.ico", nil, 200)
	if w.Header().Get("Content-Type") != "image/x-icon" || !strings.HasPrefix(w.Body.String(), "\x00\x00\x01\x00") {
		t.Errorf("default favicon: %v", w.Header())
	}
	if !strings.Contains(e.code(t, "GET", "/", nil, 200).Body.String(), `<link rel="icon" href="/favicon.ico">`) {
		t.Error("icon link missing")
	}
	e = newEnv(t, func(c *Config) { c.Favicon, c.FaviconType = []byte("<svg/>"), "image/svg+xml" })
	if w := e.code(t, "GET", "/favicon.ico", nil, 200); w.Header().Get("Content-Type") != "image/svg+xml" || w.Body.String() != "<svg/>" {
		t.Errorf("custom favicon: %v", w.Header())
	}
}

func TestLogo(t *testing.T) {
	e := newEnv(t, nil)
	e.code(t, "GET", "/logo", nil, 404)
	if strings.Contains(e.code(t, "GET", "/", nil, 200).Body.String(), `src="/logo"`) {
		t.Error("img without logo")
	}
	e = newEnv(t, func(c *Config) {
		c.Logo = []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"/>")
		c.LogoType = "image/svg+xml"
	})
	w := e.code(t, "GET", "/logo", nil, 200)
	if w.Header().Get("Content-Type") != "image/svg+xml" || w.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(w.Header().Get("Cache-Control"), "max-age") {
		t.Errorf("headers: %v", w.Header())
	}
	if !strings.Contains(e.code(t, "GET", "/", nil, 200).Body.String(), `<img src="/logo" alt="" height="32">`) {
		t.Error("navbar img missing")
	}
}

func (e *env) addSub(addr string, ids ...string) {
	nodes := map[string]bool{}
	for _, id := range ids {
		nodes[id] = true
	}
	e.st.mu.Lock()
	defer e.st.mu.Unlock()
	e.st.subs[1] = core.Subscriber{ID: 1, ManageToken: "mtok", Recipient: core.Recipient{Channel: core.ChannelEmail, Address: addr}}
	e.st.nodes[1] = nodes
}

func rec(addr string) url.Values { return url.Values{"channel": {"email"}, "address": {addr}} }

func TestRecover(t *testing.T) {
	e := newEnv(t, nil)
	e.addSub("a@b.de", "aa0000000001")
	w1 := e.code(t, "POST", "/recover", rec("A@b.de"), 200)
	e.srv.bg.Wait()
	if len(e.mail.sent) != 1 || !strings.Contains(e.mail.sent[0].Text, "https://alert.example.org/manage/mtok") || !strings.Contains(e.mail.sent[0].Text, "aa0000000001") {
		t.Fatalf("sent: %+v", e.mail.sent)
	}
	w2 := e.code(t, "POST", "/recover", rec("nobody@b.de"), 200)
	e.srv.bg.Wait()
	if len(e.mail.sent) != 1 {
		t.Fatalf("unknown address got a message")
	}
	if w1.Body.String() != w2.Body.String() {
		t.Fatal("responses differ")
	}
	e.code(t, "POST", "/recover", rec("a@b.de"), 200) // within the hour
	e.srv.bg.Wait()
	if len(e.mail.sent) != 1 {
		t.Fatalf("second request sent again: %d", len(e.mail.sent))
	}
	e.srv.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	e.code(t, "POST", "/recover", rec("a@b.de"), 200)
	e.srv.bg.Wait()
	if len(e.mail.sent) != 2 {
		t.Fatalf("no message after the interval: %d", len(e.mail.sent))
	}
}

func TestRecoverValidation(t *testing.T) {
	e := newEnv(t, nil)
	e.code(t, "POST", "/recover", rec("nope"), 400)
	e.code(t, "POST", "/recover", url.Values{"channel": {"telegram"}, "address": {"x"}}, 400)
	e.code(t, "POST", "/recover", url.Values{"channel": {"sms"}, "address": {"x"}}, 400)
	w := e.code(t, "GET", "/recover", nil, 200)
	if b := w.Body.String(); !strings.Contains(b, "https://t.me/bot") || strings.Contains(b, `value="telegram"`) {
		t.Fatalf("form: %s", b)
	}
}

func TestRecoverRateLimit(t *testing.T) {
	e := newEnv(t, nil)
	for i := 0; i < ipLimit; i++ {
		e.code(t, "POST", "/recover", rec(fmt.Sprintf("u%d@b.de", i)), 200)
	}
	e.code(t, "POST", "/recover", rec("zz@b.de"), 429)
	e.srv.bg.Wait()
}

type slowRoomSender struct {
	fakeSender
	release chan struct{}
}

func (f *slowRoomSender) Prepare(context.Context, *core.Recipient) error {
	select {
	case <-f.release:
		return nil
	case <-time.After(2 * time.Second):
		return errors.New("answer waited for the room")
	}
}

// The answer must not wait for the room, else it tells new and known addresses apart.
func TestSubscribeMatrixDetached(t *testing.T) {
	e := newEnv(t, nil)
	mx := &slowRoomSender{fakeSender{ch: core.ChannelMatrix}, make(chan struct{})}
	e.srv.senders[core.ChannelMatrix] = mx
	form := sub("@a:example.org", "aa0000000001")
	form.Set("channel", "matrix")
	e.code(t, "POST", "/subscribe", form, 200)
	close(mx.release)
	e.srv.bg.Wait()
	if len(mx.sent) != 1 || len(e.st.pending) != 1 {
		t.Fatalf("sent %d, pending %d", len(mx.sent), len(e.st.pending))
	}
}
