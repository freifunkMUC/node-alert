package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

const tok = "123456:SECRET-bot-token"

// fakeStore implements only what the bot uses; other methods panic via nil embed.
type fakeStore struct {
	core.Store
	mu      sync.Mutex
	pending map[string]core.Pending
	subs    map[int64]core.Subscriber
	nodes   map[int64][]string
	nextID  int64
}

func newFakeStore() *fakeStore {
	return &fakeStore{pending: map[string]core.Pending{}, subs: map[int64]core.Subscriber{}, nodes: map[int64][]string{}}
}

func (f *fakeStore) GetPending(_ context.Context, t string) (core.Pending, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.pending[t]
	if !ok {
		return core.Pending{}, core.ErrNotFound
	}
	return p, nil
}

func (f *fakeStore) ConfirmPending(_ context.Context, t, addr, manage string, now time.Time, maxNodes int) (core.Subscriber, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.pending[t]
	if !ok {
		return core.Subscriber{}, core.ErrNotFound
	}
	if maxNodes > 0 && len(p.NodeIDs) > maxNodes {
		return core.Subscriber{}, core.ErrLimit
	}
	delete(f.pending, t)
	f.nextID++
	s := core.Subscriber{ID: f.nextID, Recipient: p.Recipient, ManageToken: manage, VerifiedAt: now}
	s.Address = addr
	f.subs[s.ID] = s
	f.nodes[s.ID] = slices.Clone(p.NodeIDs)
	return s, nil
}

func (f *fakeStore) SubscriberByAddress(_ context.Context, ch core.Channel, addr string) (core.Subscriber, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.subs {
		if s.Channel == ch && s.Address == addr {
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
	return nil
}

func (f *fakeStore) NodeIDs(_ context.Context, id int64) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.nodes[id]), nil
}

type sent struct {
	ChatID string
	Text   string
}

// fakeAPI fakes the Bot API; updates are served once via getUpdates.
type fakeAPI struct {
	t       *testing.T
	mu      sync.Mutex
	updates []map[string]any
	sent    []sent
	offsets []int64
	srv     *httptest.Server
	fail    string // sendMessage error description
}

func newFakeAPI(t *testing.T) *fakeAPI {
	f := &fakeAPI{t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/bot"+tok+"/") {
		http.NotFound(w, r)
		return
	}
	method := strings.TrimPrefix(r.URL.Path, "/bot"+tok+"/")
	body, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(body, &req)
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch method {
	case "getMe":
		_, _ = io.WriteString(w, `{"ok":true,"result":{"username":"ff_alert_bot"}}`)
	case "getUpdates":
		off, _ := req["offset"].(float64)
		f.offsets = append(f.offsets, int64(off))
		var out []map[string]any
		for _, u := range f.updates {
			if int64(u["update_id"].(int)) >= int64(off) {
				out = append(out, u)
			}
		}
		if len(out) == 0 {
			time.Sleep(20 * time.Millisecond)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": out})
	case "sendMessage":
		if f.fail != "" {
			w.WriteHeader(403)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 403, "description": f.fail})
			return
		}
		lp, _ := req["link_preview_options"].(map[string]any)
		if lp["is_disabled"] != true {
			f.t.Error("link preview not disabled")
		}
		f.sent = append(f.sent, sent{ChatID: req["chat_id"].(string), Text: req["text"].(string)})
		_, _ = io.WriteString(w, `{"ok":true,"result":{}}`)
	}
}

func msg(id int, chat int64, typ, text string) map[string]any {
	return map[string]any{"update_id": id, "message": map[string]any{
		"text": text, "chat": map[string]any{"id": chat, "type": typ}}}
}

func (f *fakeAPI) sentCopy() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sent)
}

func newBot(t *testing.T, f *fakeAPI, st core.Store) *Bot {
	t.Helper()
	texts := core.Texts{Site: "FF", URLs: core.URLs{Base: "https://alert.example"}}
	b, err := New(context.Background(), Config{Token: tok, APIBase: f.srv.URL}, st, texts, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// runUntil runs the bot until n messages were sent (or fails), then stops it.
func runUntil(t *testing.T, b *Bot, f *fakeAPI, n int) []sent {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = b.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for len(f.sentCopy()) < n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // let unexpected extra replies show up
	cancel()
	<-done
	return f.sentCopy()
}

func TestBasics(t *testing.T) {
	f := newFakeAPI(t)
	b := newBot(t, f, newFakeStore())
	if got := b.DeepLink("abc_-"); got != "https://t.me/ff_alert_bot?start=abc_-" {
		t.Errorf("deeplink %q", got)
	}
	if _, err := b.ValidateAddress(context.Background(), "123"); !errors.Is(err, core.ErrInvalidAddress) {
		t.Errorf("validate: %v", err)
	}
	if b.Channel() != core.ChannelTelegram {
		t.Error("channel")
	}
	if err := b.Send(context.Background(), core.Recipient{Address: "42"}, core.Message{Text: "hi"}); err != nil {
		t.Fatal(err)
	}
	if s := f.sentCopy(); len(s) != 1 || s[0].ChatID != "42" || s[0].Text != "hi" {
		t.Errorf("sent %v", s)
	}
}

func TestConfirmFlow(t *testing.T) {
	f := newFakeAPI(t)
	st := newFakeStore()
	st.pending["goodtoken"] = core.Pending{Token: "goodtoken", Recipient: core.Recipient{Channel: core.ChannelTelegram}, NodeIDs: []string{"aa", "bb"}}
	st.pending["mailtoken"] = core.Pending{Token: "mailtoken", Recipient: core.Recipient{Channel: core.ChannelEmail, Address: "a@b.de"}}
	f.updates = []map[string]any{
		msg(1, 777, "private", "/start goodtoken"),
		msg(2, 777, "private", "/start goodtoken"), // already consumed
		msg(3, 777, "private", "/start mailtoken"), // wrong channel
		msg(4, 777, "private", "/start nope"),
	}
	out := runUntil(t, newBot(t, f, st), f, 4)
	if len(out) != 4 {
		t.Fatalf("got %d replies: %v", len(out), out)
	}
	if !strings.HasPrefix(out[0].Text, "Bestätigt.") || !strings.Contains(out[0].Text, "https://alert.example/manage/") || out[0].ChatID != "777" {
		t.Errorf("confirm reply %+v", out[0])
	}
	for _, o := range out[1:] {
		if !strings.Contains(o.Text, "ungültig oder abgelaufen") || !strings.Contains(o.Text, "https://alert.example") {
			t.Errorf("invalid reply %+v", o)
		}
	}
	if s, err := st.SubscriberByAddress(context.Background(), core.ChannelTelegram, "777"); err != nil || s.Address != "777" {
		t.Errorf("subscriber: %v %v", s, err)
	}
	if _, ok := st.pending["mailtoken"]; !ok {
		t.Error("email pending must stay untouched")
	}
	// offset advances past handled updates
	f.mu.Lock()
	last := f.offsets[len(f.offsets)-1]
	f.mu.Unlock()
	if last != 5 {
		t.Errorf("offset %d, want 5", last)
	}
}

func TestNonPrivateIgnored(t *testing.T) {
	f := newFakeAPI(t)
	st := newFakeStore()
	st.pending["t"] = core.Pending{Token: "t", Recipient: core.Recipient{Channel: core.ChannelTelegram}}
	f.updates = []map[string]any{msg(1, -100, "group", "/start t"), msg(2, -100, "supergroup", "/help")}
	if out := runUntil(t, newBot(t, f, st), f, 0); len(out) != 0 {
		t.Errorf("unexpected replies %v", out)
	}
	if _, ok := st.pending["t"]; !ok {
		t.Error("pending consumed from group chat")
	}
}

func TestStopListHelp(t *testing.T) {
	f := newFakeAPI(t)
	st := newFakeStore()
	st.subs[1] = core.Subscriber{ID: 1, Recipient: core.Recipient{Channel: core.ChannelTelegram, Address: "5"}, ManageToken: "mt"}
	st.nodes[1] = []string{"aa", "bb"}
	f.updates = []map[string]any{
		msg(1, 5, "private", "/list"),
		msg(2, 6, "private", "/list@ff_alert_bot"),
		msg(3, 6, "private", "/stop"),
		msg(4, 5, "private", "/stop"),
		msg(5, 5, "private", "/start"),
		msg(6, 5, "private", "hallo"),
	}
	out := runUntil(t, newBot(t, f, st), f, 6)
	if len(out) != 6 {
		t.Fatalf("got %d replies: %v", len(out), out)
	}
	if !strings.Contains(out[0].Text, "- aa") || !strings.Contains(out[0].Text, "- bb") || !strings.Contains(out[0].Text, "/manage/mt") {
		t.Errorf("list: %q", out[0].Text)
	}
	if !strings.Contains(out[1].Text, "keine Benachrichtigungen") || !strings.Contains(out[2].Text, "keine Benachrichtigungen") {
		t.Errorf("unsubscribed chat: %q / %q", out[1].Text, out[2].Text)
	}
	if !strings.Contains(out[3].Text, "keine Benachrichtigungen mehr") {
		t.Errorf("stop: %q", out[3].Text)
	}
	if len(st.subs) != 0 {
		t.Error("subscriber not deleted")
	}
	for _, o := range out[4:] {
		if !strings.Contains(o.Text, "https://alert.example") || !strings.Contains(o.Text, "/stop") {
			t.Errorf("help: %q", o.Text)
		}
	}
}

func TestErrorRedaction(t *testing.T) {
	f := newFakeAPI(t)
	b := newBot(t, f, newFakeStore())

	f.mu.Lock()
	f.fail = "Forbidden: bot was blocked by the user"
	f.mu.Unlock()
	err := b.Send(context.Background(), core.Recipient{Address: "42"}, core.Message{Text: "x"})
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("api error: %v", err)
	}
	if strings.Contains(err.Error(), tok) {
		t.Errorf("token leaked: %v", err)
	}

	// transport error: server gone
	f.srv.Close()
	err = b.Send(context.Background(), core.Recipient{Address: "42"}, core.Message{Text: "x"})
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), tok) || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), f.srv.URL) {
		t.Errorf("leak in %q", err)
	}
}

func TestNewErrorRedacted(t *testing.T) {
	f := newFakeAPI(t)
	f.srv.Close()
	_, err := New(context.Background(), Config{Token: tok, APIBase: f.srv.URL}, nil, core.Texts{}, nil)
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("err %v", err)
	}
}

func TestConfirmLimit(t *testing.T) {
	f := newFakeAPI(t)
	st := newFakeStore()
	st.pending["tok"] = core.Pending{Token: "tok", Recipient: core.Recipient{Channel: core.ChannelTelegram}, NodeIDs: []string{"aa", "bb", "cc"}}
	f.updates = []map[string]any{msg(1, 5, "private", "/start tok")}
	b := newBot(t, f, st)
	b.maxNodes = 2
	out := runUntil(t, b, f, 1)
	if len(out) != 1 || !strings.Contains(out[0].Text, "höchstens 2 Knoten") || !strings.Contains(out[0].Text, "Verwalten-Link") {
		t.Fatalf("reply %+v", out)
	}
	if _, ok := st.pending["tok"]; !ok {
		t.Error("pending must stay on ErrLimit")
	}
}
