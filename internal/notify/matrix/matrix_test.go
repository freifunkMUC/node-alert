package matrix

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/freifunkMUC/node-alert/internal/core"
)

const secretToken = "syt_supersecret"

type rec struct {
	Method, Path, Auth, Body string
}

type fake struct {
	mu     sync.Mutex
	reqs   []rec
	status map[string]int // path suffix -> status override
}

func (f *fake) last() rec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reqs[len(f.reqs)-1]
}

func newFake(t *testing.T) (*fake, *httptest.Server) {
	t.Helper()
	f := &fake{status: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.reqs = append(f.reqs, rec{r.Method, r.URL.EscapedPath(), r.Header.Get("Authorization"), string(b)})
		f.mu.Unlock()
		for suf, code := range f.status {
			if strings.HasSuffix(r.URL.Path, suf) {
				w.WriteHeader(code)
				_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN","error":"boom ` + secretToken + `"}`))
				return
			}
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/whoami"):
			_, _ = w.Write([]byte(`{"user_id":"@Bot:example.org"}`))
		case strings.HasSuffix(r.URL.Path, "/createRoom"):
			_, _ = w.Write([]byte(`{"room_id":"!abc:example.org"}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func newSender(t *testing.T) (*Sender, *fake, *httptest.Server) {
	t.Helper()
	f, srv := newFake(t)
	s, err := New(context.Background(), Config{Homeserver: srv.URL + "/", Token: secretToken}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return s, f, srv
}

func TestWhoami(t *testing.T) {
	s, f, _ := newSender(t)
	if s.self != "@bot:example.org" {
		t.Fatalf("self = %q", s.self)
	}
	r := f.last()
	if r.Method != "GET" || r.Path != "/_matrix/client/v3/account/whoami" || r.Auth != "Bearer "+secretToken {
		t.Fatalf("bad request %+v", r)
	}
	if s.Channel() != core.ChannelMatrix {
		t.Fatal("channel")
	}
}

func TestNewErrorRedacted(t *testing.T) {
	f, srv := newFake(t)
	f.status["/whoami"] = 401
	_, err := New(context.Background(), Config{Homeserver: srv.URL, Token: secretToken}, nil)
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), secretToken) || strings.Contains(err.Error(), srv.URL) {
		t.Fatalf("leak: %v", err)
	}
	srv.Close()
	_, err = New(context.Background(), Config{Homeserver: srv.URL, Token: secretToken}, nil)
	if err == nil || strings.Contains(err.Error(), srv.URL) || strings.Contains(err.Error(), "127.0.0.1:") && strings.Contains(err.Error(), "http://") {
		t.Fatalf("transport error leaks url: %v", err)
	}
}

func TestValidateAddress(t *testing.T) {
	s, _, _ := newSender(t)
	good := map[string]string{
		"@alice:example.org":       "@alice:example.org",
		"  @Alice:Example.ORG ":    "@alice:example.org",
		"@a.b_c=d/e+f-g:host:8448": "@a.b_c=d/e+f-g:host:8448",
		"@u:1.2.3.4":               "@u:1.2.3.4",
		"@u:[2001:db8::1]:443":     "@u:[2001:db8::1]:443",
		"@u:[::1]":                 "@u:[::1]",
		"@u:sub-1.example.org":     "@u:sub-1.example.org",
	}
	for in, want := range good {
		got, err := s.ValidateAddress(context.Background(), in)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", "alice:example.org", "@alice", "@:example.org", "@alice:", "@al ice:example.org",
		"@al:ice:example.org", "@ali~ce:example.org", "@alice:exa mple.org", "@alice:-bad.org",
		"@alice:example..org", "@alice:host:0", "@alice:host:99999", "@alice:host:port",
		"@alice:[nothex]", "@alice:[::1", "@alice:[1.2.3.4]", "@alice:1.2.3.999:80x",
		"@bot:example.org", "@BOT:example.org",
		"@" + strings.Repeat("a", 250) + ":example.org",
	}
	for _, in := range bad {
		_, err := s.ValidateAddress(context.Background(), in)
		if !errors.Is(err, core.ErrInvalidAddress) {
			t.Errorf("%q: want ErrInvalidAddress, got %v", in, err)
		}
	}
}

func TestPrepareSendForget(t *testing.T) {
	s, f, _ := newSender(t)
	ctx := context.Background()
	r := core.Recipient{Channel: core.ChannelMatrix, Address: "@alice:example.org"}
	if err := s.Prepare(ctx, &r); err != nil {
		t.Fatal(err)
	}
	if r.RoomID != "!abc:example.org" {
		t.Fatalf("room %q", r.RoomID)
	}
	q := f.last()
	if q.Method != "POST" || q.Path != "/_matrix/client/v3/createRoom" || q.Auth != "Bearer "+secretToken {
		t.Fatalf("createRoom %+v", q)
	}
	var cr struct {
		Preset   string   `json:"preset"`
		IsDirect bool     `json:"is_direct"`
		Invite   []string `json:"invite"`
	}
	if err := json.Unmarshal([]byte(q.Body), &cr); err != nil {
		t.Fatal(err)
	}
	if cr.Preset != "trusted_private_chat" || !cr.IsDirect || len(cr.Invite) != 1 || cr.Invite[0] != r.Address {
		t.Fatalf("body %+v", cr)
	}
	n := len(f.reqs)
	if err := s.Prepare(ctx, &r); err != nil || len(f.reqs) != n {
		t.Fatal("Prepare with room must be a no-op")
	}

	if err := s.Send(ctx, r, core.Message{Text: "hallo"}); err != nil {
		t.Fatal(err)
	}
	q = f.last()
	if q.Method != "PUT" || !strings.HasPrefix(q.Path, "/_matrix/client/v3/rooms/%21abc:example.org/send/m.room.message/") &&
		!strings.HasPrefix(q.Path, "/_matrix/client/v3/rooms/%21abc%3Aexample.org/send/m.room.message/") {
		t.Fatalf("send path %q", q.Path)
	}
	txn1 := q.Path[strings.LastIndex(q.Path, "/")+1:]
	var sb map[string]string
	_ = json.Unmarshal([]byte(q.Body), &sb)
	if sb["msgtype"] != "m.notice" || sb["body"] != "hallo" {
		t.Fatalf("send body %v", sb)
	}
	_ = s.Send(ctx, r, core.Message{Text: "x"})
	if txn2 := f.last().Path[strings.LastIndex(f.last().Path, "/")+1:]; txn1 == txn2 {
		t.Fatal("txn id reused")
	}
	if err := s.Send(ctx, core.Recipient{}, core.Message{}); err == nil {
		t.Fatal("empty room must fail")
	}

	f.reqs = nil
	if err := s.Forget(ctx, r); err != nil {
		t.Fatal(err)
	}
	if len(f.reqs) != 2 || !strings.HasSuffix(f.reqs[0].Path, "/leave") || !strings.HasSuffix(f.reqs[1].Path, "/forget") {
		t.Fatalf("forget reqs %+v", f.reqs)
	}
	f.reqs = nil
	if err := s.Forget(ctx, core.Recipient{}); err != nil || len(f.reqs) != 0 {
		t.Fatal("empty room must be no-op")
	}
}

func TestForgetStatuses(t *testing.T) {
	s, f, _ := newSender(t)
	ctx := context.Background()
	r := core.Recipient{RoomID: "!abc:example.org"}
	f.status["/forget"] = 404
	if err := s.Forget(ctx, r); err != nil {
		t.Fatalf("404 on forget: %v", err)
	}
	f.status["/forget"] = 403
	f.status["/leave"] = 403
	if err := s.Forget(ctx, r); err != nil {
		t.Fatalf("403: %v", err)
	}
	f.status["/forget"] = 500
	if err := s.Forget(ctx, r); err == nil {
		t.Fatal("500 on forget must fail")
	}
	delete(f.status, "/forget")
	f.status["/leave"] = 500
	if err := s.Forget(ctx, r); err == nil {
		t.Fatal("500 on leave must fail")
	}
}

func TestErrorRedaction(t *testing.T) {
	s, f, srv := newSender(t)
	ctx := context.Background()
	f.status["/createRoom"] = 500
	f.status["/forget"] = 500
	r := core.Recipient{Address: "@alice:example.org", RoomID: "!room:example.org"}
	f.status["/send"] = 500
	errs := []error{s.Prepare(ctx, &core.Recipient{Address: r.Address}), s.Forget(ctx, r)}
	f.status["m.room.message"] = 500
	for suf := range f.status {
		if strings.Contains(suf, "m.room") {
			delete(f.status, suf)
		}
	}
	srvClosed := srv.URL
	srv.Close()
	errs = append(errs, s.Send(ctx, r, core.Message{Text: "t"}), s.Prepare(ctx, &core.Recipient{Address: r.Address}))
	for i, err := range errs {
		if err == nil {
			t.Fatalf("%d: want error", i)
		}
		msg := err.Error()
		for _, bad := range []string{secretToken, srvClosed, "alice", "room:example"} {
			if strings.Contains(msg, bad) {
				t.Errorf("%d: error leaks %q: %v", i, bad, err)
			}
		}
	}
}
