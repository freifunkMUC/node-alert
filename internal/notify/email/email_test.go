package email

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"

	gomail "github.com/wneessen/go-mail"

	"github.com/freifunkMUC/node-alert/internal/core"
)

func newSender(t *testing.T, cfg Config) *Sender {
	t.Helper()
	if cfg.From == "" {
		cfg.From = "Freifunk <alert@example.org>"
	}
	if cfg.TLS == "" {
		cfg.TLS = "none"
	}
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	s, err := New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestValidateAddress(t *testing.T) {
	s := newSender(t, Config{})
	long := strings.Repeat("a", 250) + "@example.org"
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"user@Example.ORG", "user@example.org", true},
		{"  a.b+c@mail.example.org ", "a.b+c@mail.example.org", true},
		{"Max <max@example.org>", "", false},
		{`"quoted"@example.org`, "", false},
		{"user@[192.0.2.1]", "", false},
		{"user@localhost", "", false},
		{"", "", false},
		{"no-at", "", false},
		{long, "", false},
	}
	for _, tt := range tests {
		got, err := s.ValidateAddress(context.Background(), tt.in)
		if tt.ok {
			if err != nil || got != tt.want {
				t.Errorf("%q: got %q, %v", tt.in, got, err)
			}
			continue
		}
		if !errors.Is(err, core.ErrInvalidAddress) {
			t.Errorf("%q: want ErrInvalidAddress, got %v", tt.in, err)
		}
	}
}

func TestNewErrors(t *testing.T) {
	for _, c := range []Config{{Host: "", TLS: "none", From: "a@b.de"}, {Host: "h", TLS: "x", From: "a@b.de"}, {Host: "h", TLS: "none", From: "bad"}} {
		if _, err := New(c, nil); err == nil {
			t.Errorf("%+v: want error", c)
		}
	}
}

func TestBuildMessage(t *testing.T) {
	s := newSender(t, Config{})
	m := core.Message{Subject: "Knoten ö offline", Text: "Hallo Wörld\nzweite Zeile", UnsubscribeURL: "https://x.example/unsubscribe/tok"}
	msg, err := s.buildMessage(core.Recipient{Address: "u@example.org"}, m, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := msg.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"To: <u@example.org>", "From: \"Freifunk\" <alert@example.org>", "Date: ", "Message-ID: <",
		"@example.org>", "Auto-Submitted: auto-generated", "X-Auto-Response-Suppress: All",
		"List-Unsubscribe: <https://x.example/unsubscribe/tok>", "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
		"text/plain; charset=UTF-8",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "multipart") {
		t.Error("want single part")
	}

	m.UnsubscribeURL = ""
	msg, _ = s.buildMessage(core.Recipient{Address: "u@example.org"}, m, time.Now())
	buf.Reset()
	_, _ = msg.WriteTo(&buf)
	if strings.Contains(buf.String(), "List-Unsubscribe") {
		t.Error("unexpected List-Unsubscribe")
	}
}

// fakeSMTP accepts one session and returns the DATA payload.
func fakeSMTP(t *testing.T) (port int, data <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ch := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		r := textproto.NewReader(bufio.NewReader(c))
		w := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
		w("220 fake ESMTP")
		for {
			line, err := r.ReadLine()
			if err != nil {
				return
			}
			switch cmd := strings.ToUpper(line); {
			case strings.HasPrefix(cmd, "EHLO"):
				w("250-fake")
				w("250 8BITMIME")
			case strings.HasPrefix(cmd, "DATA"):
				w("354 go")
				b, _ := r.ReadDotBytes()
				ch <- string(b)
				w("250 queued")
			case strings.HasPrefix(cmd, "QUIT"):
				w("221 bye")
				return
			default:
				w("250 ok")
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, ch
}

func TestSendFakeSMTP(t *testing.T) {
	port, data := fakeSMTP(t)
	s := newSender(t, Config{Port: port})
	err := s.Send(context.Background(), core.Recipient{Channel: core.ChannelEmail, Address: "u@example.org"},
		core.Message{Subject: "Test", Text: "Body text"})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-data:
		if !strings.Contains(got, "Subject: Test") || !strings.Contains(got, "Body text") {
			t.Errorf("unexpected data:\n%s", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no data")
	}
}

func TestSendRefused(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	s := newSender(t, Config{Port: port})
	err := s.Send(context.Background(), core.Recipient{Address: "u@example.org"}, core.Message{Subject: "x", Text: "y"})
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), "example.org") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("error leaks recipient or host: %v", err)
	}
	if !strings.HasPrefix(err.Error(), "email: send failed (") {
		t.Errorf("error %q", err)
	}
}

func TestClassify(t *testing.T) {
	rcpt := &gomail.SendError{Reason: gomail.ErrSMTPRcptTo}
	if got := classify(fmt.Errorf("x: %w", rcpt)); got != "rcpt" {
		t.Errorf("rcpt: %q", got)
	}
	if got := classify(context.DeadlineExceeded); got != "timeout" {
		t.Errorf("timeout: %q", got)
	}
	if got := classify(errors.New("smtp auth failed for u@example.org")); got != "auth" {
		t.Errorf("auth: %q", got)
	}
}
