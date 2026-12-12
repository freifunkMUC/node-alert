package webhook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/freifunkMUC/node-alert/internal/core"
)

func TestIsDiscordURL(t *testing.T) {
	cases := map[string]bool{
		"https://discord.com/api/webhooks/1/abc":                true,
		"https://discordapp.com/api/webhooks/1/abc":             true,
		"https://ptb.discord.com/api/webhooks/1/abc":            true,
		"https://canary.discord.com/api/webhooks/1/abc":         true,
		"https://DISCORD.com/api/webhooks/1/abc?wait=1":         true,
		"https://discord.com/api/v10/webhooks/1/abc":            false,
		"https://discord.com/other":                             false,
		"https://evil.discord.com.example.org/api/webhooks/1/a": false,
		"https://notdiscord.com/api/webhooks/1/a":               false,
		"https://example.org/api/webhooks/1/a":                  false,
		"https://discord.com@example.org/api/webhooks/1/a":      false,
		"http://discord.com/api/webhooks/1/a":                   false,
		"https://cdn.discord.com/api/webhooks/1/a":              false,
	}
	for in, want := range cases {
		if got := isDiscordURL(in); got != want {
			t.Errorf("isDiscordURL(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestDiscordBody(t *testing.T) {
	m := core.Message{Subject: "Site: x ist offline", Text: "Knoten @everyone ä\nKarte: https://m.example/n"}
	b, err := discordBody(m)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Content         string `json:"content"`
		AllowedMentions struct {
			Parse []string `json:"parse"`
		} `json:"allowed_mentions"`
		Flags int `json:"flags"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Content != m.Subject+"\n\n"+m.Text || got.Flags != 4 {
		t.Errorf("unexpected body %s", b)
	}
	if !strings.Contains(string(b), `"parse":[]`) {
		t.Errorf("allowed_mentions.parse must be an empty array: %s", b)
	}
	if strings.Contains(string(b), `"event"`) {
		t.Error("generic payload leaked into Discord body")
	}
}

func TestDiscordBodyTruncates(t *testing.T) {
	b, err := discordBody(core.Message{Subject: "s", Text: strings.Repeat("ü", 5000)})
	if err != nil {
		t.Fatal(err)
	}
	var got struct{ Content string }
	_ = json.Unmarshal(b, &got)
	if n := utf8.RuneCountInString(got.Content); n != discordMaxRunes || !strings.HasSuffix(got.Content, "…") || !utf8.ValidString(got.Content) {
		t.Errorf("content runes = %d, want %d with ellipsis", n, discordMaxRunes)
	}
}

func TestDiscordBodyKeepsLink(t *testing.T) {
	link := "https://x.example/confirm/tok"
	b, _ := discordBody(core.Message{Subject: "s", Text: strings.Repeat("x", 5000) + "\n" + link, ActionURL: link})
	var got struct{ Content string }
	_ = json.Unmarshal(b, &got)
	if n := utf8.RuneCountInString(got.Content); n > discordMaxRunes || !strings.HasSuffix(got.Content, "\n\n"+link) {
		t.Errorf("runes %d, tail %q", n, got.Content[len(got.Content)-40:])
	}
}

func TestNtfyBodyTruncates(t *testing.T) {
	b := ntfyBody(core.Message{Text: strings.Repeat("ü", 3000)})
	if len(b) > ntfyMaxBody || !utf8.Valid(b) {
		t.Errorf("len %d valid %v", len(b), utf8.Valid(b))
	}
	if got := string(ntfyBody(core.Message{Text: "kurz"})); got != "kurz" {
		t.Errorf("got %q", got)
	}
}

func TestNtfyHeaders(t *testing.T) {
	h := map[string]string{}
	ntfyHeaders(h, core.Message{Kind: core.EventOffline, Subject: "Freifunk München: a\r\nX-Evil: 1 ist offline", ActionURL: "https://x.example/manage/t"})
	if h["Tags"] != "warning" || h["Click"] != "https://x.example/manage/t" {
		t.Errorf("headers %v", h)
	}
	if !strings.HasPrefix(h["Title"], "=?utf-8?") || strings.ContainsAny(h["Title"], "\r\n") {
		t.Errorf("Title %q", h["Title"])
	}
	h = map[string]string{}
	ntfyHeaders(h, core.Message{Kind: core.EventOnline, Subject: "plain ascii", ActionURL: "javascript:alert(1)"})
	if h["Title"] != "plain ascii" || h["Tags"] != "white_check_mark" || h["Click"] != "" {
		t.Errorf("headers %v", h)
	}
	h = map[string]string{}
	ntfyHeaders(h, core.Message{Kind: core.EventUpdate})
	if h["Tags"] != "arrow_up" || h["Title"] != "" {
		t.Errorf("headers %v", h)
	}
}

func TestNtfyValidateAddress(t *testing.T) {
	ctx := context.Background()
	s := NewNtfy(Config{}, quiet)
	good := map[string]string{
		"https://8.8.8.8/abc_DEF-1":                  "https://8.8.8.8/abc_DEF-1",
		" HTTPS://8.8.8.8:443/topic ":                "https://8.8.8.8:443/topic",
		"https://8.8.8.8/" + strings.Repeat("a", 64): "https://8.8.8.8/" + strings.Repeat("a", 64),
	}
	for in, want := range good {
		if got, err := s.ValidateAddress(ctx, in); err != nil || got != want {
			t.Errorf("%q: got %q, %v", in, got, err)
		}
	}
	bad := []string{
		"", "https://8.8.8.8", "https://8.8.8.8/", "https://8.8.8.8/a/b", "https://8.8.8.8/a/", "https://8.8.8.8/a?x=1",
		"https://8.8.8.8/a?", "https://8.8.8.8/a#f", "https://u:p@8.8.8.8/a", "http://8.8.8.8/a", "https://8.8.8.8/a%2Fb",
		"https://8.8.8.8/ä", "https://8.8.8.8/a.b", "https://8.8.8.8/" + strings.Repeat("a", 65), "https://8.8.8.8:8443/a",
		"https://127.0.0.1/a", "https://10.0.0.1/a", "ftp://8.8.8.8/a", "https://8.8.8.8/sub/..",
	}
	for _, in := range bad {
		if _, err := s.ValidateAddress(ctx, in); err == nil || !strings.Contains(err.Error(), "invalid address") {
			t.Errorf("%q: want invalid address, got %v", in, err)
		}
	}
	if s.Channel() != core.ChannelNtfy || New(Config{}, quiet).Channel() != core.ChannelWebhook {
		t.Error("wrong channel")
	}
}

func TestNtfySend(t *testing.T) {
	var gotBody, gotTitle, gotTags, gotClick, gotCT, gotSig string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody, gotTitle, gotTags, gotClick = string(b), r.Header.Get("Title"), r.Header.Get("Tags"), r.Header.Get("Click")
		gotCT, gotSig = r.Header.Get("Content-Type"), r.Header.Get("X-Node-Alert-Signature")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	s := NewNtfy(Config{AllowPrivate: true}, quiet)
	m := core.Message{Kind: core.EventOffline, Subject: "S: x offline", Text: "Text", ActionURL: "https://m.example/manage/t"}
	if err := s.Send(context.Background(), core.Recipient{Channel: core.ChannelNtfy, Address: srv.URL + "/topic"}, m); err != nil {
		t.Fatal(err)
	}
	if gotBody != "Text" || gotTitle != "S: x offline" || gotTags != "warning" || gotClick != m.ActionURL ||
		!strings.HasPrefix(gotCT, "text/plain") || gotSig != "" {
		t.Errorf("body %q title %q tags %q click %q ct %q sig %q", gotBody, gotTitle, gotTags, gotClick, gotCT, gotSig)
	}
}
