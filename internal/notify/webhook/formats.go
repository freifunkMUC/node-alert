package webhook

import (
	"encoding/json"
	"mime"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/freifunkMUC/node-alert/internal/core"
)

const (
	discordMaxRunes = 1900 // Discord rejects content over 2000 characters
	ntfyMaxBody     = 4000 // bytes; ntfy turns longer bodies into attachments
	ntfyMaxTitle    = 120  // runes
)

var discordHosts = []string{"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"}

// isDiscordURL reports whether raw is a Discord webhook URL (exact host match).
func isDiscordURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	h := strings.ToLower(u.Hostname())
	for _, d := range discordHosts {
		if h == d {
			return strings.HasPrefix(u.Path, "/api/webhooks/")
		}
	}
	return false
}

// truncateRunes cuts s to at most n runes, marking the cut with an ellipsis.
func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

// discordBody renders m for Discord. Mentions are disabled and embeds
// suppressed (flag 4); hostnames are already cleaned of URL-like text by core.
func discordBody(m core.Message) ([]byte, error) {
	content := m.Subject + "\n\n" + m.Text
	if utf8.RuneCountInString(content) > discordMaxRunes && m.ActionURL != "" {
		// keep the action link, which sits at the end of the text
		tail := "\n\n" + m.ActionURL
		content = truncateRunes(content, discordMaxRunes-utf8.RuneCountInString(tail)) + tail
	}
	return json.Marshal(map[string]any{
		"content":          truncateRunes(content, discordMaxRunes),
		"allowed_mentions": map[string]any{"parse": []string{}},
		"flags":            4,
	})
}

// ntfyBody is the plain-text message, cut to ntfyMaxBody bytes on a rune boundary.
func ntfyBody(m core.Message) []byte {
	t := m.Text
	if len(t) > ntfyMaxBody {
		t = t[:ntfyMaxBody]
		for !utf8.ValidString(t) {
			t = t[:len(t)-1]
		}
	}
	return []byte(t)
}

var ntfyTags = map[core.EventKind]string{
	core.EventOffline: "warning",
	core.EventOnline:  "white_check_mark",
	core.EventUpdate:  "arrow_up",
	core.EventVerify:  "bell",
	core.EventTest:    "bell",
}

func ntfyHeaders(h map[string]string, m core.Message) {
	h["Content-Type"] = "text/plain; charset=utf-8"
	if t := headerSafe(m.Subject); t != "" {
		t = truncateRunes(t, ntfyMaxTitle)
		// ntfy decodes RFC 2047 for non-ASCII titles
		h["Title"] = mime.QEncoding.Encode("utf-8", t)
	}
	if tag := ntfyTags[m.Kind]; tag != "" {
		h["Tags"] = tag
	}
	if strings.HasPrefix(m.ActionURL, "https://") || strings.HasPrefix(m.ActionURL, "http://") {
		if u := headerSafe(m.ActionURL); u == m.ActionURL && !strings.ContainsAny(u, " ,;") {
			h["Click"] = u
		}
	}
}

// headerSafe replaces control characters, then trims and collapses whitespace.
func headerSafe(s string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)), " ")
}
