package core

import (
	"fmt"
	"strings"
	"time"
	"unicode"
)

// URLs builds the public links of the service.
type URLs struct {
	Base         string // public base URL without trailing slash
	NodeTemplate string // optional map link, "{id}" is replaced by the node id
}

func (u URLs) Confirm(token string) string     { return u.Base + "/confirm/" + token }
func (u URLs) Manage(token string) string      { return u.Base + "/manage/" + token }
func (u URLs) Unsubscribe(token string) string { return u.Base + "/unsubscribe/" + token }

// Node returns the map link for a node, or "" without a template.
func (u URLs) Node(id string) string {
	if u.NodeTemplate == "" {
		return ""
	}
	return strings.ReplaceAll(u.NodeTemplate, "{id}", id)
}

// Texts renders all user-facing messages (German).
type Texts struct {
	Site string         // e.g. "Freifunk München"
	Loc  *time.Location // time zone for timestamps
	URLs URLs
	// VerifyTTL is how long confirm links are valid (default 24h).
	VerifyTTL time.Duration
	// HelpURL optionally points to update instructions (firmware notices).
	HelpURL string
}

func (t Texts) ts(x time.Time) string {
	loc := t.Loc
	if loc == nil {
		loc = time.UTC
	}
	return x.In(loc).Format("02.01.2006 15:04")
}

func label(n Node) string {
	h := CleanHostname(n.Hostname)
	if h == "" || h == n.ID {
		return n.ID
	}
	return fmt.Sprintf("%s (%s)", h, n.ID)
}

// CleanHostname makes an operator-chosen hostname safe to put into messages:
// no control or format characters, no URL-like text, at most 64 characters.
func CleanHostname(h string) string {
	var b strings.Builder
	for _, r := range h {
		switch {
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == '\u2028', r == '\u2029':
			b.WriteRune(' ')
		case r == '/' || r == ':' || r == '@':
			b.WriteRune('-')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if rs := []rune(out); len(rs) > 64 {
		out = string(rs[:63]) + "…"
	}
	return out
}

func (t Texts) footer(manageToken string) string {
	return "\n\n--\nKnoten und Benachrichtigungen verwalten: " + t.URLs.Manage(manageToken) +
		"\nAlle Benachrichtigungen abbestellen: " + t.URLs.Unsubscribe(manageToken)
}

func (t Texts) nodeLink(n Node) string {
	if l := t.URLs.Node(n.ID); l != "" {
		return "\nKarte: " + l
	}
	return ""
}

// Verify is sent to confirm a new subscription.
func (t Texts) Verify(confirmToken string, nodes []Node) Message {
	var b strings.Builder
	fmt.Fprintf(&b, "Jemand möchte an diese Adresse Benachrichtigungen von %s senden lassen, wenn folgende Knoten offline gehen:\n", t.Site)
	for _, n := range nodes {
		b.WriteString("- " + label(n) + "\n")
	}
	ttl := t.VerifyTTL
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	fmt.Fprintf(&b, "\nZum Bestätigen diesen Link öffnen (%s gültig):\n%s", fmtDuration(ttl), t.URLs.Confirm(confirmToken))
	b.WriteString("\n\nWarst du das nicht, ignoriere diese Nachricht; es wird nichts gespeichert.")
	return Message{
		Kind:      EventVerify,
		Subject:   t.Site + ": Knoten-Benachrichtigung bestätigen",
		Text:      b.String(),
		ActionURL: t.URLs.Confirm(confirmToken),
	}
}

// Offline reports a node that stopped reporting at since.
func (t Texts) Offline(n Node, since time.Time, manageToken string) Message {
	text := fmt.Sprintf("Knoten %s ist offline, zuletzt gesehen %s.%s%s",
		label(n), t.ts(since), t.nodeLink(n), t.footer(manageToken))
	return Message{
		Kind: EventOffline, Subject: t.Site + ": " + label(n) + " ist offline",
		Text: text, Node: &n, Since: since,
		ActionURL: t.URLs.Manage(manageToken), UnsubscribeURL: t.URLs.Unsubscribe(manageToken),
	}
}

// Online reports a node that is back after being offline since since.
func (t Texts) Online(n Node, since, now time.Time, manageToken string) Message {
	d := now.Sub(since).Round(time.Minute)
	text := fmt.Sprintf("Knoten %s ist wieder online (offline seit %s, Dauer %s).%s%s",
		label(n), t.ts(since), fmtDuration(d), t.nodeLink(n), t.footer(manageToken))
	return Message{
		Kind: EventOnline, Subject: t.Site + ": " + label(n) + " ist wieder online",
		Text: text, Node: &n, Since: since,
		ActionURL: t.URLs.Manage(manageToken), UnsubscribeURL: t.URLs.Unsubscribe(manageToken),
	}
}

// Update reports a newer firmware for a node. Nodes with the autoupdater
// switched on only get it when they stayed outdated long after the release.
func (t Texts) Update(n Node, u UpdateInfo, now time.Time, manageToken string) Message {
	var b strings.Builder
	fmt.Fprintf(&b, "Für Knoten %s ist eine neue Firmware verfügbar.\n\nAktuell: %s\nVerfügbar: %s (Zweig %s)\n\n",
		label(n), u.Current, u.Available, u.Branch)
	if n.Stats != nil && n.Stats.AutoupdaterEnabled {
		fmt.Fprintf(&b, "Der automatische Aktualisierer ist eingeschaltet, hat die Firmware aber %d Tage nach der Veröffentlichung nicht installiert.",
			int(now.Sub(u.Released).Hours()/24))
	} else {
		b.WriteString("Der automatische Aktualisierer ist auf diesem Knoten ausgeschaltet; die Firmware wird nicht von selbst installiert.")
	}
	if t.HelpURL != "" {
		b.WriteString("\nAnleitung zum Aktualisieren: " + t.HelpURL)
	}
	b.WriteString(t.nodeLink(n) + t.footer(manageToken))
	return Message{
		Kind: EventUpdate, Subject: t.Site + ": neue Firmware für " + label(n),
		Text: b.String(), Node: &n, Update: &u,
		ActionURL: t.URLs.Manage(manageToken), UnsubscribeURL: t.URLs.Unsubscribe(manageToken),
	}
}

// Test is sent on request from the manage page.
func (t Texts) Test(manageToken string) Message {
	return Message{
		Kind: EventTest, Subject: t.Site + ": Testnachricht",
		Text:      "Testnachricht: die Zustellung funktioniert." + t.footer(manageToken),
		ActionURL: t.URLs.Manage(manageToken), UnsubscribeURL: t.URLs.Unsubscribe(manageToken),
	}
}

// Recover re-sends the manage link on request from the recovery form.
func (t Texts) Recover(manageToken string, nodes []Node) Message {
	var b strings.Builder
	fmt.Fprintf(&b, "Für diese Adresse bestehen Benachrichtigungen von %s für folgende Knoten:\n", t.Site)
	for _, n := range nodes {
		b.WriteString("- " + label(n) + "\n")
	}
	b.WriteString("\nWarst du das nicht, ignoriere diese Nachricht; es wurde nichts geändert.")
	b.WriteString(t.footer(manageToken))
	return Message{
		Kind: EventTest, Subject: t.Site + ": Deine Knoten-Benachrichtigungen",
		Text:      b.String(),
		ActionURL: t.URLs.Manage(manageToken), UnsubscribeURL: t.URLs.Unsubscribe(manageToken),
	}
}

// Confirmed is the chat reply after a messenger-side confirmation.
func (t Texts) Confirmed(manageToken string) string {
	return "Bestätigt. Du wirst benachrichtigt, wenn deine Knoten offline gehen." + t.footer(manageToken)
}

func fmtDuration(d time.Duration) string {
	if d < time.Minute {
		return "unter einer Minute"
	}
	h, m := int(d.Hours()), int(d.Minutes())%60
	switch {
	case h >= 48:
		return fmt.Sprintf("%d Tage %d Std.", h/24, h%24)
	case h > 0:
		return fmt.Sprintf("%d Std. %d Min.", h, m)
	default:
		return fmt.Sprintf("%d Min.", m)
	}
}
