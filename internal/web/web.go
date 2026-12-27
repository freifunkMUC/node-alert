// Package web serves the subscription UI of node-alert.
package web

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/*.css static/favicon.ico
var staticFS embed.FS

const (
	maxBody       = 64 << 10
	maxResults    = 50
	sendTimeout   = 20 * time.Second
	ipLimit       = 10
	ipWindow      = time.Hour
	pendingLimit  = 3
	pendingWindow = 24 * time.Hour
	testInterval  = time.Minute
	// recoverInterval is the minimum gap between recovery messages to one address.
	recoverInterval    = time.Hour
	recoverMaxInFlight = 16
	searchLimit        = 30
	searchWindow       = time.Minute
	maxLimitKeys       = 10000
)

// Config holds the settings of the web UI.
type Config struct {
	SiteName, PrivacyURL, ImprintURL string
	MaxNodes                         int
	VerifyTTL, OfflineAfter          time.Duration
	TrustProxy                       bool
	MultiSource                      bool   // several communities: show them, offer the selector
	Logo                             []byte // optional, shown in the navbar and served at /logo
	LogoType                         string
	Favicon                          []byte // optional, replaces the built-in /favicon.ico
	FaviconType                      string
	// Updates enables the firmware update opt-in (nil: feature off, options hidden).
	Updates core.UpdateChecker
}

type server struct {
	cfg        Config
	st         core.Store
	senders    map[core.Channel]core.Sender
	snaps      core.SnapshotProvider
	texts      core.Texts
	log        *slog.Logger
	pages      map[string]*template.Template
	now        func() time.Time
	ips        *limiter
	recoverIPs *limiter
	searchs    *limiter
	authFails  *limiter
	scrapes    *limiter
	idxMu      sync.Mutex
	idxSnap    *core.Snapshot
	linkSnap   *core.Snapshot
	links      map[string][]core.Link
	idx        map[string]core.Node
	testMu     sync.Mutex
	tested     map[int64]time.Time
	// recovered limits recovery messages per address; keys are HMACs, never addresses.
	recovered  *limiter
	recoverKey []byte
	// bg tracks detached recovery sends so tests can wait for them.
	bg sync.WaitGroup
	// recoverSlots caps concurrent recovery sends; requests beyond it are dropped.
	recoverSlots chan struct{}
}

// New returns the HTTP handler of the web UI.
func New(cfg Config, st core.Store, senders map[core.Channel]core.Sender, snaps core.SnapshotProvider, texts core.Texts, log *slog.Logger) http.Handler {
	return newServer(cfg, st, senders, snaps, texts, log).handler()
}

func newServer(cfg Config, st core.Store, senders map[core.Channel]core.Sender, snaps core.SnapshotProvider, texts core.Texts, log *slog.Logger) *server {
	if log == nil {
		log = slog.Default()
	}
	s := &server{cfg: cfg, st: st, senders: senders, snaps: snaps, texts: texts, log: log,
		pages: map[string]*template.Template{}, now: time.Now, ips: newLimiter(ipLimit, ipWindow), searchs: newLimiter(searchLimit, searchWindow),
		recoverIPs: newLimiter(ipLimit, ipWindow),
		authFails:  newLimiter(authFailLimit, authFailWindow), scrapes: newLimiter(scrapeLimit, scrapeWindow),
		tested: map[int64]time.Time{}, recovered: newLimiter(1, recoverInterval), recoverKey: make([]byte, 32),
		recoverSlots: make(chan struct{}, recoverMaxInFlight)}
	if _, err := rand.Read(s.recoverKey); err != nil {
		panic(err)
	}
	for _, p := range []string{"message", "index", "recover", "telegram", "confirm", "unsubscribe", "manage", "scrape"} {
		s.pages[p] = template.Must(template.ParseFS(templateFS, "templates/base.html", "templates/"+p+".html"))
	}
	return s
}

func (s *server) handler() http.Handler {
	snaps := s.snaps
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.index)
	mux.HandleFunc("GET /search", s.search)
	mux.HandleFunc("POST /subscribe", s.subscribe)
	mux.HandleFunc("GET /recover", s.recoverPage)
	mux.HandleFunc("POST /recover", s.recoverPost)
	mux.HandleFunc("GET /confirm/{token}", s.confirmPage)
	mux.HandleFunc("POST /confirm/{token}", s.confirm)
	mux.HandleFunc("GET /manage/{token}", s.manage)
	mux.HandleFunc("POST /manage/{token}/remove", s.manageRemove)
	mux.HandleFunc("POST /manage/{token}/add", s.manageAdd)
	mux.HandleFunc("POST /manage/{token}/updates", s.manageUpdates)
	mux.HandleFunc("POST /manage/{token}/test", s.manageTest)
	mux.HandleFunc("POST /manage/{token}/rotate", s.manageRotate)
	mux.HandleFunc("POST /manage/{token}/delete", s.manageDelete)
	mux.HandleFunc("POST /manage/{token}/scrape", s.manageScrape)
	mux.HandleFunc("POST /manage/{token}/scrape/delete", s.manageScrapeDelete)
	mux.HandleFunc("GET /metrics", s.metrics)
	mux.HandleFunc("GET /unsubscribe/{token}", s.unsubscribePage)
	mux.HandleFunc("POST /unsubscribe/{token}", s.unsubscribe)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { plain(w, 200, "ok") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if snaps.Latest() == nil {
			plain(w, 503, "no snapshot")
			return
		}
		plain(w, 200, "ok")
	})
	mux.HandleFunc("GET /logo", func(w http.ResponseWriter, r *http.Request) {
		if len(s.cfg.Logo) == 0 {
			s.msg(w, r, 404, "Nicht gefunden", "Diese Seite gibt es nicht.")
			return
		}
		w.Header().Set("Content-Type", s.cfg.LogoType)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(s.cfg.Logo)
	})
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, _ *http.Request) {
		b, typ := s.cfg.Favicon, s.cfg.FaviconType
		if len(b) == 0 {
			b, _ = staticFS.ReadFile("static/favicon.ico")
			typ = "image/x-icon"
		}
		w.Header().Set("Content-Type", typ)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("GET /static/{name}", func(w http.ResponseWriter, r *http.Request) {
		b, err := staticFS.ReadFile("static/" + r.PathValue("name"))
		if err != nil || !strings.HasSuffix(r.PathValue("name"), ".css") {
			s.msg(w, r, 404, "Nicht gefunden", "Diese Seite gibt es nicht.")
			return
		}
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.msg(w, r, 404, "Nicht gefunden", "Diese Seite gibt es nicht.")
	})
	return s.middleware(mux)
}

func plain(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(body))
}

// --- middleware ---

func (s *server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		p := r.URL.Path
		if strings.HasPrefix(p, "/confirm/") || strings.HasPrefix(p, "/manage/") || strings.HasPrefix(p, "/unsubscribe/") {
			h.Set("Cache-Control", "no-store")
			h.Set("X-Robots-Tag", "noindex")
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		defer func() {
			if v := recover(); v != nil {
				s.log.Error("panic in handler", "panic", fmt.Sprint(v))
				s.msg(w, r, 500, "Fehler", "Interner Fehler.")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// limitKey groups IPv6 clients by /64 (a single subscriber often owns the whole
// prefix) and IPv4 clients by address.
func limitKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}

func (s *server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		// A proxy may append its entry as a further header line.
		if xff := strings.Join(r.Header.Values("X-Forwarded-For"), ","); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := strings.TrimSpace(parts[len(parts)-1]); ip != "" {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// limiter is a sliding-window rate limiter with periodic cleanup.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string][]time.Time
	swept  time.Time
}

// sweep drops keys without recent hits.
func (l *limiter) sweep(now time.Time) {
	for k, ts := range l.hits {
		if len(l.recent(ts, now)) == 0 {
			delete(l.hits, k)
		}
	}
	l.swept = now
}

// evict drops the 10 % of keys with the oldest last activity, so a flood of
// new keys can never lock out others; the cost is amortised over many inserts.
func (l *limiter) evict() {
	type kv struct {
		k string
		t time.Time
	}
	all := make([]kv, 0, len(l.hits))
	for k, ts := range l.hits {
		var last time.Time
		if len(ts) > 0 {
			last = ts[len(ts)-1]
		}
		all = append(all, kv{k, last})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	for _, e := range all[:max(1, len(all)/10)] {
		delete(l.hits, e.k)
	}
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max: max, window: window, hits: map[string][]time.Time{}}
}

func (l *limiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.swept) > l.window/4 {
		l.sweep(now)
	}
	key = limitKey(key)
	if _, known := l.hits[key]; !known && len(l.hits) >= maxLimitKeys {
		l.sweep(now)
		if len(l.hits) >= maxLimitKeys {
			l.evict()
		}
	}
	ts := l.recent(l.hits[key], now)
	if len(ts) >= l.max {
		l.hits[key] = ts
		return false
	}
	l.hits[key] = append(ts, now)
	return true
}

// blocked reports whether key has reached the limit, without recording a hit.
func (l *limiter) blocked(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.recent(l.hits[limitKey(key)], now)) >= l.max
}

func (l *limiter) recent(ts []time.Time, now time.Time) []time.Time {
	i := 0
	for i < len(ts) && now.Sub(ts[i]) >= l.window {
		i++
	}
	return ts[i:]
}

// --- rendering ---

type msgData struct {
	Lines    []string
	Error    bool
	BackURL  string
	BackText string
}

func (s *server) render(w http.ResponseWriter, code int, page, title string, data any) {
	var buf bytes.Buffer
	v := map[string]any{"Site": s.siteName(), "Title": title, "PrivacyURL": s.cfg.PrivacyURL, "ImprintURL": s.cfg.ImprintURL, "Logo": len(s.cfg.Logo) > 0, "D": data}
	if err := s.pages[page].ExecuteTemplate(&buf, "base", v); err != nil {
		s.log.Error("render failed", "page", page, "err", err)
		plain(w, 500, "internal error")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

func (s *server) siteName() string {
	if s.cfg.SiteName == "" {
		return "Freifunk"
	}
	return s.cfg.SiteName
}

// msg renders a generic message page; codes >= 400 are shown as errors.
func (s *server) msg(w http.ResponseWriter, _ *http.Request, code int, title string, lines ...string) {
	s.render(w, code, "message", title, msgData{Lines: lines, Error: code >= 400, BackURL: "/", BackText: "Zur Startseite"})
}

func (s *server) msgBack(w http.ResponseWriter, code int, title, back, line string) {
	s.render(w, code, "message", title, msgData{Lines: []string{line}, Error: code >= 400, BackURL: back, BackText: "Zurück"})
}

func (s *server) notReady(w http.ResponseWriter, r *http.Request) {
	s.msg(w, r, 503, "Noch keine Daten", "Die Knotendaten sind noch nicht geladen. Bitte in einer Minute erneut versuchen.")
}

func (s *server) serverError(w http.ResponseWriter, r *http.Request, what string, err error) {
	s.log.Error(what, "err", err)
	s.msg(w, r, 500, "Fehler", "Interner Fehler. Bitte später erneut versuchen.")
}

// --- node helpers ---

func normID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.NewReplacer(":", "", "-", "").Replace(s)
}

// findNode resolves a node id or MAC through an index built once per snapshot.
func (s *server) findNode(snap *core.Snapshot, q string) (core.Node, bool) {
	s.idxMu.Lock()
	if s.idxSnap != snap {
		idx := make(map[string]core.Node, 2*len(snap.Nodes))
		for _, n := range snap.Nodes {
			if n.MAC != "" {
				idx[normID(n.MAC)] = n
			}
		}
		for id, n := range snap.Nodes {
			idx[id] = n // ids win over MACs
		}
		s.idxSnap, s.idx = snap, idx
	}
	idx := s.idx
	s.idxMu.Unlock()
	n, ok := idx[normID(q)]
	return n, ok
}

// findByName resolves a hostname: an exact match (case ignored) wins, otherwise
// a single partial match; hits is the number of candidates.
func findByName(snap *core.Snapshot, q string) (core.Node, int) {
	low := strings.ToLower(strings.TrimSpace(q))
	if len(low) < 3 {
		return core.Node{}, 0
	}
	var exact, part []core.Node
	for _, n := range snap.Nodes {
		h := strings.ToLower(n.Hostname)
		switch {
		case h == low:
			exact = append(exact, n)
		case strings.Contains(h, low):
			part = append(part, n)
		}
	}
	if len(exact) > 0 {
		if len(exact) == 1 {
			return exact[0], 1
		}
		return core.Node{}, len(exact)
	}
	if len(part) == 1 {
		return part[0], 1
	}
	return core.Node{}, len(part)
}

func (s *server) online(snap *core.Snapshot, n core.Node) bool {
	return snap.Timestamp.Sub(n.LastSeen) <= s.cfg.OfflineAfter
}

type nodeView struct {
	ID, Hostname  string
	Community     string // display name of the node's source; empty with a single source
	Online, Known bool
	Mesh          []nodeView // other nodes of the same mesh cloud
}

// meshViews returns views of id's mesh partners, skipping ids in skip.
func (s *server) meshViews(snap *core.Snapshot, id string, skip map[string]bool) []nodeView {
	var out []nodeView
	for _, p := range snap.MeshPartners(id, maxResults) {
		if !skip[p] {
			out = append(out, s.view(snap, p))
		}
	}
	return out
}

func (s *server) view(snap *core.Snapshot, id string) nodeView {
	if snap != nil {
		if n, ok := snap.Nodes[id]; ok {
			return nodeView{ID: id, Hostname: hostOrID(n), Community: s.community(snap, n), Online: s.online(snap, n), Known: true}
		}
	}
	return nodeView{ID: id, Hostname: id}
}

// community returns the display name of n's source in multi mode, else "".
func (s *server) community(snap *core.Snapshot, n core.Node) string {
	if !s.cfg.MultiSource || n.Source == "" {
		return ""
	}
	return snap.SourceLabel(n.Source)
}

type communityOpt struct {
	Key, Label string
	Selected   bool
}

// communities lists the sources that currently have nodes, sorted by display
// name; sel (if it is one of them) is marked selected and returned as valid.
func (s *server) communities(snap *core.Snapshot, sel string) ([]communityOpt, string) {
	if !s.cfg.MultiSource || snap == nil || !snap.Multi() {
		return nil, ""
	}
	// Sources of one community (federation) share one option.
	byGroup := map[string]*communityOpt{}
	labelKey := map[string]string{}
	valid := ""
	for k, si := range snap.Sources {
		if si.Nodes == 0 {
			continue
		}
		g := snap.Group(k)
		if g == sel {
			valid = g
		}
		if o := byGroup[g]; o == nil {
			byGroup[g] = &communityOpt{Key: g, Label: snap.SourceLabel(k), Selected: g == sel}
			labelKey[g] = k
		} else if k < labelKey[g] {
			o.Label, labelKey[g] = snap.SourceLabel(k), k
		}
	}
	opts := make([]communityOpt, 0, len(byGroup))
	for _, o := range byGroup {
		opts = append(opts, *o)
	}
	sort.Slice(opts, func(i, j int) bool {
		a, b := strings.ToLower(opts[i].Label), strings.ToLower(opts[j].Label)
		if a != b {
			return a < b
		}
		return opts[i].Key < opts[j].Key
	})
	return opts, valid
}

func hostOrID(n core.Node) string {
	if h := core.CleanHostname(n.Hostname); h != "" {
		return h
	}
	return n.ID
}

func sortNodes(ns []core.Node) {
	sort.Slice(ns, func(i, j int) bool {
		a, b := strings.ToLower(ns[i].Hostname), strings.ToLower(ns[j].Hostname)
		if a != b {
			return a < b
		}
		return ns[i].ID < ns[j].ID
	})
}

type channelOpt struct{ Key, Label string }

var channelLabels = map[core.Channel]string{
	core.ChannelEmail: "E-Mail", core.ChannelTelegram: "Telegram", core.ChannelMatrix: "Matrix", core.ChannelWebhook: "Webhook", core.ChannelNtfy: "ntfy",
}

func (s *server) channels() []channelOpt {
	var out []channelOpt
	for _, ch := range []core.Channel{core.ChannelEmail, core.ChannelTelegram, core.ChannelMatrix, core.ChannelWebhook, core.ChannelNtfy} {
		if _, ok := s.senders[ch]; ok {
			out = append(out, channelOpt{string(ch), channelLabels[ch]})
		}
	}
	return out
}

// --- search ---

type indexData struct {
	Query       string
	Error       string
	Searched    bool
	Truncated   bool
	MaxNodes    int
	Results     []nodeView
	Communities []communityOpt // selector options, empty with a single source
	Channels    []channelOpt
	Updates     bool // offer the firmware update opt-in
}

func (s *server) index(w http.ResponseWriter, r *http.Request) {
	d := indexData{MaxNodes: s.cfg.MaxNodes}
	d.Communities, _ = s.communities(s.snaps.Latest(), r.URL.Query().Get("c"))
	s.render(w, 200, "index", "Start", d)
}

func (s *server) search(w http.ResponseWriter, r *http.Request) {
	if !s.searchs.allow(s.clientIP(r), s.now()) {
		s.msg(w, r, 429, "Zu viele Anfragen", "Bitte später erneut versuchen.")
		return
	}
	snap := s.snaps.Latest()
	if snap == nil {
		s.notReady(w, r)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	d := indexData{Query: q, MaxNodes: s.cfg.MaxNodes, Channels: s.channels(), Updates: s.cfg.Updates != nil}
	var comm string
	d.Communities, comm = s.communities(snap, r.URL.Query().Get("c"))
	if len([]rune(q)) < 3 {
		d.Error = "Bitte mindestens 3 Zeichen eingeben."
		s.render(w, 200, "index", "Suche", d)
		return
	}
	id, low := normID(q), strings.ToLower(q)
	var hits []core.Node
	for _, n := range snap.Nodes {
		if comm != "" && snap.Group(n.Source) != comm {
			continue
		}
		if n.ID == id || (n.MAC != "" && normID(n.MAC) == id) || strings.Contains(strings.ToLower(n.Hostname), low) {
			hits = append(hits, n)
		}
	}
	sortNodes(hits)
	if len(hits) > maxResults {
		hits, d.Truncated = hits[:maxResults], true
	}
	d.Searched = true
	for _, n := range hits {
		v := nodeView{ID: n.ID, Hostname: hostOrID(n), Community: s.community(snap, n), Online: s.online(snap, n), Known: true}
		v.Mesh = s.meshViews(snap, n.ID, nil)
		d.Results = append(d.Results, v)
	}
	s.render(w, 200, "index", "Suche", d)
}

// --- subscribe ---

func isDeepLinker(sn core.Sender) (core.DeepLinker, bool) {
	dl, ok := sn.(core.DeepLinker)
	return dl, ok
}

func userError(err error) string {
	return strings.TrimPrefix(err.Error(), core.ErrInvalidAddress.Error()+": ")
}

func (s *server) subscribe(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	if !s.ips.allow(s.clientIP(r), now) {
		s.msg(w, r, 429, "Zu viele Anfragen", "Bitte später erneut versuchen.")
		return
	}
	snap := s.snaps.Latest()
	if snap == nil {
		s.notReady(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.msg(w, r, 400, "Ungültige Anfrage", "Die Anfrage konnte nicht gelesen werden.")
		return
	}
	nodes, ok := s.parseNodes(snap, r.PostForm["node"])
	if !ok || len(nodes) == 0 {
		s.msg(w, r, 400, "Ungültige Auswahl", fmt.Sprintf("Bitte 1 bis %d vorhandene Knoten auswählen.", s.cfg.MaxNodes))
		return
	}
	ch := core.Channel(r.PostForm.Get("channel"))
	sender, ok := s.senders[ch]
	if !ok {
		s.msg(w, r, 400, "Ungültiger Kanal", "Dieser Kanal ist nicht verfügbar.")
		return
	}
	dl, deep := isDeepLinker(sender)
	rcpt := core.Recipient{Channel: ch}
	if !deep {
		addr, err := sender.ValidateAddress(r.Context(), strings.TrimSpace(r.PostForm.Get("address")))
		if err != nil {
			if errors.Is(err, core.ErrInvalidAddress) {
				s.msg(w, r, 400, "Ungültige Adresse", userError(err))
			} else {
				s.log.Warn("address validation failed", "channel", ch, "class", errClass(err))
				s.msg(w, r, 400, "Ungültige Adresse", "Die Adresse konnte nicht geprüft werden.")
			}
			return
		}
		rcpt.Address = addr
		n, err := s.st.CountPendingForAddress(r.Context(), ch, addr, now.Add(-pendingWindow))
		if err != nil {
			s.serverError(w, r, "count pending", err)
			return
		}
		if n >= pendingLimit {
			s.msg(w, r, 429, "Zu viele Anfragen", "Für diese Adresse gibt es bereits mehrere offene Anfragen. Bitte bestätige eine davon oder warte 24 Stunden.")
			return
		}
		sub, err := s.st.SubscriberByAddress(r.Context(), ch, addr)
		switch {
		case err == nil:
			// The node limit is enforced at confirmation; checking it here
			// would reveal whether an address is already subscribed.
			rcpt.RoomID, rcpt.Secret = sub.RoomID, sub.Secret
		case !errors.Is(err, core.ErrNotFound):
			s.serverError(w, r, "subscriber by address", err)
			return
		}
	}
	// Matrix opens a room only for unknown addresses: answer first so timing does not tell them apart.
	if ch == core.ChannelMatrix {
		p := core.Pending{Token: core.NewToken(), Recipient: rcpt, CreatedAt: now, ExpiresAt: now.Add(s.cfg.VerifyTTL),
			NotifyUpdates: s.cfg.Updates != nil && r.PostForm.Get("updates") == "1"}
		select {
		case s.recoverSlots <- struct{}{}:
			s.bg.Add(1)
			go s.verifyDetached(sender, p, nodes)
		default:
			s.log.Warn("verify dropped", "reason", "busy")
		}
		s.msg(w, r, 200, "Bestätigung angefordert", "Wir haben eine Nachricht mit einem Bestätigungslink an die Adresse geschickt (24 Stunden gültig). Erst nach der Bestätigung wirst du benachrichtigt.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), sendTimeout)
	defer cancel()
	if err := sender.Prepare(ctx, &rcpt); err != nil {
		s.log.Warn("prepare failed", "channel", ch, "class", errClass(err))
		s.msg(w, r, 502, "Zustellung fehlgeschlagen", "Die Bestätigung konnte nicht zugestellt werden. Bitte Adresse prüfen und erneut versuchen.")
		return
	}
	token := core.NewToken()
	ids := make([]string, len(nodes))
	for i, n := range nodes {
		ids[i] = n.ID
	}
	p := core.Pending{Token: token, Recipient: rcpt, NodeIDs: ids, CreatedAt: now, ExpiresAt: now.Add(s.cfg.VerifyTTL),
		NotifyUpdates: s.cfg.Updates != nil && r.PostForm.Get("updates") == "1"}
	if err := s.st.CreatePending(r.Context(), p); err != nil {
		s.serverError(w, r, "create pending", err)
		return
	}
	if deep {
		views := make([]nodeView, len(nodes))
		for i, n := range nodes {
			views[i] = s.view(snap, n.ID)
		}
		s.render(w, 200, "telegram", "Telegram bestätigen", map[string]any{"Link": dl.DeepLink(token), "Nodes": views})
		return
	}
	if err := sender.Send(ctx, rcpt, s.texts.Verify(token, nodes)); err != nil {
		s.log.Warn("verify send failed", "channel", ch, "class", errClass(err))
		s.msg(w, r, 502, "Zustellung fehlgeschlagen", "Die Bestätigung konnte nicht zugestellt werden. Bitte Adresse prüfen und erneut versuchen.")
		return
	}
	s.log.Info("verification sent", "channel", ch, "nodes", len(nodes))
	s.msg(w, r, 200, "Bestätigung angefordert", "Wir haben eine Nachricht mit einem Bestätigungslink an die Adresse geschickt (24 Stunden gültig). Erst nach der Bestätigung wirst du benachrichtigt.")
}

func (s *server) verifyDetached(sender core.Sender, p core.Pending, nodes []core.Node) {
	defer func() { <-s.recoverSlots; s.bg.Done() }()
	ctx, cancel := context.WithTimeout(context.Background(), sendTimeout)
	defer cancel()
	for _, n := range nodes {
		p.NodeIDs = append(p.NodeIDs, n.ID)
	}
	err := sender.Prepare(ctx, &p.Recipient)
	if err == nil {
		err = s.st.CreatePending(ctx, p)
	}
	if err == nil {
		err = sender.Send(ctx, p.Recipient, s.texts.Verify(p.Token, nodes))
	}
	if err != nil {
		s.log.Warn("verify delivery failed", "channel", p.Channel, "class", errClass(err))
		return
	}
	s.log.Info("verification sent", "channel", p.Channel, "nodes", len(nodes))
}

// errClass reduces a channel error to a coarse class for logs; channel errors
// may contain recipient addresses or hosts.
func errClass(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	return "error"
}

// parseNodes resolves, sorts and deduplicates the submitted nodes. More than
// MaxNodes values are rejected before any lookup.
func (s *server) parseNodes(snap *core.Snapshot, raw []string) ([]core.Node, bool) {
	if len(raw) > s.cfg.MaxNodes {
		return nil, false
	}
	seen := map[string]bool{}
	var out []core.Node
	for _, v := range raw {
		n, ok := s.findNode(snap, v)
		if !ok {
			return nil, false
		}
		if !seen[n.ID] {
			seen[n.ID] = true
			out = append(out, n)
		}
	}
	sortNodes(out)
	return out, true
}

func countUnion(have []string, add []core.Node) int {
	set := map[string]bool{}
	for _, id := range have {
		set[id] = true
	}
	for _, n := range add {
		set[n.ID] = true
	}
	return len(set)
}

// --- confirm ---

func (s *server) confirmPage(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	p, err := s.st.GetPending(r.Context(), token)
	if errors.Is(err, core.ErrNotFound) {
		s.msg(w, r, 404, "Link ungültig", "Dieser Bestätigungslink ist unbekannt oder abgelaufen.")
		return
	}
	if err != nil {
		s.serverError(w, r, "get pending", err)
		return
	}
	if p.Channel == core.ChannelTelegram {
		s.msg(w, r, 200, "Bitte in Telegram bestätigen", "Diese Anfrage wird in Telegram bestätigt: bitte den Bestätigungslink in Telegram öffnen und den Bot starten.")
		return
	}
	snap := s.snaps.Latest()
	views := make([]nodeView, len(p.NodeIDs))
	for i, id := range p.NodeIDs {
		views[i] = s.view(snap, id)
	}
	s.render(w, 200, "confirm", "Bestätigen", map[string]any{"Token": token, "Nodes": views})
}

func (s *server) confirm(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	p, err := s.st.GetPending(r.Context(), token)
	if errors.Is(err, core.ErrNotFound) {
		s.msg(w, r, 404, "Link ungültig", "Dieser Bestätigungslink ist unbekannt oder abgelaufen.")
		return
	}
	if err != nil {
		s.serverError(w, r, "get pending", err)
		return
	}
	if p.Channel == core.ChannelTelegram {
		s.msg(w, r, 400, "Bitte in Telegram bestätigen", "Diese Anfrage kann nur in Telegram bestätigt werden.")
		return
	}
	mt := core.NewToken()
	sub, err := s.st.ConfirmPending(r.Context(), token, "", mt, s.now(), s.cfg.MaxNodes)
	if errors.Is(err, core.ErrNotFound) {
		s.msg(w, r, 404, "Link ungültig", "Dieser Bestätigungslink ist unbekannt oder abgelaufen.")
		return
	}
	if errors.Is(err, core.ErrLimit) {
		s.msg(w, r, 400, "Limit überschritten", fmt.Sprintf("Es sind höchstens %d Knoten je Adresse möglich; bestehende Benachrichtigungen kannst du über den Verwalten-Link in deinen Nachrichten anpassen.", s.cfg.MaxNodes))
		return
	}
	if err != nil {
		s.serverError(w, r, "confirm pending", err)
		return
	}
	s.log.Info("subscription confirmed", "subscriber", sub.ID, "channel", sub.Channel)
	http.Redirect(w, r, "/manage/"+sub.ManageToken, http.StatusSeeOther)
}

// --- manage ---

func maskAddress(r core.Recipient) string {
	switch r.Channel {
	case core.ChannelEmail:
		local, domain, ok := strings.Cut(r.Address, "@")
		if !ok || local == "" {
			return "…"
		}
		return string([]rune(local)[:1]) + "…@" + domain
	case core.ChannelWebhook, core.ChannelNtfy:
		u, err := url.Parse(r.Address)
		if err != nil || u.Host == "" {
			return channelLabels[r.Channel]
		}
		return u.Scheme + "://" + u.Host
	case core.ChannelTelegram:
		return "Telegram-Chat"
	}
	return r.Address
}

var notices = map[string]string{
	"updates-on": "Firmware-Hinweise eingeschaltet.", "updates-off": "Firmware-Hinweise ausgeschaltet.",
	"removed": "Knoten entfernt.", "scrape-revoked": "Prometheus-Token widerrufen.", "added": "Knoten hinzugefügt.", "tested": "Testnachricht gesendet.",
	"rotated": "Neuer Verwalten-Link erzeugt und an deinen Kanal gesendet. Der alte Link und alle älteren Nachrichten mit Link sind ungültig.",
}

func (s *server) subscriberFor(w http.ResponseWriter, r *http.Request) (core.Subscriber, bool) {
	sub, err := s.st.SubscriberByManageToken(r.Context(), r.PathValue("token"))
	if errors.Is(err, core.ErrNotFound) {
		s.msg(w, r, 404, "Link ungültig", "Dieser Link ist unbekannt.")
		return sub, false
	}
	if err != nil {
		s.serverError(w, r, "subscriber lookup", err)
		return sub, false
	}
	return sub, true
}

func (s *server) manage(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.subscriberFor(w, r)
	if !ok {
		return
	}
	ids, err := s.st.NodeIDs(r.Context(), sub.ID)
	if err != nil {
		s.serverError(w, r, "node ids", err)
		return
	}
	snap := s.snaps.Latest()
	views := make([]nodeView, len(ids))
	have := make(map[string]bool, len(ids))
	for i, id := range ids {
		views[i] = s.view(snap, id)
		have[id] = true
	}
	// Mesh partners of subscribed nodes that are not subscribed yet.
	var partners []nodeView
	for _, id := range ids {
		for _, v := range s.meshViews(snap, id, have) {
			have[v.ID] = true
			partners = append(partners, v)
		}
	}
	d := map[string]any{
		"Token": sub.ManageToken, "Channel": channelLabels[sub.Channel], "Address": maskAddress(sub.Recipient),
		"Nodes": views, "MeshPartners": partners, "MaxNodes": s.cfg.MaxNodes, "Notice": notices[r.URL.Query().Get("m")],
	}
	created, err := s.st.ScrapeTokenCreated(r.Context(), sub.ID)
	if err != nil {
		s.serverError(w, r, "scrape token created", err)
		return
	}
	if !created.IsZero() {
		d["ScrapeCreated"] = created.Format("02.01.2006")
		d["ScrapeConfig"] = s.scrapeConfig()
		d["AlertRule"] = alertRule
	}
	if sub.Channel == core.ChannelWebhook {
		d["Secret"] = sub.Secret
	}
	d["Updates"], d["NotifyUpdates"] = s.cfg.Updates != nil, sub.NotifyUpdates
	s.render(w, 200, "manage", "Verwalten", d)
}

func manageURL(token, m string) string {
	u := "/manage/" + token
	if m != "" {
		u += "?m=" + m
	}
	return u
}

func (s *server) manageRemove(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.subscriberFor(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.msg(w, r, 400, "Ungültige Anfrage", "Die Anfrage konnte nicht gelesen werden.")
		return
	}
	if err := s.st.RemoveSubscription(r.Context(), sub.ID, normID(r.PostForm.Get("node"))); err != nil && !errors.Is(err, core.ErrNotFound) {
		s.serverError(w, r, "remove subscription", err)
		return
	}
	http.Redirect(w, r, manageURL(sub.ManageToken, "removed"), http.StatusSeeOther)
}

// manageUpdates switches the firmware update opt-in; "on" in the form enables it.
func (s *server) manageUpdates(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.subscriberFor(w, r)
	if !ok {
		return
	}
	if s.cfg.Updates == nil {
		s.msg(w, r, 404, "Nicht gefunden", "Diese Seite gibt es nicht.")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.msg(w, r, 400, "Ungültige Anfrage", "Die Anfrage konnte nicht gelesen werden.")
		return
	}
	on := r.PostForm.Get("updates") == "on"
	if err := s.st.SetNotifyUpdates(r.Context(), sub.ID, on); err != nil {
		s.serverError(w, r, "set notify updates", err)
		return
	}
	m := "updates-off"
	if on {
		m = "updates-on"
	}
	http.Redirect(w, r, manageURL(sub.ManageToken, m), http.StatusSeeOther)
}

func (s *server) manageAdd(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.subscriberFor(w, r)
	if !ok {
		return
	}
	back := manageURL(sub.ManageToken, "")
	snap := s.snaps.Latest()
	if snap == nil {
		s.notReady(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.msg(w, r, 400, "Ungültige Anfrage", "Die Anfrage konnte nicht gelesen werden.")
		return
	}
	q := r.PostForm.Get("node")
	n, found := s.findNode(snap, q)
	if !found {
		var hits int
		n, hits = findByName(snap, q)
		switch {
		case hits > 1:
			s.msgBack(w, 400, "Mehrere Knoten", back, fmt.Sprintf("%d Knoten passen zu diesem Namen. Bitte gib die Knoten-ID oder MAC an.", hits))
			return
		case hits == 0:
			s.msgBack(w, 400, "Knoten unbekannt", back, "Keinen Knoten mit dieser ID, MAC oder diesem Namen gefunden.")
			return
		}
	}
	ids, err := s.st.NodeIDs(r.Context(), sub.ID)
	if err != nil {
		s.serverError(w, r, "node ids", err)
		return
	}
	if countUnion(ids, []core.Node{n}) > s.cfg.MaxNodes {
		s.msgBack(w, 400, "Limit überschritten", back, fmt.Sprintf("Es sind höchstens %d Knoten möglich.", s.cfg.MaxNodes))
		return
	}
	err = s.st.AddSubscription(r.Context(), sub.ID, n.ID, s.now(), s.cfg.MaxNodes)
	if errors.Is(err, core.ErrLimit) {
		s.msgBack(w, 400, "Limit überschritten", back, fmt.Sprintf("Es sind höchstens %d Knoten möglich.", s.cfg.MaxNodes))
		return
	}
	if err != nil {
		s.serverError(w, r, "add subscription", err)
		return
	}
	http.Redirect(w, r, manageURL(sub.ManageToken, "added"), http.StatusSeeOther)
}

func (s *server) manageTest(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.subscriberFor(w, r)
	if !ok {
		return
	}
	back := manageURL(sub.ManageToken, "")
	now := s.now()
	s.testMu.Lock()
	last, seen := s.tested[sub.ID]
	if seen && now.Sub(last) < testInterval {
		s.testMu.Unlock()
		s.msgBack(w, 429, "Zu viele Tests", back, "Testnachrichten sind höchstens einmal pro Minute möglich.")
		return
	}
	for id, t := range s.tested {
		if now.Sub(t) >= testInterval {
			delete(s.tested, id)
		}
	}
	s.tested[sub.ID] = now
	s.testMu.Unlock()
	sender, ok := s.senders[sub.Channel]
	if !ok {
		s.msgBack(w, 400, "Kanal nicht verfügbar", back, "Dieser Kanal ist derzeit nicht verfügbar.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), sendTimeout)
	defer cancel()
	if err := sender.Send(ctx, sub.Recipient, s.texts.Test(sub.ManageToken)); err != nil {
		s.log.Warn("test send failed", "subscriber", sub.ID, "channel", sub.Channel, "class", errClass(err))
		s.msgBack(w, 502, "Zustellung fehlgeschlagen", back, "Die Testnachricht konnte nicht zugestellt werden.")
		return
	}
	http.Redirect(w, r, manageURL(sub.ManageToken, "tested"), http.StatusSeeOther)
}

// manageRotate replaces the manage token and sends the new link over the
// subscriber's channel; the old link stops working immediately.
func (s *server) manageRotate(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.subscriberFor(w, r)
	if !ok {
		return
	}
	back := manageURL(sub.ManageToken, "")
	sender, ok := s.senders[sub.Channel]
	if !ok {
		s.msgBack(w, 400, "Kanal nicht verfügbar", back, "Dieser Kanal ist derzeit nicht verfügbar.")
		return
	}
	nsub, err := s.st.RotateManageToken(r.Context(), sub.ID, core.NewToken())
	if err != nil {
		s.serverError(w, r, "rotate manage token", err)
		return
	}
	s.log.Info("manage token rotated", "subscriber", sub.ID)
	u := s.texts.URLs
	msg := core.Message{
		Kind: core.EventTest, Subject: s.texts.Site + ": neuer Verwalten-Link",
		Text: "Dein Verwalten-Link wurde erneuert. Alle älteren Links (auch in früheren Nachrichten) sind ungültig.\n\nNeuer Link zum Verwalten:\n" +
			u.Manage(nsub.ManageToken) + "\nAbbestellen:\n" + u.Unsubscribe(nsub.ManageToken),
		ActionURL: u.Manage(nsub.ManageToken), UnsubscribeURL: u.Unsubscribe(nsub.ManageToken),
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), sendTimeout)
	defer cancel()
	if err := sender.Send(ctx, nsub.Recipient, msg); err != nil {
		s.log.Warn("rotate send failed", "subscriber", sub.ID, "channel", sub.Channel, "class", errClass(err))
	}
	http.Redirect(w, r, manageURL(nsub.ManageToken, "rotated"), http.StatusSeeOther)
}

// deleteSubscriber removes the subscriber and lets the channel clean up.
func (s *server) deleteSubscriber(ctx context.Context, sub core.Subscriber) error {
	if err := s.st.DeleteSubscriber(ctx, sub.ID); err != nil {
		return err
	}
	s.log.Info("subscriber deleted", "subscriber", sub.ID, "channel", sub.Channel)
	if sender, ok := s.senders[sub.Channel]; ok {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sendTimeout)
		defer cancel()
		if err := sender.Forget(fctx, sub.Recipient); err != nil {
			s.log.Warn("forget failed", "subscriber", sub.ID, "channel", sub.Channel, "class", errClass(err))
		}
	}
	return nil
}

func (s *server) manageDelete(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.subscriberFor(w, r)
	if !ok {
		return
	}
	if err := s.deleteSubscriber(r.Context(), sub); err != nil {
		s.serverError(w, r, "delete subscriber", err)
		return
	}
	s.msg(w, r, 200, "Abgemeldet", "Alle Benachrichtigungen wurden beendet und die gespeicherten Daten gelöscht.")
}

// --- unsubscribe ---

func (s *server) unsubscribePage(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.subscriberFor(w, r)
	if !ok {
		return
	}
	s.render(w, 200, "unsubscribe", "Abbestellen", map[string]any{"Token": sub.ManageToken})
}

func (s *server) unsubscribe(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.subscriberFor(w, r)
	if !ok {
		return
	}
	if err := s.deleteSubscriber(r.Context(), sub); err != nil {
		s.log.Error("unsubscribe", "err", err)
		plain(w, 500, "error")
		return
	}
	plain(w, 200, "unsubscribed")
}

// --- recover ---

type recoverData struct {
	Channels []channelOpt
	BotLink  string // Telegram bot link, "" without Telegram
}

// addrChannels lists the channels that identify a subscriber by an address.
func (s *server) addrChannels() []channelOpt {
	var out []channelOpt
	for _, c := range s.channels() {
		if _, deep := isDeepLinker(s.senders[core.Channel(c.Key)]); !deep {
			out = append(out, c)
		}
	}
	return out
}

func (s *server) botLink() string {
	for _, sn := range s.senders {
		if dl, ok := isDeepLinker(sn); ok {
			l := dl.DeepLink("")
			l, _, _ = strings.Cut(l, "?")
			return l
		}
	}
	return ""
}

func (s *server) recoverPage(w http.ResponseWriter, _ *http.Request) {
	s.render(w, 200, "recover", "Verwalten-Link", recoverData{Channels: s.addrChannels(), BotLink: s.botLink()})
}

// recoverPost always answers the same for valid input, whether or not a
// subscriber exists; lookup and send run detached so they cannot change
// status, body or timing.
func (s *server) recoverPost(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	if !s.recoverIPs.allow(s.clientIP(r), now) {
		s.msg(w, r, 429, "Zu viele Anfragen", "Bitte später erneut versuchen.")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.msg(w, r, 400, "Ungültige Anfrage", "Die Anfrage konnte nicht gelesen werden.")
		return
	}
	ch := core.Channel(r.PostForm.Get("channel"))
	sender, ok := s.senders[ch]
	if !ok {
		s.msg(w, r, 400, "Ungültiger Kanal", "Dieser Kanal ist nicht verfügbar.")
		return
	}
	if _, deep := isDeepLinker(sender); deep {
		s.msg(w, r, 400, "Telegram", "Bei Telegram schreibst du dem Bot /list; er schickt dir den Verwalten-Link.")
		return
	}
	addr, err := sender.ValidateAddress(r.Context(), strings.TrimSpace(r.PostForm.Get("address")))
	if err != nil {
		if errors.Is(err, core.ErrInvalidAddress) {
			s.msg(w, r, 400, "Ungültige Adresse", userError(err))
		} else {
			s.log.Warn("address validation failed", "channel", ch, "class", errClass(err))
			s.msg(w, r, 400, "Ungültige Adresse", "Die Adresse konnte nicht geprüft werden.")
		}
		return
	}
	select {
	case s.recoverSlots <- struct{}{}:
		s.bg.Add(1)
		go func() {
			defer func() { <-s.recoverSlots; s.bg.Done() }()
			s.recoverSend(ch, sender, addr)
		}()
	default:
		s.log.Warn("recover dropped", "reason", "busy")
	}
	s.msg(w, r, 200, "Verwalten-Link", "Falls für diese Adresse Benachrichtigungen bestehen, haben wir dir den Verwalten-Link geschickt.")
}

// recoverSend consumes the address limit before the lookup so the limiter
// reveals nothing; a shutdown may cut an in-flight send, which is acceptable.
func (s *server) recoverSend(ch core.Channel, sender core.Sender, addr string) {
	ctx, cancel := context.WithTimeout(context.Background(), sendTimeout)
	defer cancel()
	m := hmac.New(sha256.New, s.recoverKey)
	m.Write([]byte(string(ch) + "\x00" + addr))
	if !s.recovered.allow(hex.EncodeToString(m.Sum(nil)), s.now()) {
		return
	}
	sub, err := s.st.SubscriberByAddress(ctx, ch, addr)
	if err != nil {
		if !errors.Is(err, core.ErrNotFound) {
			s.log.Warn("recover lookup failed", "channel", ch, "class", errClass(err))
		}
		return
	}
	ids, err := s.st.NodeIDs(ctx, sub.ID)
	if err != nil {
		s.log.Warn("recover node lookup failed", "channel", ch, "class", errClass(err))
		return
	}
	snap := s.snaps.Latest()
	nodes := make([]core.Node, len(ids))
	for i, id := range ids {
		nodes[i] = core.Node{ID: id}
		if snap != nil {
			if n, ok := snap.Nodes[id]; ok {
				nodes[i] = n
			}
		}
	}
	if err := sender.Send(ctx, sub.Recipient, s.texts.Recover(sub.ManageToken, nodes)); err != nil {
		s.log.Warn("recover send failed", "subscriber", sub.ID, "channel", ch, "class", errClass(err))
		return
	}
	s.log.Info("manage link recovered", "subscriber", sub.ID, "channel", ch)
}
