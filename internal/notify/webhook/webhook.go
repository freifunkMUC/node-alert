// Package webhook delivers signed JSON notifications to user-supplied URLs,
// with protection against server-side request forgery.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

const (
	maxURLLen      = 2048
	maxRespBytes   = 64 << 10
	defaultTimeout = 10 * time.Second
)

var ntfyTopicRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Config configures the webhook sender.
type Config struct {
	AllowHTTP    bool          // accept http:// URLs
	Timeout      time.Duration // per request, default 10s
	ExtraPorts   []int         // allowed besides 443 (and 80 with AllowHTTP)
	AllowPrivate bool          // disable the SSRF guard and port check; tests only
}

// Sender implements core.Sender for webhooks and, via NewNtfy, for ntfy topics.
type Sender struct {
	cfg    Config
	ntfy   bool
	client *http.Client
	log    *slog.Logger
	now    func() time.Time
}

var _ core.Sender = (*Sender)(nil)

// New creates a webhook Sender whose connections are restricted to public addresses.
func New(cfg Config, log *slog.Logger) *Sender {
	return newSender(cfg, log, false)
}

// NewNtfy creates a Sender for ntfy topic URLs with the same network guard.
func NewNtfy(cfg Config, log *slog.Logger) *Sender {
	return newSender(cfg, log, true)
}

func newSender(cfg Config, log *slog.Logger, ntfy bool) *Sender {
	if log == nil {
		log = slog.Default()
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	d := &net.Dialer{Timeout: cfg.Timeout}
	snd := &Sender{cfg: cfg}
	if !cfg.AllowPrivate {
		d.Control = func(network, address string, c syscall.RawConn) error {
			if err := guard(network, address, c); err != nil {
				return err
			}
			// also covers URLs stored before the port rule existed
			if ap, _ := netip.ParseAddrPort(address); !snd.portAllowed("https", strconv.Itoa(int(ap.Port()))) {
				return errors.New("webhook: port not allowed")
			}
			return nil
		}
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSHandshakeTimeout:   cfg.Timeout,
		ResponseHeaderTimeout: cfg.Timeout,
		DisableKeepAlives:     true,
	}
	return &Sender{
		cfg:  cfg,
		ntfy: ntfy,
		log:  log,
		now:  time.Now,
		client: &http.Client{
			Transport:     tr,
			Timeout:       cfg.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (s *Sender) Channel() core.Channel {
	if s.ntfy {
		return core.ChannelNtfy
	}
	return core.ChannelWebhook
}

// guard runs after DNS resolution on the address actually dialled, so it also
// defeats DNS rebinding.
func guard(network, address string, _ syscall.RawConn) error {
	if network != "tcp4" && network != "tcp6" && network != "tcp" {
		return errors.New("webhook: network not allowed")
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !isPublic(ap.Addr()) {
		return errors.New("webhook: target address not allowed")
	}
	return nil
}

// portAllowed reports whether the URL port (empty = scheme default) may be contacted.
func (s *Sender) portAllowed(scheme, port string) bool {
	n := 443
	if scheme == "http" {
		n = 80
	}
	if port != "" {
		var err error
		if n, err = strconv.Atoi(port); err != nil {
			return false
		}
	}
	return n == 443 || (n == 80 && s.cfg.AllowHTTP) || slices.Contains(s.cfg.ExtraPorts, n)
}

var blocked = mustPrefixes(
	// IPv4
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	// IPv6
	"::/96", "2001::/32", "2001:db8::/32", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "100::/64",
)

var globalV6 = netip.MustParsePrefix("2000::/3")

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// isPublic reports whether ip is a public unicast address.
func isPublic(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if ip.Is6() && !globalV6.Contains(ip) {
		return false
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func invalid(msg string) error { return fmt.Errorf("%w: %s", core.ErrInvalidAddress, msg) }

// ValidateAddress parses and checks a webhook or ntfy topic URL and returns its normalised form.
func (s *Sender) ValidateAddress(ctx context.Context, raw string) (string, error) {
	what := "Webhook-URL"
	if s.ntfy {
		what = "Topic-URL"
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxURLLen {
		return "", invalid(what + " fehlt oder ist zu lang")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", invalid(what + " ist ungültig")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !s.cfg.AllowHTTP {
			return "", invalid(what + " muss mit https:// beginnen")
		}
	default:
		return "", invalid(what + " muss mit https:// beginnen")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.User != nil {
		return "", invalid(what + " darf keine Zugangsdaten enthalten")
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return "", invalid(what + " darf kein # enthalten")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || u.Opaque != "" {
		return "", invalid(what + " braucht einen Hostnamen")
	}
	if s.ntfy {
		if u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "?") {
			return "", invalid(what + " darf keine Parameter (?) enthalten")
		}
		if !ntfyTopicRe.MatchString(strings.TrimPrefix(u.EscapedPath(), "/")) || !strings.HasPrefix(u.EscapedPath(), "/") {
			return "", invalid(what + " muss auf genau einen Topic-Namen enden (A-Z, a-z, 0-9, _ und -, höchstens 64 Zeichen)")
		}
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return "", invalid("Port der " + what + " ist ungültig")
		}
	}
	if !s.cfg.AllowPrivate {
		if !s.portAllowed(u.Scheme, u.Port()) {
			return "", invalid(what + ": dieser Port ist nicht erlaubt (erlaubt: 443)")
		}
		if err := checkHost(ctx, host); err != nil {
			return "", err
		}
	}
	u.Host = strings.ToLower(u.Host)
	return u.String(), nil
}

func checkHost(ctx context.Context, host string) error {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !isPublic(ip) {
			return invalid("Webhook-Adresse ist nicht öffentlich erreichbar")
		}
		return nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return invalid("Hostname der Webhook-URL ist nicht auflösbar")
	}
	for _, a := range addrs {
		if !isPublic(a) {
			return invalid("Webhook-Adresse ist nicht öffentlich erreichbar")
		}
	}
	return nil
}

// Prepare generates the signing secret if none exists.
func (s *Sender) Prepare(_ context.Context, r *core.Recipient) error {
	if r.Secret == "" {
		r.Secret = core.NewToken()
	}
	return nil
}

type nodeJSON struct {
	ID       string    `json:"id"`
	Hostname string    `json:"hostname"`
	Domain   string    `json:"domain"`
	LastSeen time.Time `json:"last_seen"`
}

type updateJSON struct {
	Current   string `json:"current"`
	Available string `json:"available"`
	Branch    string `json:"branch"`
}

type payload struct {
	Event     string      `json:"event"`
	Subject   string      `json:"subject"`
	Text      string      `json:"text"`
	Node      *nodeJSON   `json:"node"`
	Since     *string     `json:"since"`
	Update    *updateJSON `json:"update,omitempty"`
	ActionURL string      `json:"action_url"`
	Timestamp string      `json:"timestamp"`
}

// Send POSTs the message to the recipient's URL: ntfy plain text, Discord's
// format for Discord webhook URLs, otherwise the signed JSON.
func (s *Sender) Send(ctx context.Context, r core.Recipient, m core.Message) error {
	now := s.now().UTC()
	var body []byte
	hdr := map[string]string{"User-Agent": "node-alert"}
	switch {
	case s.ntfy:
		body = ntfyBody(m)
		ntfyHeaders(hdr, m)
	case isDiscordURL(r.Address):
		var err error
		if body, err = discordBody(m); err != nil {
			return fmt.Errorf("webhook: encode: %w", err)
		}
		hdr["Content-Type"] = "application/json"
	default:
		var err error
		if body, err = s.jsonBody(m, now); err != nil {
			return fmt.Errorf("webhook: encode: %w", err)
		}
		ts := strconv.FormatInt(now.Unix(), 10)
		mac := hmac.New(sha256.New, []byte(r.Secret))
		mac.Write([]byte(ts + "."))
		mac.Write(body)
		hdr["Content-Type"] = "application/json"
		hdr["X-Node-Alert-Event"] = string(m.Kind)
		hdr["X-Node-Alert-Timestamp"] = ts
		hdr["X-Node-Alert-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	return s.post(ctx, r.Address, body, hdr)
}

func (s *Sender) jsonBody(m core.Message, now time.Time) ([]byte, error) {
	p := payload{
		Event: string(m.Kind), Subject: m.Subject, Text: m.Text,
		ActionURL: m.ActionURL, Timestamp: now.Format(time.RFC3339),
	}
	if m.Node != nil {
		p.Node = &nodeJSON{m.Node.ID, core.CleanHostname(m.Node.Hostname), core.CleanHostname(m.Node.Domain), m.Node.LastSeen.UTC()}
	}
	if m.Update != nil {
		p.Update = &updateJSON{m.Update.Current, m.Update.Available, m.Update.Branch}
	}
	if !m.Since.IsZero() {
		v := m.Since.UTC().Format(time.RFC3339)
		p.Since = &v
	}
	return json.Marshal(p)
}

func (s *Sender) post(ctx context.Context, addr string, body []byte, hdr map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, addr, bytes.NewReader(body))
	if err != nil {
		return errors.New("webhook: invalid request")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		// Transport errors carry URLs and IPs; report a coarse class only.
		if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
			return errors.New("webhook: timeout")
		}
		return errors.New("webhook: connection failed")
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxRespBytes))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook: status %d", resp.StatusCode)
	}
	return nil
}

// Forget is a no-op; nothing is held on the remote side.
func (s *Sender) Forget(context.Context, core.Recipient) error { return nil }
