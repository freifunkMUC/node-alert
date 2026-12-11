// Package matrix delivers messages as m.notice events in direct-message rooms.
package matrix

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

// Config holds the homeserver base URL and the bot's access token.
type Config struct {
	Homeserver string
	Token      string
}

// Sender implements core.Sender for Matrix.
type Sender struct {
	base   string
	token  string
	self   string
	client *http.Client
	log    *slog.Logger
}

var _ core.Sender = (*Sender)(nil)

// New creates a Sender and asks the homeserver for the bot's own user id.
func New(ctx context.Context, cfg Config, log *slog.Logger) (*Sender, error) {
	if log == nil {
		log = slog.Default()
	}
	if cfg.Homeserver == "" || cfg.Token == "" {
		return nil, errors.New("matrix: homeserver and token required")
	}
	s := &Sender{
		base:   strings.TrimRight(cfg.Homeserver, "/"),
		token:  cfg.Token,
		client: &http.Client{Timeout: 30 * time.Second},
		log:    log,
	}
	var out struct {
		UserID string `json:"user_id"`
	}
	if _, err := s.do(ctx, http.MethodGet, "/_matrix/client/v3/account/whoami", nil, &out); err != nil {
		return nil, fmt.Errorf("matrix whoami: %w", err)
	}
	if out.UserID == "" {
		return nil, errors.New("matrix whoami: no user_id in response")
	}
	s.self = strings.ToLower(out.UserID)
	return s, nil
}

func (s *Sender) Channel() core.Channel { return core.ChannelMatrix }

var (
	localpartRE = regexp.MustCompile(`^[a-z0-9._=/+-]+$`)
	hostnameRE  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	portRE      = regexp.MustCompile(`^[0-9]{1,5}$`)
)

func invalid(msg string) error { return fmt.Errorf("%w: %s", core.ErrInvalidAddress, msg) }

// ValidateAddress checks Matrix user id syntax and returns the lowercase id.
func (s *Sender) ValidateAddress(_ context.Context, address string) (string, error) {
	id := strings.ToLower(strings.TrimSpace(address))
	if len(id) > 255 {
		return "", invalid("Matrix-ID ist zu lang")
	}
	rest, ok := strings.CutPrefix(id, "@")
	if !ok {
		return "", invalid("Matrix-ID muss mit @ beginnen, z. B. @name:server.example")
	}
	local, server, ok := strings.Cut(rest, ":")
	if !ok || local == "" || server == "" {
		return "", invalid("Matrix-ID hat das Format @name:server.example")
	}
	if !localpartRE.MatchString(local) {
		return "", invalid("Matrix-ID enthält unzulässige Zeichen vor dem Doppelpunkt")
	}
	if !validServerName(server) {
		return "", invalid("Servername der Matrix-ID ist ungültig")
	}
	if id == s.self {
		return "", invalid("das ist die ID des Benachrichtigungs-Bots")
	}
	return id, nil
}

func validServerName(sn string) bool {
	host, port := sn, ""
	if strings.HasPrefix(sn, "[") {
		end := strings.Index(sn, "]")
		if end < 0 {
			return false
		}
		ip, err := netip.ParseAddr(sn[1:end])
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return false
		}
		rest := sn[end+1:]
		if rest == "" {
			return true
		}
		p, ok := strings.CutPrefix(rest, ":")
		return ok && validPort(p)
	}
	if i := strings.LastIndex(sn, ":"); i >= 0 {
		host, port = sn[:i], sn[i+1:]
		if !validPort(port) {
			return false
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Is4()
	}
	return hostnameRE.MatchString(host)
}

func validPort(p string) bool {
	if !portRE.MatchString(p) {
		return false
	}
	n, _ := strconv.Atoi(p)
	return n >= 1 && n <= 65535
}

// Prepare opens a direct-message room with the user if none exists yet.
func (s *Sender) Prepare(ctx context.Context, r *core.Recipient) error {
	if r.RoomID != "" {
		return nil
	}
	body := map[string]any{
		"preset":    "trusted_private_chat",
		"is_direct": true,
		"invite":    []string{r.Address},
	}
	var out struct {
		RoomID string `json:"room_id"`
	}
	if _, err := s.do(ctx, http.MethodPost, "/_matrix/client/v3/createRoom", body, &out); err != nil {
		return fmt.Errorf("matrix createRoom: %w", err)
	}
	if out.RoomID == "" {
		return errors.New("matrix createRoom: no room_id in response")
	}
	r.RoomID = out.RoomID
	return nil
}

// Send posts m.Text as an m.notice into the recipient's room.
func (s *Sender) Send(ctx context.Context, r core.Recipient, m core.Message) error {
	if r.RoomID == "" {
		return errors.New("matrix: recipient has no room")
	}
	txn := newTxnID()
	p := "/_matrix/client/v3/rooms/" + url.PathEscape(r.RoomID) + "/send/m.room.message/" + url.PathEscape(txn)
	body := map[string]string{"msgtype": "m.notice", "body": m.Text}
	if _, err := s.do(ctx, http.MethodPut, p, body, nil); err != nil {
		return fmt.Errorf("matrix send: %w", err)
	}
	return nil
}

// Forget leaves and forgets the room; a missing or forbidden forget is ignored.
func (s *Sender) Forget(ctx context.Context, r core.Recipient) error {
	if r.RoomID == "" {
		return nil
	}
	room := url.PathEscape(r.RoomID)
	if code, err := s.do(ctx, http.MethodPost, "/_matrix/client/v3/rooms/"+room+"/leave", struct{}{}, nil); err != nil {
		// Already left or room unknown: still try to forget.
		if code != http.StatusNotFound && code != http.StatusForbidden {
			return fmt.Errorf("matrix leave: %w", err)
		}
	}
	code, err := s.do(ctx, http.MethodPost, "/_matrix/client/v3/rooms/"+room+"/forget", struct{}{}, nil)
	if err != nil && code != http.StatusNotFound && code != http.StatusForbidden {
		return fmt.Errorf("matrix forget: %w", err)
	}
	return nil
}

func newTxnID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "na-" + hex.EncodeToString(b)
}

// do performs one request. Returned errors never contain the URL or token;
// the HTTP status code is returned alongside (0 on transport errors).
func (s *Sender) do(ctx context.Context, method, path string, in, out any) (int, error) {
	var rd io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.base+path, rd)
	if err != nil {
		return 0, errors.New("invalid request")
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Errcode string `json:"errcode"`
		}
		_ = json.Unmarshal(data, &e)
		s.log.Debug("matrix request failed", "status", resp.StatusCode, "errcode", e.Errcode)
		if e.Errcode != "" {
			return resp.StatusCode, fmt.Errorf("status %d (%s)", resp.StatusCode, sanitize(e.Errcode))
		}
		return resp.StatusCode, fmt.Errorf("status %d", resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, errors.New("invalid JSON response")
		}
	}
	return resp.StatusCode, nil
}

// sanitize keeps only the characters of an errcode like M_FORBIDDEN.
func sanitize(s string) string {
	if len(s) > 40 {
		s = s[:40]
	}
	return strings.Map(func(r rune) rune {
		if r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}
