// Package telegram delivers notifications through a Telegram bot and handles
// the bot's chat commands (subscription confirmation, /stop, /list).
package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

const defaultAPIBase = "https://api.telegram.org"

// Config configures the bot.
type Config struct {
	Token    string
	APIBase  string // default https://api.telegram.org
	MaxNodes int    // per-subscriber limit enforced at confirmation
}

// Bot implements core.Sender and core.DeepLinker and runs the update loop.
type Bot struct {
	token    string
	base     string
	username string
	maxNodes int
	st       core.Store
	texts    core.Texts
	log      *slog.Logger
	api      *http.Client // 30s timeout
	poll     *http.Client // longer than the long-poll timeout
	now      func() time.Time
}

var (
	_ core.Sender     = (*Bot)(nil)
	_ core.DeepLinker = (*Bot)(nil)
)

// New creates the bot and learns its username via getMe.
func New(ctx context.Context, cfg Config, st core.Store, texts core.Texts, log *slog.Logger) (*Bot, error) {
	if cfg.Token == "" {
		return nil, errors.New("telegram: token is empty")
	}
	if cfg.APIBase == "" {
		cfg.APIBase = defaultAPIBase
	}
	if log == nil {
		log = slog.Default()
	}
	b := &Bot{
		token: cfg.Token, base: strings.TrimRight(cfg.APIBase, "/"),
		st: st, texts: texts, log: log, now: time.Now, maxNodes: cfg.MaxNodes,
		api:  &http.Client{Timeout: 30 * time.Second},
		poll: &http.Client{Timeout: 70 * time.Second},
	}
	var me struct {
		Username string `json:"username"`
	}
	if err := b.call(ctx, b.api, "getMe", nil, &me); err != nil {
		return nil, fmt.Errorf("telegram: getMe: %w", err)
	}
	if me.Username == "" {
		return nil, errors.New("telegram: getMe returned no username")
	}
	b.username = me.Username
	return b, nil
}

func (b *Bot) Channel() core.Channel { return core.ChannelTelegram }

// DeepLink returns the link a user opens to confirm via the bot.
func (b *Bot) DeepLink(token string) string {
	return "https://t.me/" + b.username + "?start=" + url.QueryEscape(token)
}

// ValidateAddress always fails: the chat id is learned from /start.
func (b *Bot) ValidateAddress(context.Context, string) (string, error) {
	return "", fmt.Errorf("%w: Telegram wird über den Bot-Link bestätigt, eine Adresse ist nicht nötig", core.ErrInvalidAddress)
}

func (b *Bot) Prepare(context.Context, *core.Recipient) error { return nil }
func (b *Bot) Forget(context.Context, core.Recipient) error   { return nil }

// Send delivers m.Text to the chat in r.Address.
func (b *Bot) Send(ctx context.Context, r core.Recipient, m core.Message) error {
	return b.sendText(ctx, r.Address, m.Text)
}

func (b *Bot) sendText(ctx context.Context, chatID, text string) error {
	req := map[string]any{
		"chat_id":              chatID,
		"text":                 text,
		"link_preview_options": map[string]any{"is_disabled": true},
	}
	if err := b.call(ctx, b.api, "sendMessage", req, nil); err != nil {
		return fmt.Errorf("telegram: sendMessage: %w", err)
	}
	return nil
}

type apiResponse struct {
	OK          bool            `json:"ok"`
	Result      json.RawMessage `json:"result"`
	ErrorCode   int             `json:"error_code"`
	Description string          `json:"description"`
}

// call performs one Bot API request. Errors never contain the URL or token.
func (b *Bot) call(ctx context.Context, c *http.Client, method string, req, out any) error {
	var body io.Reader
	if req != nil {
		buf, err := json.Marshal(req)
		if err != nil {
			return err
		}
		body = bytes.NewReader(buf)
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, b.base+"/bot"+b.token+"/"+method, body)
	if err != nil {
		return b.redact(err)
	}
	if req != nil {
		hr.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(hr)
	if err != nil {
		return b.redact(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return b.redact(err)
	}
	var ar apiResponse
	if err := json.Unmarshal(raw, &ar); err != nil {
		return fmt.Errorf("unexpected response (HTTP %d)", resp.StatusCode)
	}
	if !ar.OK {
		return fmt.Errorf("telegram error %d: %s", ar.ErrorCode, b.scrub(ar.Description))
	}
	if out != nil {
		if err := json.Unmarshal(ar.Result, out); err != nil {
			return fmt.Errorf("decode result: %w", err)
		}
	}
	return nil
}

// redact strips the request URL (which carries the token) from transport errors.
func (b *Bot) redact(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return errors.New(b.scrub(err.Error()))
}

func (b *Bot) scrub(s string) string {
	return strings.ReplaceAll(s, b.token, "<token>")
}

type update struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Text string `json:"text"`
		Chat struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"chat"`
	} `json:"message"`
}

// Run long-polls for updates until ctx is cancelled.
func (b *Bot) Run(ctx context.Context) error {
	var offset int64
	backoff := time.Second
	for ctx.Err() == nil {
		var ups []update
		err := b.call(ctx, b.poll, "getUpdates", map[string]any{
			"offset": offset, "timeout": 50, "allowed_updates": []string{"message"},
		}, &ups)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			b.log.Warn("telegram getUpdates failed", "err", err, "retry_in", backoff)
			select {
			case <-ctx.Done():
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, time.Minute)
			continue
		}
		backoff = time.Second
		for _, u := range ups {
			offset = max(offset, u.UpdateID+1)
			b.handle(ctx, u)
		}
	}
	return nil
}

func (b *Bot) handle(ctx context.Context, u update) {
	if u.Message == nil || u.Message.Chat.Type != "private" {
		return
	}
	chatID := strconv.FormatInt(u.Message.Chat.ID, 10)
	cmd, arg, _ := strings.Cut(strings.TrimSpace(u.Message.Text), " ")
	cmd, _, _ = strings.Cut(cmd, "@")
	arg = strings.TrimSpace(arg)

	var reply string
	switch cmd {
	case "/start":
		if arg == "" {
			reply = b.help()
		} else {
			reply = b.confirm(ctx, chatID, arg)
		}
	case "/stop":
		reply = b.stop(ctx, chatID)
	case "/list":
		reply = b.list(ctx, chatID)
	default:
		reply = b.help()
	}
	if err := b.sendText(ctx, chatID, reply); err != nil && ctx.Err() == nil {
		b.log.Warn("telegram reply failed", "err", err)
	}
}

func (b *Bot) help() string {
	return "Dieser Bot benachrichtigt dich, wenn deine Freifunk-Knoten offline gehen.\n" +
		"Eine Benachrichtigung richtest du auf der Webseite ein: " + b.texts.URLs.Base + "\n\n" +
		"Befehle:\n/list – deine Knoten anzeigen\n/stop – alle Benachrichtigungen beenden\n/help – diese Hilfe"
}

func (b *Bot) confirm(ctx context.Context, chatID, token string) string {
	invalid := "Der Link ist ungültig oder abgelaufen. Bitte fordere auf der Webseite einen neuen an: " + b.texts.URLs.Base
	p, err := b.st.GetPending(ctx, token)
	if err != nil || p.Channel != core.ChannelTelegram {
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			b.log.Error("telegram get pending", "err", err)
		}
		return invalid
	}
	sub, err := b.st.ConfirmPending(ctx, token, chatID, core.NewToken(), b.now(), b.maxNodes)
	if errors.Is(err, core.ErrNotFound) {
		return invalid
	}
	if errors.Is(err, core.ErrLimit) {
		return fmt.Sprintf("Das geht nicht: Es sind höchstens %d Knoten je Chat möglich. Bestehende Benachrichtigungen kannst du über den Verwalten-Link in deinen Nachrichten anpassen.", b.maxNodes)
	}
	if err != nil {
		b.log.Error("telegram confirm pending", "err", err)
		return "Das hat leider nicht geklappt. Bitte versuche es später noch einmal."
	}
	b.log.Info("subscription confirmed", "channel", core.ChannelTelegram, "subscriber", sub.ID)
	return b.texts.Confirmed(sub.ManageToken)
}

func (b *Bot) stop(ctx context.Context, chatID string) string {
	sub, err := b.st.SubscriberByAddress(ctx, core.ChannelTelegram, chatID)
	if errors.Is(err, core.ErrNotFound) {
		return "Für diesen Chat sind keine Benachrichtigungen eingerichtet."
	}
	if err == nil {
		err = b.st.DeleteSubscriber(ctx, sub.ID)
	}
	if err != nil {
		b.log.Error("telegram stop", "err", err)
		return "Das hat leider nicht geklappt. Bitte versuche es später noch einmal."
	}
	b.log.Info("subscriber deleted via bot", "channel", core.ChannelTelegram, "subscriber", sub.ID)
	return "Erledigt: Du erhältst keine Benachrichtigungen mehr. Neu einrichten kannst du sie auf " + b.texts.URLs.Base
}

func (b *Bot) list(ctx context.Context, chatID string) string {
	sub, err := b.st.SubscriberByAddress(ctx, core.ChannelTelegram, chatID)
	if errors.Is(err, core.ErrNotFound) {
		return "Für diesen Chat sind keine Benachrichtigungen eingerichtet. Einrichten: " + b.texts.URLs.Base
	}
	var ids []string
	if err == nil {
		ids, err = b.st.NodeIDs(ctx, sub.ID)
	}
	if err != nil {
		b.log.Error("telegram list", "err", err)
		return "Das hat leider nicht geklappt. Bitte versuche es später noch einmal."
	}
	var sb strings.Builder
	if len(ids) == 0 {
		sb.WriteString("Du hast aktuell keine Knoten abonniert.")
	} else {
		sb.WriteString("Deine Knoten:\n")
		for _, id := range ids {
			sb.WriteString("- " + id + "\n")
		}
	}
	sb.WriteString("\n\nVerwalten: " + b.texts.URLs.Manage(sub.ManageToken))
	return sb.String()
}
