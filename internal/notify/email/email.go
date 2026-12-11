// Package email delivers notifications over SMTP.
package email

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"strings"
	"time"

	gomail "github.com/wneessen/go-mail"

	"github.com/freifunkMUC/node-alert/internal/core"
)

// Config is the SMTP submission setup.
type Config struct {
	Host     string
	Port     int
	User     string
	Password string
	From     string
	TLS      string // starttls | tls | none
}

// Sender implements core.Sender for email.
type Sender struct {
	cfg  Config
	from *mail.Address
	log  *slog.Logger
}

var _ core.Sender = (*Sender)(nil)

// New validates the configuration.
func New(cfg Config, log *slog.Logger) (*Sender, error) {
	if cfg.Host == "" {
		return nil, errors.New("email: host is empty")
	}
	switch cfg.TLS {
	case "starttls", "tls", "none":
	default:
		return nil, fmt.Errorf("email: unknown tls mode %q", cfg.TLS)
	}
	if cfg.Port == 0 {
		cfg.Port = map[string]int{"starttls": 587, "tls": 465, "none": 25}[cfg.TLS]
	}
	from, err := mail.ParseAddress(cfg.From)
	if err != nil {
		return nil, fmt.Errorf("email: invalid from address: %w", err)
	}
	if log == nil {
		log = slog.Default()
	}
	return &Sender{cfg: cfg, from: from, log: log}, nil
}

func (s *Sender) Channel() core.Channel { return core.ChannelEmail }

// ValidateAddress accepts a bare address and lowercases the domain.
func (s *Sender) ValidateAddress(_ context.Context, address string) (string, error) {
	bad := func(msg string) error { return fmt.Errorf("%w: %s", core.ErrInvalidAddress, msg) }
	address = strings.TrimSpace(address)
	if address == "" || len(address) > 254 {
		return "", bad("Bitte eine gültige E-Mail-Adresse angeben.")
	}
	a, err := mail.ParseAddress(address)
	if err != nil || a.Name != "" || a.Address != address {
		return "", bad("Bitte nur die E-Mail-Adresse ohne Namen angeben.")
	}
	at := strings.LastIndex(address, "@")
	local, domain := address[:at], address[at+1:]
	if strings.HasPrefix(local, `"`) {
		return "", bad("Anführungszeichen im lokalen Teil sind nicht erlaubt.")
	}
	if strings.HasPrefix(domain, "[") || !strings.Contains(domain, ".") {
		return "", bad("Die Domain der Adresse ist ungültig.")
	}
	return local + "@" + strings.ToLower(domain), nil
}

func (s *Sender) Prepare(context.Context, *core.Recipient) error { return nil }
func (s *Sender) Forget(context.Context, core.Recipient) error   { return nil }

// buildMessage assembles the RFC 5322 message.
func (s *Sender) buildMessage(r core.Recipient, m core.Message, now time.Time) (*gomail.Msg, error) {
	msg := gomail.NewMsg()
	if err := msg.FromFormat(s.from.Name, s.from.Address); err != nil {
		return nil, fmt.Errorf("from: %w", err)
	}
	if err := msg.To(r.Address); err != nil {
		return nil, fmt.Errorf("to: %w", err)
	}
	msg.Subject(m.Subject)
	msg.SetDateWithValue(now)
	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	domain := s.from.Address[strings.LastIndex(s.from.Address, "@")+1:]
	msg.SetMessageIDWithValue(hex.EncodeToString(rnd[:]) + "@" + domain)
	msg.SetGenHeader("Auto-Submitted", "auto-generated")
	msg.SetGenHeader(gomail.HeaderXAutoResponseSuppress, "All")
	if m.UnsubscribeURL != "" {
		msg.SetGenHeader(gomail.HeaderListUnsubscribe, "<"+m.UnsubscribeURL+">")
		msg.SetGenHeader(gomail.HeaderListUnsubscribePost, "List-Unsubscribe=One-Click")
	}
	msg.SetBodyString(gomail.TypeTextPlain, m.Text)
	msg.SetCharset(gomail.CharsetUTF8)
	return msg, nil
}

// Send delivers one message over a fresh connection.
func (s *Sender) Send(ctx context.Context, r core.Recipient, m core.Message) error {
	msg, err := s.buildMessage(r, m, time.Now())
	if err != nil {
		return errors.New("email: build message failed")
	}
	opts := []gomail.Option{gomail.WithPort(s.cfg.Port), gomail.WithTimeout(30 * time.Second)}
	switch s.cfg.TLS {
	case "tls":
		opts = append(opts, gomail.WithSSL(), gomail.WithTLSPolicy(gomail.TLSMandatory))
	case "starttls":
		opts = append(opts, gomail.WithTLSPolicy(gomail.TLSMandatory))
	default:
		opts = append(opts, gomail.WithTLSPolicy(gomail.NoTLS))
	}
	if s.cfg.User != "" {
		opts = append(opts, gomail.WithSMTPAuth(gomail.SMTPAuthAutoDiscover),
			gomail.WithUsername(s.cfg.User), gomail.WithPassword(s.cfg.Password))
	}
	c, err := gomail.NewClient(s.cfg.Host, opts...)
	if err != nil {
		return errors.New("email: client setup failed")
	}
	if err := c.DialAndSendWithContext(ctx, msg); err != nil {
		return fmt.Errorf("email: send failed (%s)", classify(err))
	}
	return nil
}

// classify reduces a go-mail error to a coarse reason. The error text itself
// can contain the recipient address and must not be logged or returned.
func classify(err error) string {
	var se *gomail.SendError
	if errors.As(err, &se) {
		switch se.Reason {
		case gomail.ErrSMTPMailFrom:
			return "mail from"
		case gomail.ErrSMTPRcptTo:
			return "rcpt"
		case gomail.ErrSMTPData, gomail.ErrSMTPDataClose:
			return "data"
		}
		return "send"
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return "timeout"
	}
	if strings.Contains(strings.ToLower(err.Error()), "auth") {
		return "auth"
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "dial" {
		return "dial"
	}
	return "connection"
}
