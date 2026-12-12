// Package store implements core.Store on SQLite (pure Go, no CGO).
package store

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	_ "modernc.org/sqlite" // driver

	"github.com/freifunkMUC/node-alert/internal/core"
)

// SQLite is a core.Store backed by a SQLite database file.
type SQLite struct {
	db   *sql.DB
	keys Keys
}

var _ core.Store = (*SQLite)(nil)

var migrations = []string{
	// version 1. Personal data is AES-GCM encrypted (BLOB, see crypto.go); *_idx
	// columns are keyed hashes for lookups. Node ids and timestamps are public map data.
	`CREATE TABLE meta (
	key   TEXT PRIMARY KEY,
	value BLOB NOT NULL
);
CREATE TABLE subscribers (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	channel        TEXT NOT NULL,
	address        BLOB,
	address_idx    BLOB NOT NULL,
	room_id        BLOB,
	secret         BLOB,
	manage_token   BLOB,
	manage_idx     BLOB NOT NULL UNIQUE,
	created_at     INTEGER NOT NULL,
	verified_at    INTEGER
);
CREATE UNIQUE INDEX subscribers_channel_address ON subscribers (channel, address_idx);
CREATE TABLE subscriptions (
	subscriber_id INTEGER NOT NULL REFERENCES subscribers (id) ON DELETE CASCADE,
	node_id       TEXT NOT NULL,
	created_at    INTEGER NOT NULL,
	PRIMARY KEY (subscriber_id, node_id)
);
CREATE INDEX subscriptions_node ON subscriptions (node_id);
CREATE TABLE pending (
	token_idx   BLOB PRIMARY KEY,
	channel     TEXT NOT NULL,
	address     BLOB,
	address_idx BLOB NOT NULL,
	room_id     BLOB,
	secret      BLOB,
	node_ids    TEXT NOT NULL,
	created_at  INTEGER NOT NULL,
	expires_at  INTEGER NOT NULL
);
CREATE INDEX pending_address ON pending (channel, address_idx, created_at);
CREATE TABLE node_state (
	node_id    TEXT PRIMARY KEY,
	hostname   TEXT NOT NULL DEFAULT '',
	online     INTEGER NOT NULL,
	alert      INTEGER NOT NULL DEFAULT 0,
	changed_at INTEGER,
	domain     TEXT NOT NULL DEFAULT '',
	attempts   INTEGER NOT NULL DEFAULT 0,
	retry      TEXT NOT NULL DEFAULT '[]',
	retry_kind TEXT NOT NULL DEFAULT ''
);
CREATE TABLE scrape_tokens (
	subscriber_id INTEGER PRIMARY KEY REFERENCES subscribers (id) ON DELETE CASCADE,
	token_idx     BLOB NOT NULL UNIQUE,
	created_at    INTEGER NOT NULL
);`,
	// version 2: firmware update notices (opt-in flag, last announced version per subscription).
	`ALTER TABLE subscribers ADD COLUMN notify_updates INTEGER NOT NULL DEFAULT 0;
ALTER TABLE pending ADD COLUMN notify_updates INTEGER NOT NULL DEFAULT 0;
CREATE TABLE update_notices (
	subscriber_id INTEGER NOT NULL REFERENCES subscribers (id) ON DELETE CASCADE,
	node_id       TEXT NOT NULL,
	version       TEXT NOT NULL,
	notified_at   INTEGER NOT NULL,
	PRIMARY KEY (subscriber_id, node_id)
);`,
	// version 3: source (community) key of a node, empty with a single unnamed source.
	`ALTER TABLE node_state ADD COLUMN source TEXT NOT NULL DEFAULT '';`,
}

const keyCheckField = "meta.keycheck"

// Open opens (and creates/migrates) the database at path. Personal data is
// encrypted with keys; opening an existing database with other keys fails.
func Open(path string, keys Keys) (*SQLite, error) {
	if !keys.valid() {
		return nil, errors.New("open database: missing keys")
	}
	if err := secureFile(path); err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	q := url.Values{}
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(ON)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Add("_pragma", "secure_delete(ON)")
	dsn := (&url.URL{Scheme: "file", Opaque: escapePath(path), RawQuery: q.Encode()}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(1)
	s := &SQLite{db: db, keys: keys}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.checkKey(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// secureFile creates path with mode 0600 or tightens an existing file to it.
func secureFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// checkKey stores an encrypted constant on first use and verifies it afterwards.
func (s *SQLite) checkKey(ctx context.Context) error {
	var blob []byte
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'keycheck'`).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) {
		v, err := s.keys.seal(keyCheckField, "node-alert")
		if err != nil {
			return err
		}
		_, err = s.db.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES ('keycheck', ?)`, v)
		return err
	}
	if err != nil {
		return err
	}
	if v, err := s.keys.open(keyCheckField, blob); err != nil || v != "node-alert" {
		return errors.New("wrong DATA_KEY: database cannot be decrypted")
	}
	return nil
}

// escapePath keeps '?' and '#' in file names from being read as URI syntax.
func escapePath(p string) string {
	u := url.URL{Path: p}
	return u.EscapedPath()
}

func (s *SQLite) migrate(ctx context.Context) error {
	var v int
	if err := s.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&v); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if v > len(migrations) {
		return fmt.Errorf("database schema version %d is newer than supported %d", v, len(migrations))
	}
	for i := v; i < len(migrations); i++ {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Close closes the database.
func (s *SQLite) Close() error { return s.db.Close() }

func toUnix(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.Unix()
}

func fromUnix(n sql.NullInt64) time.Time {
	if !n.Valid || n.Int64 == 0 {
		return time.Time{}
	}
	return time.Unix(n.Int64, 0).UTC()
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return core.ErrNotFound
	}
	return err
}

// subAAD binds a subscriber ciphertext to its column, channel and address_idx, so rows cannot be swapped.
func subAAD(col, ch string, addrIdx []byte) string {
	return "subscribers." + col + "\x00" + ch + "\x00" + string(addrIdx)
}

// pendAAD binds a pending ciphertext to its column and token_idx.
func pendAAD(col string, tokenIdx []byte) string {
	return "pending." + col + "\x00" + string(tokenIdx)
}

const subCols = `id, channel, address, address_idx, room_id, secret, manage_token, created_at, verified_at, notify_updates`

type scanner interface{ Scan(dest ...any) error }

func (s *SQLite) scanSubscriber(r scanner) (core.Subscriber, error) {
	var (
		sub                 core.Subscriber
		ch                  string
		addr, addrIdx, room []byte
		secret, manage      []byte
		created, verified   sql.NullInt64
		notify              int
	)
	if err := r.Scan(&sub.ID, &ch, &addr, &addrIdx, &room, &secret, &manage, &created, &verified, &notify); err != nil {
		return core.Subscriber{}, err
	}
	var err error
	if sub.Address, err = s.keys.open(subAAD("address", ch, addrIdx), addr); err != nil {
		return core.Subscriber{}, err
	}
	if !hmac.Equal(s.keys.addressIdx(ch, sub.Address), addrIdx) {
		return core.Subscriber{}, errDecrypt
	}
	if sub.RoomID, err = s.keys.open(subAAD("room_id", ch, addrIdx), room); err != nil {
		return core.Subscriber{}, err
	}
	if sub.Secret, err = s.keys.open(subAAD("secret", ch, addrIdx), secret); err != nil {
		return core.Subscriber{}, err
	}
	if sub.ManageToken, err = s.keys.open(subAAD("manage_token", ch, addrIdx), manage); err != nil {
		return core.Subscriber{}, err
	}
	sub.Channel = core.Channel(ch)
	sub.CreatedAt = fromUnix(created)
	sub.VerifiedAt = fromUnix(verified)
	sub.NotifyUpdates = notify != 0
	return sub, nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *SQLite) CreatePending(ctx context.Context, p core.Pending) error {
	ids := p.NodeIDs
	if ids == nil {
		ids = []string{}
	}
	nodes, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	tokIdx := s.keys.pendingIdx(p.Token)
	addr, err := s.keys.seal(pendAAD("address", tokIdx), p.Address)
	if err != nil {
		return err
	}
	room, err := s.keys.seal(pendAAD("room_id", tokIdx), p.RoomID)
	if err != nil {
		return err
	}
	secret, err := s.keys.seal(pendAAD("secret", tokIdx), p.Secret)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO pending (token_idx, channel, address, address_idx, room_id, secret, node_ids, created_at, expires_at, notify_updates)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tokIdx, string(p.Channel), addr, s.keys.addressIdx(string(p.Channel), p.Address),
		room, secret, string(nodes), p.CreatedAt.Unix(), p.ExpiresAt.Unix(), b2i(p.NotifyUpdates))
	if err != nil {
		return fmt.Errorf("create pending: %w", err)
	}
	return nil
}

// scanPending decodes a pending row; the token is not stored, so the caller's is returned.
func (s *SQLite) scanPending(r scanner, token string) (core.Pending, error) {
	var (
		p                core.Pending
		ch, nodes        string
		tokIdx           []byte
		addr, room, sec  []byte
		created, expires int64
		notify           int
	)
	if err := r.Scan(&tokIdx, &ch, &addr, &room, &sec, &nodes, &created, &expires, &notify); err != nil {
		return core.Pending{}, err
	}
	var err error
	if p.Address, err = s.keys.open(pendAAD("address", tokIdx), addr); err != nil {
		return core.Pending{}, err
	}
	if p.RoomID, err = s.keys.open(pendAAD("room_id", tokIdx), room); err != nil {
		return core.Pending{}, err
	}
	if p.Secret, err = s.keys.open(pendAAD("secret", tokIdx), sec); err != nil {
		return core.Pending{}, err
	}
	p.Token = token
	p.Channel = core.Channel(ch)
	if err := json.Unmarshal([]byte(nodes), &p.NodeIDs); err != nil {
		return core.Pending{}, fmt.Errorf("decode pending node ids: %w", err)
	}
	p.CreatedAt = time.Unix(created, 0).UTC()
	p.ExpiresAt = time.Unix(expires, 0).UTC()
	p.NotifyUpdates = notify != 0
	return p, nil
}

const pendingCols = `token_idx, channel, address, room_id, secret, node_ids, created_at, expires_at, notify_updates`

func (s *SQLite) GetPending(ctx context.Context, token string) (core.Pending, error) {
	p, err := s.scanPending(s.db.QueryRowContext(ctx,
		`SELECT `+pendingCols+` FROM pending WHERE token_idx = ? AND expires_at > ?`,
		s.keys.pendingIdx(token), time.Now().Unix()), token)
	if err != nil {
		return core.Pending{}, notFound(err)
	}
	return p, nil
}

func (s *SQLite) CountPendingForAddress(ctx context.Context, ch core.Channel, address string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM pending WHERE channel = ? AND address_idx = ? AND created_at >= ?`,
		string(ch), s.keys.addressIdx(string(ch), address), since.Unix()).Scan(&n)
	return n, err
}

func (s *SQLite) ConfirmPending(ctx context.Context, token, address, manageToken string, now time.Time, maxNodes int) (core.Subscriber, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return core.Subscriber{}, err
	}
	defer func() { _ = tx.Rollback() }()

	p, err := s.scanPending(tx.QueryRowContext(ctx,
		`SELECT `+pendingCols+` FROM pending WHERE token_idx = ? AND expires_at > ?`,
		s.keys.pendingIdx(token), now.Unix()), token)
	if err != nil {
		return core.Subscriber{}, notFound(err)
	}
	if address != "" {
		p.Address = address
	}
	ch := string(p.Channel)
	addrIdx := s.keys.addressIdx(ch, p.Address)

	sub, err := s.scanSubscriber(tx.QueryRowContext(ctx,
		`SELECT `+subCols+` FROM subscribers WHERE channel = ? AND address_idx = ?`, ch, addrIdx))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		enc, err := s.sealSubscriber(ch, addrIdx, p.Address, p.RoomID, p.Secret, manageToken)
		if err != nil {
			return core.Subscriber{}, err
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO subscribers (channel, address, address_idx, room_id, secret, manage_token, manage_idx, created_at, verified_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			ch, enc[0], addrIdx, enc[1], enc[2], enc[3], s.keys.manageIdx(manageToken), now.Unix(), now.Unix())
		if err != nil {
			return core.Subscriber{}, fmt.Errorf("insert subscriber: %w", err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return core.Subscriber{}, err
		}
		sub = core.Subscriber{
			ID:          id,
			Recipient:   core.Recipient{Channel: p.Channel, Address: p.Address, RoomID: p.RoomID, Secret: p.Secret},
			ManageToken: manageToken,
			CreatedAt:   now.UTC().Truncate(time.Second),
			VerifiedAt:  now.UTC().Truncate(time.Second),
		}
	case err != nil:
		return core.Subscriber{}, err
	default:
		if sub.RoomID == "" && p.RoomID != "" {
			sub.RoomID = p.RoomID
		}
		if sub.Secret == "" && p.Secret != "" {
			sub.Secret = p.Secret
		}
		enc, err := s.sealSubscriber(ch, addrIdx, "", sub.RoomID, sub.Secret, "")
		if err != nil {
			return core.Subscriber{}, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE subscribers SET room_id = ?, secret = ? WHERE id = ?`,
			enc[1], enc[2], sub.ID); err != nil {
			return core.Subscriber{}, err
		}
	}

	if p.NotifyUpdates && !sub.NotifyUpdates {
		if _, err := tx.ExecContext(ctx, `UPDATE subscribers SET notify_updates = 1 WHERE id = ?`, sub.ID); err != nil {
			return core.Subscriber{}, err
		}
		sub.NotifyUpdates = true
	}

	if maxNodes > 0 {
		have, err := s.txStrings(ctx, tx, `SELECT node_id FROM subscriptions WHERE subscriber_id = ?`, sub.ID)
		if err != nil {
			return core.Subscriber{}, err
		}
		union := map[string]struct{}{}
		for _, n := range have {
			union[n] = struct{}{}
		}
		for _, n := range p.NodeIDs {
			union[n] = struct{}{}
		}
		if len(union) > maxNodes {
			return core.Subscriber{}, core.ErrLimit
		}
	}
	for _, n := range p.NodeIDs {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO subscriptions (subscriber_id, node_id, created_at) VALUES (?, ?, ?)`,
			sub.ID, n, now.Unix()); err != nil {
			return core.Subscriber{}, err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM pending WHERE token_idx = ?`, s.keys.pendingIdx(token)); err != nil {
		return core.Subscriber{}, err
	}
	if err := tx.Commit(); err != nil {
		return core.Subscriber{}, err
	}
	return sub, nil
}

// txStrings runs a single-column string query inside tx.
func (s *SQLite) txStrings(ctx context.Context, tx *sql.Tx, q string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// sealSubscriber encrypts address, room id, secret and manage token (in that order).
func (s *SQLite) sealSubscriber(ch string, addrIdx []byte, address, room, secret, manage string) ([4]any, error) {
	var out [4]any
	for i, f := range []struct{ col, v string }{
		{"address", address}, {"room_id", room},
		{"secret", secret}, {"manage_token", manage},
	} {
		v, err := s.keys.seal(subAAD(f.col, ch, addrIdx), f.v)
		if err != nil {
			return out, err
		}
		out[i] = v
	}
	return out, nil
}

func (s *SQLite) DeleteExpiredPending(ctx context.Context, now time.Time) ([]core.Pending, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT `+pendingCols+` FROM pending WHERE expires_at <= ? ORDER BY created_at`, now.Unix())
	if err != nil {
		return nil, err
	}
	var out []core.Pending
	for rows.Next() {
		p, err := s.scanPending(rows, "")
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()
	if _, err := tx.ExecContext(ctx, `DELETE FROM pending WHERE expires_at <= ?`, now.Unix()); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *SQLite) SubscriberByManageToken(ctx context.Context, token string) (core.Subscriber, error) {
	sub, err := s.scanSubscriber(s.db.QueryRowContext(ctx,
		`SELECT `+subCols+` FROM subscribers WHERE manage_idx = ?`, s.keys.manageIdx(token)))
	if err != nil {
		return core.Subscriber{}, notFound(err)
	}
	return sub, nil
}

// RotateManageToken replaces manage_token and manage_idx in one statement.
func (s *SQLite) RotateManageToken(ctx context.Context, id int64, newToken string) (core.Subscriber, error) {
	var ch string
	var addrIdx []byte
	err := s.db.QueryRowContext(ctx, `SELECT channel, address_idx FROM subscribers WHERE id = ?`, id).Scan(&ch, &addrIdx)
	if err != nil {
		return core.Subscriber{}, notFound(err)
	}
	enc, err := s.keys.seal(subAAD("manage_token", ch, addrIdx), newToken)
	if err != nil {
		return core.Subscriber{}, err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE subscribers SET manage_token = ?, manage_idx = ? WHERE id = ? AND address_idx = ?`,
		enc, s.keys.manageIdx(newToken), id, addrIdx)
	if err != nil {
		return core.Subscriber{}, fmt.Errorf("rotate manage token: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return core.Subscriber{}, core.ErrNotFound
	}
	return s.SubscriberByManageToken(ctx, newToken)
}

func (s *SQLite) SubscriberByAddress(ctx context.Context, ch core.Channel, address string) (core.Subscriber, error) {
	sub, err := s.scanSubscriber(s.db.QueryRowContext(ctx,
		`SELECT `+subCols+` FROM subscribers WHERE channel = ? AND address_idx = ?`,
		string(ch), s.keys.addressIdx(string(ch), address)))
	if err != nil {
		return core.Subscriber{}, notFound(err)
	}
	return sub, nil
}

func (s *SQLite) DeleteSubscriber(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var ch string
	var idx []byte
	if err := tx.QueryRowContext(ctx, `SELECT channel, address_idx FROM subscribers WHERE id = ?`, id).Scan(&ch, &idx); err != nil {
		return notFound(err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM pending WHERE channel = ? AND address_idx = ?`, ch, idx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM subscribers WHERE id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLite) strings(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *SQLite) NodeIDs(ctx context.Context, subscriberID int64) ([]string, error) {
	return s.strings(ctx, `SELECT node_id FROM subscriptions WHERE subscriber_id = ? ORDER BY node_id`, subscriberID)
}

func (s *SQLite) AddSubscription(ctx context.Context, subscriberID int64, nodeID string, now time.Time, maxNodes int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM subscriptions WHERE subscriber_id = ? AND node_id = ?`,
		subscriberID, nodeID).Scan(&n); err != nil {
		return fmt.Errorf("add subscription: %w", err)
	}
	if n > 0 {
		return nil
	}
	if maxNodes > 0 {
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM subscriptions WHERE subscriber_id = ?`,
			subscriberID).Scan(&n); err != nil {
			return fmt.Errorf("add subscription: %w", err)
		}
		if n >= maxNodes {
			return core.ErrLimit
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO subscriptions (subscriber_id, node_id, created_at) VALUES (?, ?, ?)`,
		subscriberID, nodeID, now.Unix()); err != nil {
		return fmt.Errorf("add subscription: %w", err)
	}
	return tx.Commit()
}

func (s *SQLite) RemoveSubscription(ctx context.Context, subscriberID int64, nodeID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM subscriptions WHERE subscriber_id = ? AND node_id = ?`, subscriberID, nodeID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM update_notices WHERE subscriber_id = ? AND node_id = ?`, subscriberID, nodeID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLite) SetNotifyUpdates(ctx context.Context, subscriberID int64, on bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE subscribers SET notify_updates = ? WHERE id = ?`, b2i(on), subscriberID)
	return err
}

func (s *SQLite) UpdateNotices(ctx context.Context) (map[core.NoticeKey]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT subscriber_id, node_id, version FROM update_notices`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[core.NoticeKey]string{}
	for rows.Next() {
		var k core.NoticeKey
		var v string
		if err := rows.Scan(&k.SubscriberID, &k.NodeID, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

func (s *SQLite) UpdateOptIns(ctx context.Context) (map[core.NoticeKey]bool, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT x.subscriber_id, x.node_id FROM subscriptions x JOIN subscribers s ON s.id = x.subscriber_id WHERE s.notify_updates = 1`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[core.NoticeKey]bool{}
	for rows.Next() {
		var k core.NoticeKey
		if err := rows.Scan(&k.SubscriberID, &k.NodeID); err != nil {
			return nil, err
		}
		out[k] = true
	}
	return out, rows.Err()
}

// PutUpdateNotice only writes for existing subscriptions, so a subscriber
// removed meanwhile leaves no row behind.
func (s *SQLite) PutUpdateNotice(ctx context.Context, k core.NoticeKey, version string, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO update_notices (subscriber_id, node_id, version, notified_at)
		 SELECT subscriber_id, node_id, ?, ? FROM subscriptions WHERE subscriber_id = ? AND node_id = ?
		 ON CONFLICT(subscriber_id, node_id) DO UPDATE SET version = excluded.version, notified_at = excluded.notified_at`,
		version, now.Unix(), k.SubscriberID, k.NodeID)
	return err
}

func (s *SQLite) SubscribersForNode(ctx context.Context, nodeID string) ([]core.Subscriber, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT s.id, s.channel, s.address, s.address_idx, s.room_id, s.secret, s.manage_token, s.created_at, s.verified_at, s.notify_updates
		 FROM subscribers s JOIN subscriptions x ON x.subscriber_id = s.id
		 WHERE x.node_id = ? ORDER BY s.id`, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []core.Subscriber
	for rows.Next() {
		sub, err := s.scanSubscriber(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

func (s *SQLite) SubscribedNodeIDs(ctx context.Context) ([]string, error) {
	return s.strings(ctx, `SELECT DISTINCT node_id FROM subscriptions ORDER BY node_id`)
}

func (s *SQLite) NodeStates(ctx context.Context) (map[string]core.NodeState, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT node_id, hostname, domain, source, online, alert, changed_at, attempts, retry, retry_kind FROM node_state`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]core.NodeState{}
	for rows.Next() {
		var (
			st      core.NodeState
			online  int
			alert   int
			changed sql.NullInt64
			retry   string
			kind    string
		)
		if err := rows.Scan(&st.NodeID, &st.Hostname, &st.Domain, &st.Source, &online, &alert, &changed, &st.Attempts, &retry, &kind); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(retry), &st.Retry); err != nil {
			return nil, fmt.Errorf("node state %s: bad retry list: %w", st.NodeID, err)
		}
		if len(st.Retry) == 0 {
			st.Retry = nil
		}
		st.RetryKind = core.EventKind(kind)
		st.Online = online != 0
		st.Alert = core.AlertState(alert)
		st.ChangedAt = fromUnix(changed)
		out[st.NodeID] = st
	}
	return out, rows.Err()
}

func (s *SQLite) PutNodeState(ctx context.Context, st core.NodeState) error {
	online := 0
	if st.Online {
		online = 1
	}
	retry := st.Retry
	if retry == nil {
		retry = []int64{}
	}
	rj, err := json.Marshal(retry)
	if err != nil {
		return fmt.Errorf("put node state: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO node_state (node_id, hostname, domain, source, online, alert, changed_at, attempts, retry, retry_kind) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(node_id) DO UPDATE SET hostname = excluded.hostname, domain = excluded.domain, source = excluded.source, online = excluded.online,
		   alert = excluded.alert, changed_at = excluded.changed_at, attempts = excluded.attempts,
		   retry = excluded.retry, retry_kind = excluded.retry_kind`,
		st.NodeID, st.Hostname, st.Domain, st.Source, online, int(st.Alert), toUnix(st.ChangedAt), st.Attempts, string(rj), string(st.RetryKind))
	if err != nil {
		return fmt.Errorf("put node state: %w", err)
	}
	return nil
}

func (s *SQLite) PruneNodeStates(ctx context.Context) (int, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM node_state WHERE node_id NOT IN (SELECT node_id FROM subscriptions)`)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

func (s *SQLite) SetScrapeToken(ctx context.Context, subscriberID int64, token string, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO scrape_tokens (subscriber_id, token_idx, created_at) VALUES (?, ?, ?)
		 ON CONFLICT (subscriber_id) DO UPDATE SET token_idx = excluded.token_idx, created_at = excluded.created_at`,
		subscriberID, s.keys.scrapeIdx(token), now.Unix())
	if err != nil {
		return fmt.Errorf("set scrape token: %w", err)
	}
	return nil
}

func (s *SQLite) DeleteScrapeToken(ctx context.Context, subscriberID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM scrape_tokens WHERE subscriber_id = ?`, subscriberID)
	return err
}

func (s *SQLite) ScrapeTokenCreated(ctx context.Context, subscriberID int64) (time.Time, error) {
	var created sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT created_at FROM scrape_tokens WHERE subscriber_id = ?`, subscriberID).Scan(&created)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return fromUnix(created), nil
}

func (s *SQLite) SubscriberByScrapeToken(ctx context.Context, token string) (core.Subscriber, error) {
	sub, err := s.scanSubscriber(s.db.QueryRowContext(ctx,
		`SELECT s.id, s.channel, s.address, s.address_idx, s.room_id, s.secret, s.manage_token, s.created_at, s.verified_at, s.notify_updates
		 FROM subscribers s JOIN scrape_tokens t ON t.subscriber_id = s.id WHERE t.token_idx = ?`,
		s.keys.scrapeIdx(token)))
	if err != nil {
		return core.Subscriber{}, notFound(err)
	}
	return sub, nil
}

func (s *SQLite) Stats(ctx context.Context) (core.StoreStats, error) {
	st := core.StoreStats{Subscribers: map[core.Channel]int{}}
	rows, err := s.db.QueryContext(ctx, `SELECT channel, COUNT(*) FROM subscribers GROUP BY channel`)
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var ch string
		var n int
		if err := rows.Scan(&ch, &n); err != nil {
			_ = rows.Close()
			return st, err
		}
		st.Subscribers[core.Channel(ch)] = n
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return st, err
	}
	_ = rows.Close()
	err = s.db.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM subscriptions),
		(SELECT COUNT(*) FROM pending WHERE expires_at > ?),
		(SELECT COUNT(*) FROM scrape_tokens)`, time.Now().Unix()).Scan(&st.Subscriptions, &st.Pending, &st.ScrapeTokens)
	return st, err
}
