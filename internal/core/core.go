// Package core holds the domain types and the interfaces shared by all packages.
package core

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sort"
	"time"
)

// Channel names a notification channel.
type Channel string

const (
	ChannelEmail    Channel = "email"
	ChannelTelegram Channel = "telegram"
	ChannelMatrix   Channel = "matrix"
	ChannelWebhook  Channel = "webhook"
	ChannelNtfy     Channel = "ntfy"
)

// ErrNotFound is returned by Store lookups that find nothing (or only expired rows).
var ErrNotFound = errors.New("not found")

// ErrLimit is returned when a subscriber would exceed the node limit.
var ErrLimit = errors.New("node limit exceeded")

// ErrInvalidAddress wraps address validation failures; the message is shown to the user.
var ErrInvalidAddress = errors.New("invalid address")

// Recipient is where a channel delivers messages.
type Recipient struct {
	Channel Channel
	Address string // email address, Telegram chat id, Matrix user id, webhook or ntfy topic URL
	RoomID  string // Matrix: direct-message room with the user
	Secret  string // webhook: HMAC-SHA256 key for the signature header
}

// Subscriber is a verified recipient.
type Subscriber struct {
	ID int64
	Recipient
	ManageToken string // secret for the manage page and one-click unsubscribe
	CreatedAt   time.Time
	VerifiedAt  time.Time
	// NotifyUpdates opts in to firmware update notices for all of the
	// subscriber's nodes (default off).
	NotifyUpdates bool
}

// Pending is an unconfirmed subscription request.
type Pending struct {
	Token string
	Recipient
	NodeIDs   []string
	CreatedAt time.Time
	ExpiresAt time.Time
	// NotifyUpdates is applied to the subscriber on confirmation (never switched off).
	NotifyUpdates bool
}

// Node is one node as seen in the map data.
type Node struct {
	ID       string // e.g. "aa0000000001"
	Hostname string
	Domain   string // mesh domain/segment, may be empty
	MAC      string // e.g. "aa:00:00:00:00:01", may be empty
	Source   string // source (community) key; empty with a single unnamed source
	// Community is the display name of the source (federation directory name),
	// empty if unknown; messages fall back to Source.
	Community string
	LastSeen  time.Time
	Stats     *NodeStats // nil when the data has no statistics for the node
}

// NodeStats are the statistics a node reports (public map data).
type NodeStats struct {
	BootTime           time.Time // zero if unknown
	Load1              float64
	MemoryUsage        float64 // ratio 0..1
	RootfsUsage        float64 // ratio 0..1
	Clients            int
	ClientsWifi24      int
	ClientsWifi5       int
	ClientsOther       int
	Model              string
	FirmwareBase       string
	FirmwareRelease    string
	AutoupdaterEnabled bool
	AutoupdaterBranch  string
}

// Link is a mesh or VPN link between two nodes.
type Link struct {
	Source, Target string
	Type           string // "wifi", "other" (cable), "vpn", ...
	SourceTP       int    // throughput reported by the source, 0 if unknown
	TargetTP       int
}

// StoreStats are counts for operational metrics.
type StoreStats struct {
	Subscribers   map[Channel]int
	Subscriptions int
	Pending       int
	ScrapeTokens  int
}

// Snapshot is one parsed fetch of the map data.
type Snapshot struct {
	Timestamp time.Time       // generation time from the data, not fetch time
	Nodes     map[string]Node // keyed by Node.ID
	// Mesh holds direct mesh neighbours (WiFi/cable links between non-gateway
	// nodes, VPN uplinks excluded), keyed by node id.
	Mesh  map[string][]string
	Links []Link // all links between known nodes
	// Sources is set (possibly empty) when the data merges several sources and
	// nil with a single unnamed source. Timestamp is then the fetch time of the
	// cycle and every LastSeen is shifted onto it, see source.Multi.
	Sources map[string]SourceInfo
	// HeldNodes lists nodes of healthy sources whose time is unusable (empty or
	// unparsable): they are kept, but their state must not change.
	HeldNodes map[string]bool
}

// SourceInfo describes one source of a merged snapshot.
type SourceInfo struct {
	Name string // display name, e.g. the community name; may be empty
	// Community is the community key (federation); several sources of one
	// community share it. Empty: the source key itself.
	Community string
	Held      bool // data unusable this cycle: node states must not change
	Nodes     int  // nodes the source contributed
	// Reason is one of the Held* codes while Held.
	Reason string
	// Unusable counts nodes without a usable last-seen time, InvalidIDs the
	// entries skipped for an invalid node id.
	Unusable, InvalidIDs int
	// Timestamp is the generation time of the source's data (its own clock);
	// zero if it never delivered any.
	Timestamp time.Time
}

// Reasons a source is held.
const (
	HeldFetchFailed  = "fetch_failed"
	HeldParseError   = "parse_error"
	HeldStale        = "stale"
	HeldFuture       = "future"
	HeldRejected     = "rejected"      // node count drop or id overlap too low
	HeldCap          = "cap"           // node limits of the federation
	HeldExportFailed = "export_failed" // the federation export could not be read
)

// HeldReasons lists all Held* codes.
var HeldReasons = []string{HeldFetchFailed, HeldParseError, HeldStale, HeldFuture, HeldRejected, HeldCap, HeldExportFailed}

// Multi reports whether the snapshot merges several named sources.
func (s *Snapshot) Multi() bool { return s != nil && s.Sources != nil }

// Group returns the community key of a source, falling back to the source key.
func (s *Snapshot) Group(key string) string {
	if c := s.Sources[key].Community; c != "" {
		return c
	}
	return key
}

// SourceLabel returns the display name of a source, falling back to its key.
func (s *Snapshot) SourceLabel(key string) string {
	if key == "" {
		return ""
	}
	if n := s.Sources[key].Name; n != "" {
		return n
	}
	return key
}

// MeshPartners returns the other nodes of id's mesh cloud, sorted by id;
// at most limit entries when limit > 0.
func (s *Snapshot) MeshPartners(id string, limit int) []string {
	if s == nil || len(s.Mesh[id]) == 0 {
		return nil
	}
	seen := map[string]bool{id: true}
	queue := []string{id}
	var out []string
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nb := range s.Mesh[cur] {
			if !seen[nb] {
				seen[nb] = true
				out = append(out, nb)
				queue = append(queue, nb)
			}
		}
	}
	sort.Strings(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// AlertState records what was sent for the current offline period of a node.
type AlertState int

const (
	AlertNone       AlertState = 0 // node online, or offline without notification yet
	AlertSent       AlertState = 1 // offline notification sent; send recovery when back
	AlertSuppressed AlertState = 2 // offline during a mass outage; alerted later if still offline after it
	AlertPending    AlertState = 3 // offline, but no delivery succeeded yet; retried next cycle
)

// NodeState is the persisted state of a subscribed node.
type NodeState struct {
	NodeID    string
	Hostname  string
	Domain    string // last known domain, for nodes missing from the data
	Source    string // last known source key; empty if never seen in multi mode
	Online    bool
	Alert     AlertState
	ChangedAt time.Time // time of the last online/offline transition
	Attempts  int       // failed delivery cycles while AlertPending or retrying
	// Retry lists subscribers whose last RetryKind message (offline/online)
	// failed while others succeeded; resent each cycle until delivered.
	Retry     []int64
	RetryKind EventKind
}

// UpdateInfo is the result of a firmware check for one node.
type UpdateInfo struct {
	Current   string    // release the node runs, e.g. "v2026.11.3-parker16"
	Available string    // newest release for the node; empty if it is up to date
	Branch    string    // autoupdater branch the manifest belongs to
	Released  time.Time // generation time of that manifest
}

// UpdateChecker decides whether a newer firmware exists for a node.
type UpdateChecker interface {
	// Check returns known=false whenever it is not certain (unknown model,
	// unparsable version, no fresh manifest); nothing is reported then.
	Check(n Node) (info UpdateInfo, known bool)
}

// NoticeKey identifies one subscriber's subscription to a node.
type NoticeKey struct {
	SubscriberID int64
	NodeID       string
}

// EventKind is the type of a message.
type EventKind string

const (
	EventVerify  EventKind = "verify"
	EventOffline EventKind = "offline"
	EventOnline  EventKind = "online"
	EventTest    EventKind = "test"
	EventUpdate  EventKind = "update"
)

// Message is a rendered notification; every channel can deliver it as is.
type Message struct {
	Kind           EventKind
	Subject        string      // short, used as email subject
	Text           string      // plain text, complete with links
	Node           *Node       // set for offline/online/update
	Update         *UpdateInfo // set for update
	Since          time.Time   // offline/online: start of the offline period
	ActionURL      string      // verify: confirm page; otherwise manage page
	UnsubscribeURL string      // one-click unsubscribe (RFC 8058, POST); empty for verify
}

// Sender delivers messages over one channel.
type Sender interface {
	Channel() Channel
	// ValidateAddress checks user input and returns the normalised address.
	// Errors wrap ErrInvalidAddress and carry a message fit for the user.
	ValidateAddress(ctx context.Context, address string) (string, error)
	// Prepare runs once before the verify message, e.g. Matrix opens a DM room
	// and sets r.RoomID. A no-op for most channels.
	Prepare(ctx context.Context, r *Recipient) error
	Send(ctx context.Context, r Recipient, m Message) error
	// Forget runs after a subscriber is deleted, e.g. Matrix leaves the room.
	Forget(ctx context.Context, r Recipient) error
}

// DeepLinker is implemented by channels that verify via a link the user opens
// in the messenger (Telegram) instead of a message sent to an address.
type DeepLinker interface {
	DeepLink(token string) string
}

// SnapshotProvider gives the latest map data (nil before the first fetch).
type SnapshotProvider interface {
	Latest() *Snapshot
}

// Store persists subscribers, pending requests and node state.
// All methods are safe for concurrent use.
type Store interface {
	CreatePending(ctx context.Context, p Pending) error
	// GetPending returns ErrNotFound for unknown or expired tokens.
	GetPending(ctx context.Context, token string) (Pending, error)
	// CountPendingForAddress counts requests for that address created at or after since.
	CountPendingForAddress(ctx context.Context, ch Channel, address string, since time.Time) (int, error)
	// ConfirmPending atomically turns a pending request into a verified subscriber:
	// address overrides the pending address if non-empty (Telegram chat id);
	// an existing subscriber with the same channel+address is reused (it keeps its
	// ManageToken; RoomID/Secret are only filled where empty), otherwise a new one
	// gets manageToken. All NodeIDs are added (duplicates ignored); the pending row
	// is deleted. Returns ErrNotFound for unknown or expired tokens, and ErrLimit
	// (changing nothing) if the subscriber would end up with more than maxNodes nodes.
	ConfirmPending(ctx context.Context, token, address, manageToken string, now time.Time, maxNodes int) (Subscriber, error)
	// DeleteExpiredPending deletes expired requests and returns them (Token empty),
	// so channels can clean up, e.g. Matrix rooms no subscriber uses.
	DeleteExpiredPending(ctx context.Context, now time.Time) ([]Pending, error)

	SubscriberByManageToken(ctx context.Context, token string) (Subscriber, error)
	// RotateManageToken replaces the subscriber's manage token; old links stop working.
	RotateManageToken(ctx context.Context, subscriberID int64, newToken string) (Subscriber, error)
	SubscriberByAddress(ctx context.Context, ch Channel, address string) (Subscriber, error)
	// DeleteSubscriber removes the subscriber, its subscriptions and all pending
	// requests for the same channel and address (old confirm links stop working).
	DeleteSubscriber(ctx context.Context, id int64) error
	// NodeIDs lists a subscriber's nodes, sorted.
	NodeIDs(ctx context.Context, subscriberID int64) ([]string, error)
	// AddSubscription returns ErrLimit if the subscriber already has maxNodes nodes.
	AddSubscription(ctx context.Context, subscriberID int64, nodeID string, now time.Time, maxNodes int) error
	RemoveSubscription(ctx context.Context, subscriberID int64, nodeID string) error
	SubscribersForNode(ctx context.Context, nodeID string) ([]Subscriber, error)
	// SubscribedNodeIDs lists every node with at least one subscriber, sorted.
	SubscribedNodeIDs(ctx context.Context) ([]string, error)

	// SetScrapeToken stores only an HMAC of token as the subscriber's single
	// Prometheus scrape token, replacing an older one.
	SetScrapeToken(ctx context.Context, subscriberID int64, token string, now time.Time) error
	DeleteScrapeToken(ctx context.Context, subscriberID int64) error
	// ScrapeTokenCreated returns when the token was set, zero time if none.
	ScrapeTokenCreated(ctx context.Context, subscriberID int64) (time.Time, error)
	SubscriberByScrapeToken(ctx context.Context, token string) (Subscriber, error)
	Stats(ctx context.Context) (StoreStats, error)

	NodeStates(ctx context.Context) (map[string]NodeState, error)
	PutNodeState(ctx context.Context, s NodeState) error
	// SetNotifyUpdates switches the firmware update opt-in of a subscriber.
	SetNotifyUpdates(ctx context.Context, subscriberID int64, on bool) error
	// UpdateNotices returns the firmware version last announced per subscription.
	UpdateNotices(ctx context.Context) (map[NoticeKey]string, error)
	// UpdateOptIns returns the subscriptions whose subscriber opted in to
	// firmware notices; cheap (no decryption), used to skip nodes nobody wants.
	UpdateOptIns(ctx context.Context) (map[NoticeKey]bool, error)
	// PutUpdateNotice records that version was announced (or given up on).
	PutUpdateNotice(ctx context.Context, k NoticeKey, version string, now time.Time) error
	// PruneNodeStates deletes state rows of nodes nobody subscribes to.
	PruneNodeStates(ctx context.Context) (int, error)

	Close() error
}

// NewToken returns 32 random bytes as unpadded base64url (43 characters,
// valid as a Telegram deep-link payload).
func NewToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
