// Package source fetches and parses meshviewer.json and nodelist.json, from
// one URL (Fetcher) or merged from several communities (Multi).
package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

const maxBody = 64 << 20

var (
	nodeIDRe = regexp.MustCompile(`^[0-9a-f]{12,32}$`)
	macRe    = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)
)

// cleanMAC returns the lower-cased MAC, or "" if it is malformed.
func cleanMAC(s string) string {
	s = strings.ToLower(s)
	if !macRe.MatchString(s) {
		return ""
	}
	return s
}

// Fetcher downloads meshviewer.json from a fixed URL.
type Fetcher struct {
	url     string
	client  *http.Client
	limit   int64 // body limit, default maxBody
	lenient bool  // Multi: tolerant times, nodes with unusable times are kept (see parseExtra)
}

// statusError is a non-200 response.
type statusError struct{ code int }

func (e *statusError) Error() string { return fmt.Sprintf("source: unexpected status %d", e.code) }

// parseError is a response that could not be parsed or was rejected as implausible.
type parseError struct{ err error }

func (e *parseError) Error() string { return e.err.Error() }
func (e *parseError) Unwrap() error { return e.err }

// New returns a Fetcher; a nil client means http.DefaultClient.
func New(url string, client *http.Client) *Fetcher {
	if client == nil {
		client = http.DefaultClient
	}
	return &Fetcher{url: url, client: client, limit: maxBody}
}

type rawNode struct {
	NodeID    string `json:"node_id"`
	Hostname  string `json:"hostname"`
	Domain    string `json:"domain"`
	MAC       string `json:"mac"`
	LastSeen  string `json:"lastseen"`
	IsGateway bool   `json:"is_gateway"`

	Uptime        *string  `json:"uptime"`
	Loadavg       *float64 `json:"loadavg"`
	MemoryUsage   *float64 `json:"memory_usage"`
	RootfsUsage   *float64 `json:"rootfs_usage"`
	Clients       *int     `json:"clients"`
	ClientsWifi24 *int     `json:"clients_wifi24"`
	ClientsWifi5  *int     `json:"clients_wifi5"`
	ClientsOther  *int     `json:"clients_other"`
	Model         *string  `json:"model"`
	Firmware      *struct {
		Base    *string `json:"base"`
		Release *string `json:"release"`
	} `json:"firmware"`
	Autoupdater *struct {
		Enabled *bool   `json:"enabled"`
		Branch  *string `json:"branch"`
	} `json:"autoupdater"`

	// nodelist.json
	ID     any    `json:"id"`
	Name   string `json:"name"`
	Status *struct {
		Online      any `json:"online"`
		Lastcontact any `json:"lastcontact"`
	} `json:"status"`
}

type rawDoc struct {
	Timestamp string    `json:"timestamp"`
	UpdatedAt string    `json:"updated_at"` // nodelist.json
	Nodes     []rawNode `json:"nodes"`
	Links     []struct {
		Type     string   `json:"type"`
		Source   string   `json:"source"`
		Target   string   `json:"target"`
		SourceTP *float64 `json:"source_tp"`
		TargetTP *float64 `json:"target_tp"`
	} `json:"links"`
}

// parseTime accepts "2006-01-02T15:04:05+0100" and RFC 3339.
func parseTime(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02T15:04:05Z0700", s)
}

// naiveLayouts are timestamps without a zone (fractions are accepted when parsing).
var naiveLayouts = []string{"2006-01-02T15:04:05", "2006-01-02 15:04:05"}

// parseLenient also accepts fractional seconds (RFC 3339 and Z0700 style)
// and timestamps without a zone, which are read as UTC and reported naive.
func parseLenient(s string) (t time.Time, naive bool, err error) {
	s = strings.TrimSpace(s)
	if t, err = parseTime(s); err == nil {
		return t, false, nil
	}
	for _, l := range naiveLayouts {
		if t, err = time.Parse(l, s); err == nil {
			return t, true, nil
		}
	}
	return time.Time{}, false, errors.New("bad time")
}

// parseExtra reports what lenient parsing found besides the snapshot.
type parseExtra struct {
	naive    map[string]bool // ids whose time had no zone (read as UTC)
	unusable map[string]bool // ids kept but without a usable time
	invalid  int             // entries skipped for an invalid node id
}

func newExtra() *parseExtra {
	return &parseExtra{naive: map[string]bool{}, unusable: map[string]bool{}}
}

// Offsets of naive times (a zone of the source) are only trusted within these bounds.
const (
	minNaiveOffset = 30 * time.Minute
	maxNaiveOffset = 14 * time.Hour
)

// naiveOffset estimates the zone offset of a source's naive times: the newest
// of them should be about the snapshot time. Returns 0 when they look like UTC.
func naiveOffset(nodes map[string]core.Node, naive map[string]bool, ts time.Time) time.Duration {
	var newest time.Time
	for id := range naive {
		if n, ok := nodes[id]; ok && n.LastSeen.After(newest) {
			newest = n.LastSeen
		}
	}
	if newest.IsZero() {
		return 0
	}
	d := ts.Sub(newest)
	if a := d.Abs(); a < minNaiveOffset || a > maxNaiveOffset {
		return 0
	}
	return d.Round(15 * time.Minute)
}

// validators are the cache validators of the last successful response.
type validators struct{ etag, lastModified string }

// Fetch downloads and parses the data.
func (f *Fetcher) Fetch(ctx context.Context) (core.Snapshot, error) {
	snap, _, _, _, err := f.get(ctx, validators{})
	return snap, err
}

// get is Fetch with a conditional request; notModified is true on 304.
func (f *Fetcher) get(ctx context.Context, v validators) (snap core.Snapshot, x *parseExtra, nv validators, notModified bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return core.Snapshot{}, nil, v, false, errors.New("source: invalid request")
	}
	req.Header.Set("User-Agent", "node-alert")
	if v.etag != "" {
		req.Header.Set("If-None-Match", v.etag)
	}
	if v.lastModified != "" {
		req.Header.Set("If-Modified-Since", v.lastModified)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		// url.Error would repeat the URL; keep only the cause.
		if ctx.Err() != nil {
			return core.Snapshot{}, nil, v, false, ctx.Err()
		}
		return core.Snapshot{}, nil, v, false, errors.New("source: request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified && (v.etag != "" || v.lastModified != "") {
		return core.Snapshot{}, nil, v, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return core.Snapshot{}, nil, v, false, &statusError{resp.StatusCode}
	}
	snap, x, err = parseDoc(io.LimitReader(resp.Body, f.limit), f.lenient)
	if err != nil {
		return core.Snapshot{}, nil, v, false, &parseError{err}
	}
	return snap, x, validators{resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")}, false, nil
}

func parse(r io.Reader) (core.Snapshot, error) {
	snap, _, err := parseDoc(r, false)
	return snap, err
}

// parseDoc parses meshviewer.json or nodelist.json; lenient is for Multi.
func parseDoc(r io.Reader, lenient bool) (core.Snapshot, *parseExtra, error) {
	var doc rawDoc
	x := newExtra()
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return core.Snapshot{}, nil, fmt.Errorf("source: decode: %w", err)
	}
	timeOf := func(s string) (time.Time, bool, error) {
		if lenient {
			return parseLenient(s)
		}
		t, err := parseTime(s)
		return t, false, err
	}
	if doc.Timestamp == "" {
		if doc.UpdatedAt != "" {
			snap, err := parseNodelist(doc, lenient, x)
			return snap, x, err
		}
		return core.Snapshot{}, nil, errors.New("source: missing timestamp")
	}
	ts, _, err := timeOf(doc.Timestamp)
	if err != nil {
		return core.Snapshot{}, nil, fmt.Errorf("source: bad timestamp: %w", err)
	}
	snap := core.Snapshot{Timestamp: ts, Nodes: make(map[string]core.Node, len(doc.Nodes))}
	skipped := 0
	gateways := map[string]bool{}
	for _, n := range doc.Nodes {
		if n.IsGateway {
			gateways[n.NodeID] = true
		}
		if !nodeIDRe.MatchString(n.NodeID) {
			skipped++
			x.invalid++
			continue
		}
		seen, naive, err := timeOf(n.LastSeen)
		if err != nil {
			if !lenient {
				skipped++
				continue
			}
			x.unusable[n.NodeID] = true // kept, but its state must not change
		} else if naive {
			x.naive[n.NodeID] = true
		}
		snap.Nodes[n.NodeID] = core.Node{
			ID: n.NodeID, Hostname: core.CleanHostname(n.Hostname), Domain: core.CleanHostname(n.Domain), MAC: cleanMAC(n.MAC), LastSeen: seen,
			Stats: nodeStats(n),
		}
	}
	snap.Mesh = meshNeighbours(doc, snap.Nodes, gateways)
	snap.Links = knownLinks(doc, snap.Nodes)
	slog.Debug("source: parsed", "nodes", len(snap.Nodes), "skipped", skipped)
	return snap, x, nil
}

// meshNeighbours builds the adjacency of non-VPN links between known non-gateway nodes.
func meshNeighbours(doc rawDoc, nodes map[string]core.Node, gateways map[string]bool) map[string][]string {
	sets := map[string]map[string]bool{}
	add := func(a, b string) {
		if sets[a] == nil {
			sets[a] = map[string]bool{}
		}
		sets[a][b] = true
	}
	for _, l := range doc.Links {
		a, b := l.Source, l.Target
		if l.Type == "vpn" || a == b || gateways[a] || gateways[b] {
			continue
		}
		if _, ok := nodes[a]; !ok {
			continue
		}
		if _, ok := nodes[b]; !ok {
			continue
		}
		add(a, b)
		add(b, a)
	}
	mesh := make(map[string][]string, len(sets))
	for id, set := range sets {
		nb := make([]string, 0, len(set))
		for x := range set {
			nb = append(nb, x)
		}
		sort.Strings(nb)
		mesh[id] = nb
	}
	return mesh
}

// nodeStats returns nil when the node reports none of the statistics fields.
func nodeStats(n rawNode) *core.NodeStats {
	if n.Uptime == nil && n.Loadavg == nil && n.MemoryUsage == nil && n.RootfsUsage == nil &&
		n.Clients == nil && n.ClientsWifi24 == nil && n.ClientsWifi5 == nil && n.ClientsOther == nil &&
		n.Model == nil && n.Firmware == nil && n.Autoupdater == nil {
		return nil
	}
	st := &core.NodeStats{
		Load1:         deref(n.Loadavg),
		MemoryUsage:   deref(n.MemoryUsage),
		RootfsUsage:   deref(n.RootfsUsage),
		Clients:       deref(n.Clients),
		ClientsWifi24: deref(n.ClientsWifi24),
		ClientsWifi5:  deref(n.ClientsWifi5),
		ClientsOther:  deref(n.ClientsOther),
		Model:         core.CleanHostname(deref(n.Model)),
	}
	if n.Uptime != nil {
		if t, err := parseTime(*n.Uptime); err == nil {
			st.BootTime = t
		}
	}
	if n.Firmware != nil {
		st.FirmwareBase, st.FirmwareRelease = core.CleanHostname(deref(n.Firmware.Base)), core.CleanHostname(deref(n.Firmware.Release))
	}
	if n.Autoupdater != nil {
		st.AutoupdaterEnabled, st.AutoupdaterBranch = deref(n.Autoupdater.Enabled), core.CleanHostname(deref(n.Autoupdater.Branch))
	}
	return st
}

func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}

// knownLinks keeps links (VPN included) whose both ends are known nodes.
func knownLinks(doc rawDoc, nodes map[string]core.Node) []core.Link {
	var links []core.Link
	for _, l := range doc.Links {
		if _, ok := nodes[l.Source]; !ok {
			continue
		}
		if _, ok := nodes[l.Target]; !ok {
			continue
		}
		links = append(links, core.Link{
			Source: l.Source, Target: l.Target, Type: l.Type,
			SourceTP: int(math.Round(deref(l.SourceTP))), TargetTP: int(math.Round(deref(l.TargetTP))),
		})
	}
	return links
}

// minNodelistCheck is the node count from which a nodelist with too many
// unusable statuses (more than 20%) is rejected as a whole.
const minNodelistCheck = 10

// onlineValue reads status.online as bool, "true"/"false" (any case) or 1/0.
func onlineValue(v any) (online, ok bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	case float64:
		if x == 1 || x == 0 {
			return x == 1, true
		}
	}
	return false, false
}

// offlineLastSeen is how long before updated_at a nodelist node without
// lastcontact is placed, so that it counts as clearly offline.
const offlineLastSeen = 30 * 24 * time.Hour

// parseNodelist maps a nodelist.json document (api.freifunk.net schema). It
// carries no statistics or links; ids that are no hex node ids are skipped.
func parseNodelist(doc rawDoc, lenient bool, x *parseExtra) (core.Snapshot, error) {
	timeOf := func(s string) (time.Time, bool, error) {
		if lenient {
			return parseLenient(s)
		}
		t, err := parseTime(s)
		return t, false, err
	}
	ts, _, err := timeOf(doc.UpdatedAt)
	if err != nil {
		return core.Snapshot{}, fmt.Errorf("source: bad updated_at: %w", err)
	}
	snap := core.Snapshot{Timestamp: ts, Nodes: make(map[string]core.Node, len(doc.Nodes))}
	skipped, unusable := 0, 0
	for _, n := range doc.Nodes {
		raw, _ := n.ID.(string)
		id := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), ":", ""))
		if !nodeIDRe.MatchString(id) {
			skipped++
			x.invalid++
			continue
		}
		var online, hasOnline bool
		var lastcontact string
		if n.Status != nil {
			online, hasOnline = onlineValue(n.Status.Online)
			lastcontact, _ = n.Status.Lastcontact.(string)
		}
		seen, naive, err := timeOf(lastcontact)
		switch {
		case err == nil:
			if naive {
				x.naive[id] = true
			}
		case !hasOnline:
			unusable++ // neither a usable status nor a time: unknown, not offline
			continue
		case online:
			seen = ts
		default:
			seen = ts.Add(-offlineLastSeen)
		}
		snap.Nodes[id] = core.Node{ID: id, Hostname: core.CleanHostname(n.Name), LastSeen: seen}
	}
	if len(doc.Nodes) >= minNodelistCheck && 5*unusable > len(doc.Nodes) {
		return core.Snapshot{}, fmt.Errorf("source: nodelist: %d of %d nodes have no usable status", unusable, len(doc.Nodes))
	}
	slog.Debug("source: parsed nodelist", "nodes", len(snap.Nodes), "skipped", skipped)
	return snap, nil
}
