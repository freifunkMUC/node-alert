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
	url    string
	client *http.Client
}

// New returns a Fetcher; a nil client means http.DefaultClient.
func New(url string, client *http.Client) *Fetcher {
	if client == nil {
		client = http.DefaultClient
	}
	return &Fetcher{url: url, client: client}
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

// validators are the cache validators of the last successful response.
type validators struct{ etag, lastModified string }

// Fetch downloads and parses the data.
func (f *Fetcher) Fetch(ctx context.Context) (core.Snapshot, error) {
	snap, _, _, err := f.get(ctx, validators{})
	return snap, err
}

// get is Fetch with a conditional request; notModified is true on 304.
func (f *Fetcher) get(ctx context.Context, v validators) (snap core.Snapshot, nv validators, notModified bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return core.Snapshot{}, v, false, errors.New("source: invalid request")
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
			return core.Snapshot{}, v, false, ctx.Err()
		}
		return core.Snapshot{}, v, false, errors.New("source: request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified && (v.etag != "" || v.lastModified != "") {
		return core.Snapshot{}, v, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return core.Snapshot{}, v, false, fmt.Errorf("source: unexpected status %d", resp.StatusCode)
	}
	snap, err = parse(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return core.Snapshot{}, v, false, err
	}
	return snap, validators{resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")}, false, nil
}

func parse(r io.Reader) (core.Snapshot, error) {
	var doc rawDoc
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return core.Snapshot{}, fmt.Errorf("source: decode: %w", err)
	}
	if doc.Timestamp == "" {
		if doc.UpdatedAt != "" {
			return parseNodelist(doc)
		}
		return core.Snapshot{}, errors.New("source: missing timestamp")
	}
	ts, err := parseTime(doc.Timestamp)
	if err != nil {
		return core.Snapshot{}, fmt.Errorf("source: bad timestamp: %w", err)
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
			continue
		}
		seen, err := parseTime(n.LastSeen)
		if err != nil {
			skipped++
			continue
		}
		snap.Nodes[n.NodeID] = core.Node{
			ID: n.NodeID, Hostname: core.CleanHostname(n.Hostname), Domain: core.CleanHostname(n.Domain), MAC: cleanMAC(n.MAC), LastSeen: seen,
			Stats: nodeStats(n),
		}
	}
	snap.Mesh = meshNeighbours(doc, snap.Nodes, gateways)
	snap.Links = knownLinks(doc, snap.Nodes)
	slog.Debug("source: parsed", "nodes", len(snap.Nodes), "skipped", skipped)
	return snap, nil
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

// offlineLastSeen is how long before updated_at a nodelist node without
// lastcontact is placed, so that it counts as clearly offline.
const offlineLastSeen = 30 * 24 * time.Hour

// parseNodelist maps a nodelist.json document (api.freifunk.net schema). It
// carries no statistics or links; ids that are no hex node ids are skipped.
func parseNodelist(doc rawDoc) (core.Snapshot, error) {
	ts, err := parseTime(doc.UpdatedAt)
	if err != nil {
		return core.Snapshot{}, fmt.Errorf("source: bad updated_at: %w", err)
	}
	snap := core.Snapshot{Timestamp: ts, Nodes: make(map[string]core.Node, len(doc.Nodes))}
	skipped := 0
	for _, n := range doc.Nodes {
		raw, _ := n.ID.(string)
		id := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), ":", ""))
		if !nodeIDRe.MatchString(id) {
			skipped++
			continue
		}
		online, lastcontact := false, ""
		if n.Status != nil {
			online, _ = n.Status.Online.(bool)
			lastcontact, _ = n.Status.Lastcontact.(string)
		}
		seen, err := parseTime(lastcontact)
		switch {
		case err == nil:
		case online:
			seen = ts
		default:
			seen = ts.Add(-offlineLastSeen)
		}
		snap.Nodes[id] = core.Node{ID: id, Hostname: core.CleanHostname(n.Name), LastSeen: seen}
	}
	slog.Debug("source: parsed nodelist", "nodes", len(snap.Nodes), "skipped", skipped)
	return snap, nil
}
