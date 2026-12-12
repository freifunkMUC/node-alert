package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

// The federation reads one export of a freifunk-map-modern instance
// (GET /api/federation/export, version 1): per-source status and the nodes of
// every healthy source. Each exported source becomes a source of Multi, with
// all per-source guards. Gateways are not exported; no personal data is.

var exportIDRe = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

type exportDoc struct {
	Version     int    `json:"version"`
	GeneratedAt string `json:"generated_at"`
	Sources     []struct {
		ID            string   `json:"id"`
		Community     string   `json:"community"`
		Keys          []string `json:"keys"`
		Name          string   `json:"name"`
		OK            bool     `json:"ok"`
		LastSuccess   *string  `json:"last_success"`
		DataTimestamp *string  `json:"data_timestamp"`
		Error         string   `json:"error"`
	} `json:"sources"`
	Nodes []struct {
		NodeID   string `json:"node_id"`
		Hostname string `json:"hostname"`
		Domain   string `json:"domain"`
		LastSeen string `json:"lastseen"`
		Source   string `json:"source"`
	} `json:"nodes"`
}

// fetchExport downloads the export (gzip is negotiated by the HTTP transport).
func (m *Multi) fetchExport(ctx context.Context) (doc *exportDoc, nv validators, notModified bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, m.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.cfg.Export.URL, nil)
	if err != nil {
		return nil, m.exportVal, false, errors.New("export: invalid request")
	}
	req.Header.Set("User-Agent", "node-alert")
	if v := m.exportVal; v.etag != "" || v.lastModified != "" {
		if v.etag != "" {
			req.Header.Set("If-None-Match", v.etag)
		}
		if v.lastModified != "" {
			req.Header.Set("If-Modified-Since", v.lastModified)
		}
	}
	c := m.cfg.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, m.exportVal, false, fmt.Errorf("export: %w", ctx.Err())
		}
		return nil, m.exportVal, false, errors.New("export: request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotModified && (m.exportVal.etag != "" || m.exportVal.lastModified != ""):
		return nil, m.exportVal, true, nil
	case resp.StatusCode != http.StatusOK:
		return nil, m.exportVal, false, fmt.Errorf("export: unexpected status %d", resp.StatusCode)
	}
	var d exportDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&d); err != nil {
		return nil, m.exportVal, false, fmt.Errorf("export: decode: %w", err)
	}
	if d.Version != 1 {
		return nil, m.exportVal, false, fmt.Errorf("export: unsupported version %d", d.Version)
	}
	gen, _, err := parseLenient(d.GeneratedAt)
	if err != nil {
		return nil, m.exportVal, false, errors.New("export: missing or bad generated_at")
	}
	m.exportGen = gen
	return &d, validators{resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")}, false, nil
}

// refreshExport fetches the export when due and updates the federation
// sources; if it cannot be read or its producer is stuck (generated_at too
// old), all of them are held as export_failed.
func (m *Multi) refreshExport(ctx context.Context, explicit map[string]bool) {
	now := m.cfg.Now()
	due := m.exportAt.IsZero() || now.Sub(m.exportAt) >= m.cfg.FederationInterval
	var fetchErr error
	if due {
		m.exportAt = now
		doc, nv, notModified, err := m.fetchExport(ctx)
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return
			}
			fetchErr = err
		case notModified:
		case now.Sub(m.exportGen) > m.cfg.StaleAfter+m.cfg.FederationInterval:
			fetchErr = fmt.Errorf("export: generated_at is stale (age %s)", now.Sub(m.exportGen).Round(time.Second))
		default:
			m.exportVal = nv
			m.exportErr = nil
			m.applyExport(doc, explicit)
		}
		if fetchErr != nil {
			m.exportErr = fetchErr
		} else if notModified {
			m.exportErr = nil
		}
	}
	err := m.exportErr
	if err == nil && !m.exportGen.IsZero() && now.Sub(m.exportGen) > m.cfg.StaleAfter+m.cfg.FederationInterval {
		err = fmt.Errorf("export: generated_at is stale (age %s)", now.Sub(m.exportGen).Round(time.Second))
	}
	for _, st := range m.states {
		switch {
		case !st.fed:
		case err != nil:
			st.fail(core.HeldExportFailed, err)
		case st.errCode == core.HeldExportFailed:
			st.err, st.errCode = nil, ""
		}
	}
}

func lowerSet(l []string) map[string]bool {
	set := make(map[string]bool, len(l))
	for _, k := range l {
		set[strings.ToLower(strings.TrimSpace(k))] = true
	}
	return set
}

// errClass keeps the coarse error class of the export (timeout, status_503, ...).
func errClass(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 || b.Len() > 32 {
		return "other"
	}
	return b.String()
}

// skipOnce logs a skipped export source when its reason is new or changed.
func (m *Multi) skipOnce(id, reason string) {
	if m.skipped[id] != reason {
		m.skipped[id] = reason
		m.cfg.Log.Info("export source skipped", "source", id, "reason", reason)
	}
}

func (m *Multi) applyExport(doc *exportDoc, explicit map[string]bool) {
	inc, exc := lowerSet(m.cfg.Export.Include), lowerSet(m.cfg.Export.Exclude)
	byID := map[string][]int{}
	for i, n := range doc.Nodes {
		byID[n.Source] = append(byID[n.Source], i)
	}
	present := map[string]bool{}
	for _, src := range doc.Sources {
		if !exportIDRe.MatchString(src.ID) {
			m.skipOnce(src.ID, "invalid source id")
			continue
		}
		if explicit[src.ID] {
			m.skipOnce(src.ID, "explicit source with the same key")
			continue
		}
		keys := append([]string{src.Community}, src.Keys...)
		skip, included, clash := false, len(inc) == 0, ""
		for _, k := range keys {
			k = strings.ToLower(k)
			if explicit[k] {
				clash = k
			}
			skip = skip || exc[k]
			included = included || inc[k]
		}
		if clash != "" {
			m.skipOnce(src.ID, "explicit source "+clash)
			continue
		}
		if skip || !included {
			continue
		}
		delete(m.skipped, src.ID)
		present[src.ID] = true
		st := m.states[src.ID]
		if st == nil || !st.fed {
			st = &state{fed: true, code: initialCode}
			m.states[src.ID] = st
		}
		st.spec = Spec{Key: src.ID, Name: core.CleanHostname(src.Name), URL: m.cfg.Export.URL, Community: strings.ToLower(src.Community)}
		if !src.OK {
			st.fail(core.HeldFetchFailed, fmt.Errorf("source fetch failed in the export (%s)", errClass(src.Error)))
			continue
		}
		// Only the document's own timestamp is a usable clock: last_success of a
		// frozen source would make its old data look fresh.
		var ts time.Time
		if src.DataTimestamp != nil {
			ts, _, _ = parseLenient(*src.DataTimestamp)
		}
		if ts.IsZero() {
			st.fail(core.HeldParseError, errors.New("no data timestamp"))
			continue
		}
		snap := core.Snapshot{Timestamp: ts, Nodes: make(map[string]core.Node, len(byID[src.ID]))}
		x := newExtra()
		for _, i := range byID[src.ID] {
			n := doc.Nodes[i]
			id := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(n.NodeID), ":", ""))
			if !nodeIDRe.MatchString(id) {
				x.invalid++
				continue
			}
			seen, naive, err := parseLenient(n.LastSeen)
			switch {
			case err != nil:
				x.unusable[id] = true
			case naive:
				x.naive[id] = true
			}
			snap.Nodes[id] = core.Node{ID: id, Hostname: core.CleanHostname(n.Hostname), Domain: core.CleanHostname(n.Domain), LastSeen: seen}
		}
		m.accept(st, snap, x)
	}
	for k, st := range m.states {
		if st.fed && !present[k] {
			delete(m.states, k)
		}
	}
}
