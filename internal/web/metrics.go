package web

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
	"github.com/freifunkMUC/node-alert/internal/promtext"
)

const (
	authFailLimit  = 10
	authFailWindow = 10 * time.Minute
	scrapeLimit    = 30
	scrapeWindow   = time.Minute
)

// bearer extracts the token of an "Authorization: Bearer" header.
func bearer(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (s *server) metrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	now := s.now()
	ip := s.clientIP(r)
	// Validate the token first: a valid token is not affected by failures of
	// the client key; only invalid attempts are counted and answered with 429.
	invalid := func() {
		if s.authFails.blocked(ip, now) {
			w.Header().Set("Retry-After", strconv.Itoa(int(authFailWindow.Seconds())))
			plain(w, 429, "too many failed attempts")
			return
		}
		s.authFails.allow(ip, now) // records the failure
		w.Header().Set("WWW-Authenticate", "Bearer")
		plain(w, 401, "unauthorized")
	}
	tok := bearer(r)
	if tok == "" {
		invalid()
		return
	}
	sub, err := s.st.SubscriberByScrapeToken(r.Context(), tok)
	if errors.Is(err, core.ErrNotFound) {
		invalid()
		return
	}
	if err != nil {
		s.log.Error("scrape token lookup", "err", err)
		plain(w, 500, "internal error")
		return
	}
	if !s.scrapes.allow(strconv.FormatInt(sub.ID, 10), now) {
		w.Header().Set("Retry-After", "60")
		plain(w, 429, "rate limit exceeded")
		return
	}
	ids, err := s.st.NodeIDs(r.Context(), sub.ID)
	if err != nil {
		s.log.Error("scrape node ids", "err", err)
		plain(w, 500, "internal error")
		return
	}
	snap := s.snaps.Latest()
	if snap == nil {
		plain(w, 503, "no snapshot")
		return
	}
	var buf bytes.Buffer
	s.writeMetrics(promtext.New(&buf), snap, ids)
	w.Header().Set("Content-Type", promtext.ContentType)
	_, _ = w.Write(buf.Bytes())
}

// linksOf returns the links of node id (self-links excluded) through an index
// built once per snapshot.
func (s *server) linksOf(snap *core.Snapshot, id string) []core.Link {
	s.idxMu.Lock()
	if s.linkSnap != snap {
		idx := make(map[string][]core.Link)
		for _, l := range snap.Links {
			if l.Source == l.Target {
				continue
			}
			idx[l.Source] = append(idx[l.Source], l)
			idx[l.Target] = append(idx[l.Target], l)
		}
		s.linkSnap, s.links = snap, idx
	}
	idx := s.links
	s.idxMu.Unlock()
	return idx[id]
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func (s *server) writeMetrics(p *promtext.Writer, snap *core.Snapshot, ids []string) {
	const g = "gauge"
	sorted := append([]string(nil), ids...)
	sort.Strings(sorted)
	subscribed := make(map[string]bool, len(ids))
	for _, id := range sorted {
		subscribed[id] = true
	}
	p.Sample("freifunk_node_data_timestamp_seconds", g, "Generation time of the map data.", nil, float64(snap.Timestamp.Unix()))
	for _, id := range sorted {
		n, ok := snap.Nodes[id]
		if !ok {
			p.Sample("freifunk_node_up", g, "1 if the node was seen recently, else 0.", promtext.Labels{"node_id": id, "hostname": "", "domain": ""}, 0)
			continue
		}
		base := promtext.Labels{"node_id": id, "hostname": core.CleanHostname(n.Hostname), "domain": n.Domain}
		with := func(kv ...string) promtext.Labels {
			l := promtext.Labels{}
			for k, v := range base {
				l[k] = v
			}
			for i := 0; i+1 < len(kv); i += 2 {
				l[kv[i]] = kv[i+1]
			}
			return l
		}
		online := s.online(snap, n)
		p.Sample("freifunk_node_up", g, "1 if the node was seen recently, else 0.", base, b2f(online))
		p.Sample("freifunk_node_last_seen_timestamp_seconds", g, "Time the node was last seen.", base, float64(n.LastSeen.Unix()))
		if st := n.Stats; st != nil {
			if online && !st.BootTime.IsZero() {
				p.Sample("freifunk_node_uptime_seconds", g, "Seconds since the node booted.", base, snap.Timestamp.Sub(st.BootTime).Seconds())
			}
			p.Sample("freifunk_node_clients", g, "Connected clients by band.", with("band", "wifi24"), float64(st.ClientsWifi24))
			p.Sample("freifunk_node_clients", g, "Connected clients by band.", with("band", "wifi5"), float64(st.ClientsWifi5))
			p.Sample("freifunk_node_clients", g, "Connected clients by band.", with("band", "other"), float64(st.ClientsOther))
			p.Sample("freifunk_node_clients_total", g, "Connected clients in total.", base, float64(st.Clients))
			p.Sample("freifunk_node_load1", g, "1-minute load average.", base, st.Load1)
			p.Sample("freifunk_node_memory_usage_ratio", g, "Memory usage, 0..1.", base, st.MemoryUsage)
			p.Sample("freifunk_node_rootfs_usage_ratio", g, "Root filesystem usage, 0..1.", base, st.RootfsUsage)
			p.Sample("freifunk_node_info", g, "Node model and firmware; value is always 1.", with(
				"model", st.Model, "firmware_base", st.FirmwareBase, "firmware_release", st.FirmwareRelease,
				"autoupdater_enabled", strconv.FormatBool(st.AutoupdaterEnabled), "autoupdater_branch", st.AutoupdaterBranch), 1)
		}
		if s.cfg.Updates != nil {
			if info, known := s.cfg.Updates.Check(n); known {
				p.Sample("freifunk_node_update_available", g, "1 if a newer firmware than the node runs is available, else 0.", base, b2f(info.Available != ""))
			}
		}
		for _, l := range s.linksOf(snap, id) {
			peer, tp := l.Target, l.SourceTP
			if l.Target == id {
				peer, tp = l.Source, l.TargetTP
			}
			if tp == 0 {
				continue
			}
			p.Sample("freifunk_node_link_throughput", g, "Link throughput reported by this node.",
				with("peer_id", peer, "peer_hostname", core.CleanHostname(snap.Nodes[peer].Hostname), "type", l.Type), float64(tp))
		}
	}
}

// --- manage page: Prometheus section ---

const alertRule = `groups:
  - name: freifunk-nodes
    rules:
      - alert: FreifunkNodeOffline
        expr: freifunk_node_up == 0
        for: 15m
        labels:
          severity: warning
        annotations:
          summary: "Freifunk-Knoten {{ $labels.hostname }} ({{ $labels.node_id }}) ist offline"
`

func (s *server) scrapeConfig() string {
	scheme, host, prefix := "https", "alert.example.org", ""
	if u, err := url.Parse(s.texts.URLs.Base); err == nil && u.Host != "" {
		scheme, host, prefix = u.Scheme, u.Host, strings.TrimRight(u.Path, "/")
	}
	return fmt.Sprintf(`scrape_configs:
  - job_name: freifunk-nodes
    scheme: %s
    metrics_path: %s/metrics
    scrape_interval: 60s
    authorization:
      credentials_file: /etc/prometheus/freifunk-nodes.token
    static_configs:
      - targets: ["%s"]
`, scheme, prefix, host)
}

func (s *server) manageScrape(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.subscriberFor(w, r)
	if !ok {
		return
	}
	tok := core.NewToken()
	if err := s.st.SetScrapeToken(r.Context(), sub.ID, tok, s.now()); err != nil {
		s.serverError(w, r, "set scrape token", err)
		return
	}
	s.log.Info("scrape token set", "subscriber", sub.ID)
	s.render(w, 200, "scrape", "Prometheus-Token", map[string]any{
		"Token": sub.ManageToken, "ScrapeToken": tok, "ScrapeConfig": s.scrapeConfig(), "AlertRule": alertRule,
	})
}

func (s *server) manageScrapeDelete(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.subscriberFor(w, r)
	if !ok {
		return
	}
	if err := s.st.DeleteScrapeToken(r.Context(), sub.ID); err != nil {
		s.serverError(w, r, "delete scrape token", err)
		return
	}
	s.log.Info("scrape token revoked", "subscriber", sub.ID)
	http.Redirect(w, r, manageURL(sub.ManageToken, "scrape-revoked"), http.StatusSeeOther)
}
