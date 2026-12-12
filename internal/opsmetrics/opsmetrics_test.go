package opsmetrics

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

type fakeStore struct {
	core.Store
	stats core.StoreStats
	err   error
}

func (f fakeStore) Stats(context.Context) (core.StoreStats, error) { return f.stats, f.err }

func scrape(t *testing.T, r *Registry, st core.Store) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	r.Handler(st).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rec.Code, rec.Body.String()
}

func TestOutput(t *testing.T) {
	r := New()
	r.Send("email", "offline", SendOK)
	r.Send("email", "offline", SendOK)
	r.Send("telegram", "online", SendTimeout)
	at := time.Unix(1700000000, 0)
	r.Cycle(CycleOK, at)
	r.Cycle(CycleFetchError, at.Add(time.Minute))
	r.Data(at, 42)
	r.Evaluated(7, States{Online: 4, Offline: 3, Sent: 1, Suppressed: 1, Pending: 1}, 2, true, true)
	st := fakeStore{stats: core.StoreStats{Subscribers: map[core.Channel]int{core.ChannelEmail: 5}, Subscriptions: 9, Pending: 2, ScrapeTokens: 1}}
	code, body := scrape(t, r, st)
	if code != 200 {
		t.Fatal(code)
	}
	for _, want := range []string{
		`node_alert_sends_total{channel="email",kind="offline",result="ok"} 2`,
		`node_alert_sends_total{channel="telegram",kind="online",result="timeout"} 1`,
		`node_alert_cycles_total{result="ok"} 1`,
		`node_alert_cycles_total{result="fetch_error"} 1`,
		`node_alert_cycles_total{result="stale"} 0`,
		`node_alert_last_cycle_timestamp_seconds 1.70000006e+09`,
		`node_alert_last_successful_cycle_timestamp_seconds 1.7e+09`,
		`node_alert_data_timestamp_seconds 1.7e+09`,
		`node_alert_snapshot_nodes 42`,
		`node_alert_subscribed_nodes 7`,
		`node_alert_states{state="pending"} 1`,
		`node_alert_states{state="online"} 4`,
		`node_alert_mass_outage_active{scope="domain"} 2`,
		`node_alert_mass_outage_active{scope="global"} 1`,
		`node_alert_warmup 0`,
		`node_alert_subscribers{channel="email"} 5`,
		`node_alert_subscriptions 9`,
		`node_alert_pending_requests 2`,
		`node_alert_scrape_tokens 1`,
		`node_alert_build_info{version="devel"} 1`,
		`# TYPE node_alert_sends_total counter`,
		`node_alert_process_start_time_seconds `,
		`node_alert_go_goroutines `,
		`node_alert_go_memstats_heap_alloc_bytes `,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
}

func TestStoreError(t *testing.T) {
	code, body := scrape(t, New(), fakeStore{err: errors.New("secret detail")})
	if code != http.StatusInternalServerError || strings.Contains(body, "secret") {
		t.Fatal(code, body)
	}
}

func TestNilRegistry(t *testing.T) {
	var r *Registry
	r.Send("a", "b", SendOK)
	r.Cycle(CycleOK, time.Now())
	r.Data(time.Now(), 1)
	r.Evaluated(1, States{}, 0, false, true)
	if code, _ := scrape(t, r, fakeStore{}); code != 200 {
		t.Fatal(code)
	}
}

func TestFirmwareMetrics(t *testing.T) {
	r := New()
	if _, body := scrape(t, r, fakeStore{}); strings.Contains(body, "node_alert_firmware") {
		t.Error("firmware metrics exported although the feature never ran")
	}
	at := time.Unix(1700000000, 0)
	r.Firmware("parker", true, at)
	r.Firmware("parker", false, at.Add(time.Hour))
	r.FirmwareStates(Updates{Current: 3, Available: 2, Unknown: 1})
	_, body := scrape(t, r, fakeStore{})
	for _, want := range []string{
		`node_alert_firmware_fetches_total{branch="parker",result="ok"} 1`,
		`node_alert_firmware_fetches_total{branch="parker",result="error"} 1`,
		`node_alert_firmware_manifest_fetch_timestamp_seconds{branch="parker"} 1.7e+09`,
		`node_alert_firmware_nodes{status="available"} 2`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
}

func TestSourceMetricsOnlyWithSeveralSources(t *testing.T) {
	r := New()
	_, out := scrape(t, r, fakeStore{})
	if strings.Contains(out, "node_alert_sources") || strings.Contains(out, "node_alert_held_nodes") {
		t.Error("single mode must not emit source metrics")
	}
	r.SourceHealth(200, 190, map[string]int{"stale": 7, "fetch_failed": 3})
	r.HeldNodes(3, 1)
	_, out = scrape(t, r, fakeStore{})
	for _, want := range []string{`node_alert_sources{state="total"} 200`, `node_alert_sources{state="held"} 10`, `node_alert_held_nodes{reason="source_unknown"} 1`, `node_alert_held_sources{reason="stale"} 7`, `node_alert_held_sources{reason="cap"} 0`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}
