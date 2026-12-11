package web

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/freifunkMUC/node-alert/internal/core"
)

var ctx = context.Background()

type stubChecker struct{ info map[string]core.UpdateInfo }

func (c stubChecker) Check(n core.Node) (core.UpdateInfo, bool) {
	i, ok := c.info[n.ID]
	return i, ok
}

func withUpdates(c core.UpdateChecker) func(*Config) { return func(cfg *Config) { cfg.Updates = c } }

func TestUpdatesHiddenWhenDisabled(t *testing.T) {
	e := newEnv(t, nil)
	if b := e.code(t, "GET", "/search?q=alpha", nil, 200).Body.String(); strings.Contains(b, `name="updates"`) {
		t.Error("opt-in offered although the feature is off")
	}
	// The form value is ignored without the feature.
	form := sub("a@b.de", "aa0000000001")
	form.Set("updates", "1")
	e.code(t, "POST", "/subscribe", form, 200)
	for _, p := range e.st.pending {
		if p.NotifyUpdates {
			t.Error("opt-in stored with the feature off")
		}
	}
	e2 := newEnv(t, nil)
	loc := confirmed(t, e2)
	if b := e2.code(t, "GET", loc, nil, 200).Body.String(); strings.Contains(b, "Firmware-Hinweise") {
		t.Error("manage page shows the section")
	}
	e2.code(t, "POST", loc+"/updates", url.Values{"updates": {"on"}}, 404)
}

func TestUpdatesOptInRoundTrip(t *testing.T) {
	e := newEnv(t, withUpdates(stubChecker{}))
	if b := e.code(t, "GET", "/search?q=alpha", nil, 200).Body.String(); !strings.Contains(b, `name="updates"`) || strings.Contains(b, `name="updates" value="1" checked`) {
		t.Error("opt-in missing or pre-checked")
	}
	// Default: off.
	loc := confirmed(t, e)
	if sub, _ := e.st.SubscriberByManageToken(ctx, strings.TrimPrefix(loc, "/manage/")); sub.NotifyUpdates {
		t.Fatal("opted in by default")
	}
	b := e.code(t, "GET", loc, nil, 200).Body.String()
	if !strings.Contains(b, "Firmware-Hinweise") || !strings.Contains(b, "Einschalten") {
		t.Errorf("manage page: %s", b)
	}
	// Manage page toggles on and off.
	w := e.code(t, "POST", loc+"/updates", url.Values{"updates": {"on"}}, 303)
	if !strings.HasSuffix(w.Header().Get("Location"), "?m=updates-on") {
		t.Errorf("redirect %q", w.Header().Get("Location"))
	}
	if sub, _ := e.st.SubscriberByManageToken(ctx, strings.TrimPrefix(loc, "/manage/")); !sub.NotifyUpdates {
		t.Fatal("not switched on")
	}
	if b = e.code(t, "GET", loc+"?m=updates-on", nil, 200).Body.String(); !strings.Contains(b, "Ausschalten") || !strings.Contains(b, "eingeschaltet") {
		t.Errorf("manage page after on: %s", b)
	}
	e.code(t, "POST", loc+"/updates", url.Values{"updates": {"off"}}, 303)
	if sub, _ := e.st.SubscriberByManageToken(ctx, strings.TrimPrefix(loc, "/manage/")); sub.NotifyUpdates {
		t.Fatal("not switched off")
	}
	e.code(t, "POST", "/manage/unknown/updates", url.Values{"updates": {"on"}}, 404)
	e.code(t, "GET", loc+"/updates", nil, 404) // POST only
}

func TestUpdatesOptInAtSubscribe(t *testing.T) {
	e := newEnv(t, withUpdates(stubChecker{}))
	form := sub("a@b.de", "aa0000000001")
	form.Set("updates", "1")
	e.code(t, "POST", "/subscribe", form, 200)
	var tok string
	for k, p := range e.st.pending {
		tok = k
		if !p.NotifyUpdates {
			t.Fatal("pending lacks the opt-in")
		}
	}
	w := e.code(t, "POST", "/confirm/"+tok, nil, 303)
	if sub, _ := e.st.SubscriberByManageToken(ctx, strings.TrimPrefix(w.Header().Get("Location"), "/manage/")); !sub.NotifyUpdates {
		t.Error("opt-in lost on confirmation")
	}
}

func TestUpdateAvailableMetric(t *testing.T) {
	chk := stubChecker{info: map[string]core.UpdateInfo{
		"aa0000000001": {Current: "v1", Available: "v2"},
		"aabbccddeeff": {Current: "v2"},
	}}
	e := newEnv(t, withUpdates(chk))
	e.st.subs[1] = core.Subscriber{ID: 1, ManageToken: "m"}
	e.st.nodes[1] = map[string]bool{"aa0000000001": true, "aabbccddeeff": true, "001122334455": true}
	e.code(t, "POST", "/manage/m/scrape", nil, 200)
	var tok string
	for _, v := range e.st.scrape {
		tok = v.token
	}
	body := e.scrape(tok, "192.0.2.9").Body.String()
	for _, want := range []string{
		`freifunk_node_update_available{domain="",hostname="Alpha-Node",node_id="aa0000000001"} 1`,
		`freifunk_node_update_available{domain="",hostname="gamma",node_id="aabbccddeeff"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in:\n%s", want, body)
		}
	}
	if n := strings.Count(body, "freifunk_node_update_available{"); n != 2 {
		t.Errorf("%d update samples, want 2 (unknown nodes are omitted)", n)
	}
}
