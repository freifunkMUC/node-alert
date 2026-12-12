package web

import (
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

func multiEnv(t *testing.T, multi bool) *env {
	t.Helper()
	e := newEnv(t, func(c *Config) { c.MultiSource = multi })
	ts := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	snap := &core.Snapshot{Timestamp: ts, Nodes: map[string]core.Node{
		"aa0000000001": {ID: "aa0000000001", Hostname: "alpha", Source: "ulm", LastSeen: ts},
		"bb0000000001": {ID: "bb0000000001", Hostname: "alpha-berlin", Source: "ffb", LastSeen: ts},
	}, Sources: map[string]core.SourceInfo{
		"ulm": {Name: "Freifunk Ulm", Nodes: 1}, "ffb": {Name: "Berlin", Nodes: 1}, "empty": {Name: "Empty"},
	}}
	e.snaps.s = snap
	e.srv.snaps = fakeSnaps{snap}
	return e
}

func TestCommunitySelector(t *testing.T) {
	e := multiEnv(t, true)
	body := e.code(t, "GET", "/search?q=alpha", nil, 200).Body.String()
	if !strings.Contains(body, `name="c"`) || !strings.Contains(body, "Alle Communities") || strings.Contains(body, ">Empty<") {
		t.Errorf("selector missing or lists empty source: %.600s", body)
	}
	if strings.Index(body, ">Berlin<") > strings.Index(body, ">Freifunk Ulm<") {
		t.Error("options not sorted by display name")
	}
	if !strings.Contains(body, "alpha-berlin") || !strings.Contains(body, "alpha") || strings.Count(body, "badge text-bg-light border") != 2 {
		t.Errorf("results need both nodes with community badges: %.1500s", body)
	}
	body = e.code(t, "GET", "/search?q=alpha&c=ulm", nil, 200).Body.String()
	if strings.Contains(body, "alpha-berlin") || !strings.Contains(body, `value="ulm" selected`) {
		t.Errorf("filter by community: %.1500s", body)
	}
	body = e.code(t, "GET", "/search?q=alpha&c=nope", nil, 200).Body.String()
	if !strings.Contains(body, "alpha-berlin") || strings.Contains(body, " selected") {
		t.Error("invalid community must be ignored")
	}
	if body = e.code(t, "GET", "/?c=ffb", nil, 200).Body.String(); !strings.Contains(body, `value="ffb" selected`) {
		t.Error("index preselect via ?c=")
	}
}

func TestSingleModeNoCommunity(t *testing.T) {
	e := multiEnv(t, false)
	body := e.code(t, "GET", "/search?q=alpha", nil, 200).Body.String()
	if strings.Contains(body, `name="c"`) || strings.Contains(body, "badge text-bg-light") {
		t.Error("single mode must not show communities")
	}
}

func TestCommunitySelectorGroupsSourcesOfOneCommunity(t *testing.T) {
	e := multiEnv(t, true)
	e.srv.snaps.(fakeSnaps).s.Sources["ulm-2"] = core.SourceInfo{Name: "Freifunk Ulm (2)", Community: "ulm", Nodes: 1}
	si := e.srv.snaps.(fakeSnaps).s.Sources["ulm"]
	si.Community = "ulm"
	e.srv.snaps.(fakeSnaps).s.Sources["ulm"] = si
	e.srv.snaps.(fakeSnaps).s.Nodes["cc0000000001"] = core.Node{ID: "cc0000000001", Hostname: "alpha-ulm2", Source: "ulm-2", LastSeen: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	body := e.code(t, "GET", "/search?q=alpha&c=ulm", nil, 200).Body.String()
	if strings.Count(body, `value="ulm"`) != 1 || strings.Contains(body, `value="ulm-2"`) || !strings.Contains(body, "alpha-ulm2") || strings.Contains(body, "alpha-berlin") {
		t.Errorf("community filter must span its sources: %.1500s", body)
	}
}
