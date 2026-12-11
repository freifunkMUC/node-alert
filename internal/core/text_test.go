package core

import (
	"strings"
	"testing"
	"time"
)

func TestCleanHostname(t *testing.T) {
	for in, want := range map[string]string{
		"node-a":                      "node-a",
		"evil\r\nKlick hier":          "evil Klick hier",
		"https://phish.example/login": "https---phish.example-login",
		"a\u202eb":                    "a b",
		"  spaced   out  ":            "spaced out",
		string(make([]rune, 0)):       "",
		"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx…",
	} {
		if got := CleanHostname(in); got != want {
			t.Errorf("CleanHostname(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUpdateText(t *testing.T) {
	tx := Texts{Site: "Freifunk", URLs: URLs{Base: "https://alert.example"}, HelpURL: "https://help.example/update"}
	n := Node{ID: "aa0000000001", Hostname: "node-a", Stats: &NodeStats{}}
	u := UpdateInfo{Current: "v2025.12.3", Available: "v2026.11.3-parker15", Branch: "parker", Released: time.Unix(0, 0)}
	m := tx.Update(n, u, time.Unix(0, 0).Add(20*24*time.Hour), "tok")
	if m.Kind != EventUpdate || m.Update == nil || m.Node == nil {
		t.Fatalf("message %+v", m)
	}
	for _, want := range []string{"v2025.12.3", "v2026.11.3-parker15", "parker", "ausgeschaltet", "https://help.example/update",
		"https://alert.example/manage/tok", "https://alert.example/unsubscribe/tok"} {
		if !strings.Contains(m.Text, want) {
			t.Errorf("text lacks %q:\n%s", want, m.Text)
		}
	}
	n.Stats.AutoupdaterEnabled = true
	if m = tx.Update(n, u, time.Unix(0, 0).Add(20*24*time.Hour), "tok"); !strings.Contains(m.Text, "eingeschaltet") || !strings.Contains(m.Text, "20 Tage") {
		t.Errorf("outdated text:\n%s", m.Text)
	}
	tx.HelpURL = ""
	if m = tx.Update(n, u, time.Unix(0, 0), "tok"); strings.Contains(m.Text, "Anleitung") {
		t.Error("help line without URL")
	}
}
