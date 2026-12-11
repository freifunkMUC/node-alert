package core

import "testing"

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
