package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadLogo(t *testing.T) {
	d := t.TempDir()
	w := func(name, body string) string {
		p := filepath.Join(d, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	png := "\x89PNG\r\n\x1a\n" + strings.Repeat("x", 20)
	for _, c := range []struct {
		path string
		ok   bool
	}{
		{w("a.svg", "\n <svg/>"), true},
		{w("b.svg", "<?xml version=\"1.0\"?><svg/>"), true},
		{w("c.svg", "<html>"), false},
		{w("d.png", png), true},
		{w("e.png", "<svg/>"), false},
		{w("f.webp", "RIFF\x00\x00\x00\x00WEBPVP8 "), true},
		{w("g.gif", "GIF89a"), false},
		{w("h.svg", "<svg>"+strings.Repeat("x", maxLogo)), false},
		{filepath.Join(d, "missing.svg"), false},
	} {
		_, _, err := loadLogo(c.path)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v, want ok=%v", filepath.Base(c.path), err, c.ok)
		}
	}
}
