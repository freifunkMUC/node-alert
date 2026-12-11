package firmware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

const sha = "2ade96f2bca5c04d76d2052bfa921de98bffb93db5110bd72ea0ba7f75458207"

func manifest(branch string, lines ...string) string {
	var b strings.Builder
	b.WriteString("BRANCH=" + branch + "\nDATE=2026-11-30 20:47:35+00:00\nPRIORITY=0\n\n")
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	b.WriteString("---\n0123abcd\n")
	return b.String()
}

func entry(image, version string) string {
	return image + " " + version + " " + sha + " 9688128 gluon-ffmuc-" + version + "-" + image + "-sysupgrade.bin"
}

func TestVersionCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
		err  bool
	}{
		{"v2025.12.3", "v2026.11.3-parker15", -1, false},
		{"v2026.11.3-parker16", "v2026.11.3-parker15", 1, false},
		{"v2026.11.3-parker15", "v2026.11.3-parker15", 0, false},
		{"v2026.11.3-parker9", "v2026.11.3-parker10", -1, false},
		{"v2026.11.1-parker4~run48166212825", "v2026.11.3-parker15", -1, false},
		{"v2026.11.3-parker4~run1", "v2026.11.3-parker4", 0, false},
		{"v2025.1", "v2025.1.0", 0, false},
		{"v2025.2.1", "v2025.10.0", -1, false},
		{"v2026.11.3", "v2026.11.3-parker15", 0, true},
		{"v2026.11.3-foo1", "v2026.11.3-parker15", 0, true},
	}
	for _, c := range cases {
		a, err := ParseVersion(c.a)
		if err != nil {
			t.Fatalf("%s: %v", c.a, err)
		}
		b, err := ParseVersion(c.b)
		if err != nil {
			t.Fatalf("%s: %v", c.b, err)
		}
		got, err := Compare(a, b)
		if (err != nil) != c.err || got != c.want {
			t.Errorf("Compare(%s,%s) = %d, %v", c.a, c.b, got, err)
		}
	}
}

func TestParseVersionRejects(t *testing.T) {
	for _, s := range []string{"", "v", "2026", "vx.y.z", "v2026.11.3-", "v2026.11.3-1", "v2026..3", "v1.2.3.4.5", "v+1.2", "Ubuntu 24.04.5 LTS", "6.8.2.15592-x y"} {
		if _, err := ParseVersion(s); err == nil {
			t.Errorf("ParseVersion(%q) accepted", s)
		}
	}
}

func TestNewer(t *testing.T) {
	if !Newer("v2025.12.3", "v2026.11.3-parker15") || Newer("v2026.11.3-parker16", "v2026.11.3-parker15") ||
		Newer("v2026.11.3", "v2026.11.3-parker15") || Newer("garbage", "v2026.11.3-parker15") {
		t.Error("Newer misjudged")
	}
}

func TestImageName(t *testing.T) {
	for in, want := range map[string]string{
		"TP-Link TL-WR841N/ND v9":         "tp-link-tl-wr841n-nd-v9",
		"TP-Link Archer C6 v2 (EU/RU/JP)": "tp-link-archer-c6-v2-eu-ru-jp",
		"GL.iNet GL-AR150":                "gl.inet-gl-ar150",
		"Ubiquiti UniFi AP Outdoor+":      "ubiquiti-unifi-ap-outdoor+",
		"  Weird   Model\t(x) ":           "weird-model-x",
		"":                                "",
	} {
		if got := ImageName(in); got != want {
			t.Errorf("ImageName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseManifest(t *testing.T) {
	m, err := ParseManifest(strings.NewReader(manifest("parker",
		entry("a-b", "v2026.11.3-parker14"), entry("a-b", "v2026.11.3-parker15"), entry("c", "v2025.12.3"))), "parker")
	if err != nil {
		t.Fatal(err)
	}
	if m.Branch != "parker" || m.Date.Year() != 2026 || len(m.Images) != 2 || m.Images["a-b"].Raw != "v2026.11.3-parker15" {
		t.Errorf("unexpected manifest %+v", m)
	}
}

func TestParseManifestMalformed(t *testing.T) {
	ok := manifest("parker", entry("a", "v2026.11.3-parker15"))
	cases := map[string]string{
		"other branch":       manifest("stable", entry("a", "v2026.11.3-parker15")),
		"no entries":         manifest("parker"),
		"no terminator":      strings.TrimSuffix(ok, "---\n0123abcd\n"),
		"no signature":       strings.TrimSuffix(ok, "0123abcd\n"),
		"bad line":           manifest("parker", "a v2026.11.3 xyz"),
		"bad version":        manifest("parker", entry("a", "latest")),
		"bad sha length":     manifest("parker", "a v2026.11.3 abcd 5 f.bin"),
		"bad size":           manifest("parker", "a v2026.11.3 "+sha+" -1 f.bin"),
		"bad date":           strings.Replace(ok, "2026-11-30 20:47:35+00:00", "yesterday", 1),
		"missing date":       strings.Replace(ok, "DATE=2026-11-30 20:47:35+00:00\n", "", 1),
		"bad header":         strings.Replace(ok, "PRIORITY=0", "PRIORITY", 1),
		"incomparable dupes": manifest("parker", entry("a", "v2026.11.3"), entry("a", "v2026.11.3-parker1")),
		"long line":          manifest("parker", strings.Repeat("x", 5000)),
		"empty":              "",
	}
	for name, body := range cases {
		if _, err := ParseManifest(strings.NewReader(body), "parker"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseManifestOversized(t *testing.T) {
	var b strings.Builder
	b.WriteString("BRANCH=parker\nDATE=2026-11-30 20:47:35+00:00\n\n")
	line := entry("a", "v2026.11.3-parker15") + "\n"
	for b.Len() < MaxManifestBytes+len(line) {
		b.WriteString(line)
	}
	b.WriteString("---\nsig\n")
	if _, err := ParseManifest(strings.NewReader(b.String()), "parker"); err == nil {
		t.Error("oversized manifest accepted")
	}
}

func node(model, release, branch string) core.Node {
	return core.Node{ID: "aa0000000001", Stats: &core.NodeStats{
		Model: model, FirmwareBase: "gluon-v2026.11.3", FirmwareRelease: release, AutoupdaterBranch: branch,
	}}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newService(t *testing.T, srv *httptest.Server, branches ...string) (*Service, *clock) {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	s, err := New(Config{
		URLTemplate: srv.URL + "/{branch}/sysupgrade/{branch}.manifest", Branches: branches, DefaultBranch: branches[0],
		Client: srv.Client(), Now: clk.now,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s, clk
}

func TestServiceCheck(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/parker/sysupgrade/parker.manifest":
			_, _ = w.Write([]byte(manifest("parker", entry("tp-link-tl-wr841n-nd-v9", "v2026.11.3-parker15"), entry("x", "v2026.11.3-parker15"))))
		case "/stable/sysupgrade/stable.manifest":
			http.Error(w, "boom", 500)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s, clk := newService(t, srv, "parker", "stable")
	if _, known := s.Check(node("TP-Link TL-WR841N/ND v9", "v2025.12.3", "")); known {
		t.Error("known before the first fetch")
	}
	s.Refresh(context.Background())

	info, known := s.Check(node("TP-Link TL-WR841N/ND v9", "v2025.12.3", ""))
	if !known || info.Available != "v2026.11.3-parker15" || info.Current != "v2025.12.3" || info.Branch != "parker" || info.Released.IsZero() {
		t.Errorf("outdated node: %+v %v", info, known)
	}
	if info, known := s.Check(node("TP-Link TL-WR841N/ND v9", "v2026.11.3-parker16", "parker")); !known || info.Available != "" {
		t.Errorf("newer node: %+v %v", info, known)
	}
	if info, known := s.Check(node("TP-Link TL-WR841N/ND v9", "v2026.11.3-parker15", "parker")); !known || info.Available != "" {
		t.Errorf("current node: %+v %v", info, known)
	}
	for name, n := range map[string]core.Node{
		"unknown model":      node("Mystery Box", "v2025.12.3", ""),
		"stable branch down": node("TP-Link TL-WR841N/ND v9", "v2025.12.3", "stable"),
		"unlisted branch":    node("TP-Link TL-WR841N/ND v9", "v2025.12.3", "testing"),
		"bad release":        node("TP-Link TL-WR841N/ND v9", "Ubuntu 24.04", ""),
		"incomparable":       node("TP-Link TL-WR841N/ND v9", "v2026.11.3", ""),
		"no stats":           {ID: "aa0000000001"},
	} {
		if _, known := s.Check(n); known {
			t.Errorf("%s: reported as known", name)
		}
	}
	other := node("TP-Link TL-WR841N/ND v9", "v2025.12.3", "")
	other.Stats.FirmwareBase = "Ubuntu 24.04"
	if _, known := s.Check(other); known {
		t.Error("non-Gluon node reported as known")
	}

	clk.t = clk.t.Add(maxAge + time.Minute) // manifests too old
	if _, known := s.Check(node("TP-Link TL-WR841N/ND v9", "v2025.12.3", "")); known {
		t.Error("stale manifest used")
	}
}

func TestServiceKeepsManifestOnFailure(t *testing.T) {
	fail := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			_, _ = w.Write([]byte("garbage"))
			return
		}
		_, _ = w.Write([]byte(manifest("parker", entry("x", "v2026.11.3-parker15"))))
	}))
	defer srv.Close()
	s, _ := newService(t, srv, "parker")
	s.Refresh(context.Background())
	fail = true
	s.Refresh(context.Background())
	if _, known := s.Check(node("x", "v2025.12.3", "")); !known {
		t.Error("manifest dropped after a failed fetch")
	}
}

func TestServiceRefusesRedirectToHTTP(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(manifest("parker", entry("x", "v2026.11.3-parker15"))))
	}))
	defer plain.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusFound)
	}))
	defer srv.Close()
	s, _ := newService(t, srv, "parker")
	if _, err := s.fetch(context.Background(), "parker"); err == nil || strings.Contains(err.Error(), srv.URL) {
		t.Errorf("redirect to http not refused cleanly: %v", err)
	}
}

func TestNewValidates(t *testing.T) {
	good := Config{URLTemplate: "https://example.org/{branch}/m", Branches: []string{"stable"}, DefaultBranch: "stable"}
	if _, err := New(good, nil); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Config){
		"http":           func(c *Config) { c.URLTemplate = "http://example.org/{branch}" },
		"no placeholder": func(c *Config) { c.URLTemplate = "https://example.org/m" },
		"no branches":    func(c *Config) { c.Branches = nil },
		"bad branch":     func(c *Config) { c.Branches = []string{"../x"}; c.DefaultBranch = "../x" },
		"bad default":    func(c *Config) { c.DefaultBranch = "other" },
	} {
		c := good
		mod(&c)
		if _, err := New(c, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseManifestSkipsOddLines(t *testing.T) {
	body := manifest("parker",
		entry("a", "v2026.11.3-parker15"),
		entry("b", "v2026.11.3-rc1-x"),
		entry("c", "v2026.11.3"), entry("c", "v2026.11.3-parker1"),
		entry("c", "v2026.11.4"))
	m, err := ParseManifest(strings.NewReader(body), "parker")
	if err != nil {
		t.Fatal(err)
	}
	// b: unparsable; c: dropped once its versions turn out incomparable
	if _, ok := m.Images["a"]; !ok || len(m.Images) != 1 || m.Skipped != 2 {
		t.Errorf("images %v, skipped %d", m.Images, m.Skipped)
	}
}

func TestServiceRefusesRedirectToOtherHost(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	s, _ := newService(t, srv, "parker")
	first, _ := http.NewRequest(http.MethodGet, srv.URL+"/parker/sysupgrade/parker.manifest", nil)
	for target, want := range map[string]bool{srv.URL + "/other": true, "https://example.com/parker.manifest": false} {
		next, _ := http.NewRequest(http.MethodGet, target, nil)
		if err := s.client.CheckRedirect(next, []*http.Request{first}); (err == nil) != want {
			t.Errorf("redirect to %s: allowed=%v, want %v", target, err == nil, want)
		}
	}
}
