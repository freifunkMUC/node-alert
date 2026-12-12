package federation

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Excerpt in the shape of api.freifunk.net/data/ffSummarizedDir.json.
const fixture = `{
 "ulm": {"name":"Freifunk Ulm","nodeMaps":[{"technicalType":"meshviewer","url":"https://map.ffmuc.net/"}]},
 "maulburg": {"name":"Freifunk Maulburg","metacommunity":"Freifunk 3Laendereck","nodeMaps":[{"mapType":"geographical","url":"https://x.example/a"},{"technicalType":"meshviewer","url":"https://map.freifunk-3laendereck.net/ff3l-wiese/#!v:m"}]},
 "rheinfelden-de": {"name":"Freifunk Rheinfelden","metacommunity":"Freifunk 3Laendereck","nodeMaps":[{"technicalType":"meshviewer","url":"https://map.freifunk-3laendereck.net/ff3l-wiese/"}]},
 "euskirchen": {"name":"Freifunk Euskirchen","nodeMaps":[{"technicalType":"meshviewer","url":"https://map.kbu.freifunk.net/data/ffeu/meshviewer.json?x=1"}]},
 "crailsheim": {"name":"Freifunk Crailsheim","nodeMaps":[{"mapType":"list/status","url":"https://m.example/routers"},{"technicalType":"nodelist","url":"https://monitoring.freifunk-franken.de/api/nodelist"}]},
 "brandenburg": {"name":"Freifunk Brandenburg","nodeMaps":[{"technicalType":"meshviewer","url":"map.freifunk-brandenburg.de"}]},
 "hop": {"name":"Hopglass only","nodeMaps":[{"technicalType":"hopglass","url":"https://hop.example/nodes.json"}]},
 "ffmap": {"name":"ffmap only","nodeMaps":[{"technicalType":"ffmap","url":"https://ffmap.example/"}]},
 "Bad_Key": {"name":"Bad","nodeMaps":[{"technicalType":"meshviewer","url":"https://bad.example/"}]},
 "evil": {"name":"Evil","nodeMaps":[{"technicalType":"meshviewer","url":"ftp://evil.example/x"},{"technicalType":"meshviewer","url":"https://user:pw@evil.example/"}]}
}`

func byKey(cs []Community) map[string]Community {
	m := map[string]Community{}
	for _, c := range cs {
		m[c.Key] = c
	}
	return m
}

func TestParse(t *testing.T) {
	cs, err := Parse(strings.NewReader(fixture), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(cs)
	want := map[string]string{
		"ulm":         "https://map.ffmuc.net/data/meshviewer.json",
		"maulburg":    "https://map.freifunk-3laendereck.net/ff3l-wiese/data/meshviewer.json",
		"euskirchen":  "https://map.kbu.freifunk.net/data/ffeu/meshviewer.json",
		"crailsheim":  "https://monitoring.freifunk-franken.de/api/nodelist",
		"brandenburg": "https://map.freifunk-brandenburg.de/data/meshviewer.json",
	}
	if len(cs) != len(want) {
		t.Fatalf("got %d communities: %+v", len(cs), cs)
	}
	for k, u := range want {
		if m[k].URL != u {
			t.Errorf("%s: %q, want %q", k, m[k].URL, u)
		}
	}
	// metacommunity members share one URL and are fetched once, under the smallest key
	if mc := m["maulburg"]; len(mc.Keys) != 2 || mc.Keys[1] != "rheinfelden-de" || mc.Name != "Freifunk 3Laendereck" {
		t.Errorf("metacommunity: %+v", mc)
	}
	if _, ok := m["rheinfelden-de"]; ok {
		t.Error("shared URL fetched twice")
	}
}

func TestParseIncludeExclude(t *testing.T) {
	cs, _ := Parse(strings.NewReader(fixture), []string{"ulm", "rheinfelden-de", "hop"}, nil)
	m := byKey(cs)
	if len(m) != 2 || m["ulm"].URL == "" || m["rheinfelden-de"].URL == "" {
		t.Errorf("include: %+v", cs)
	}
	cs, _ = Parse(strings.NewReader(fixture), nil, []string{"ulm", "maulburg", "crailsheim"})
	m = byKey(cs)
	if len(m) != 3 || m["rheinfelden-de"].URL == "" || m["euskirchen"].URL == "" {
		t.Errorf("exclude: %+v", cs)
	}
}

func TestDirectoryKeepsLastGoodAndRefreshes(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	body, status := fixture, 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	d := &Directory{URL: srv.URL, Client: http.DefaultClient, Refresh: 6 * time.Hour, Now: func() time.Time { return now },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	cs, err := d.Current(context.Background())
	if err != nil || len(cs) != 5 {
		t.Fatalf("%v %v", cs, err)
	}
	status = 500
	now = now.Add(7 * time.Hour)
	if cs, err = d.Current(context.Background()); err != nil || len(cs) != 5 {
		t.Fatalf("last good directory must stay: %v %v", cs, err)
	}
	d2 := &Directory{URL: srv.URL, Client: http.DefaultClient, Refresh: time.Hour, Now: func() time.Time { return now }}
	if _, err = d2.Current(context.Background()); err == nil {
		t.Error("error expected without any good directory")
	}
}
