package config

import (
	"strings"
	"testing"
)

func multiEnv(t *testing.T) {
	t.Helper()
	t.Setenv("BASE_URL", "https://alert.example.org")
	t.Setenv("DATA_KEY", strings.Repeat("QUJD", 11))
}

func TestSingleModeUnchanged(t *testing.T) {
	baseEnv(t)
	c, err := Load()
	if err != nil || c.DataURL == "" || len(c.Sources) != 0 || c.Federation {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestSources(t *testing.T) {
	multiEnv(t)
	t.Setenv("SOURCES", "ffmuc=https://map.example.org/meshviewer.json, ffa-b=http://b.example/nodelist.json")
	t.Setenv("NODE_URL", "https://map.example.org/#!n:{id}")
	t.Setenv("SOURCE_FFA_B_NODE_URL", "https://b.example/#{id}")
	t.Setenv("FIRMWARE_SOURCES", "ffmuc")
	t.Setenv("LEGACY_SOURCE", "ffmuc")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Sources) != 2 || c.Sources[1].Key != "ffa-b" || c.SourceNodeURLs["FFA_B"] != "https://b.example/#{id}" ||
		c.NodeURL == "" || len(c.FirmwareSources) != 1 || c.LegacySource != "ffmuc" {
		t.Errorf("%+v", c)
	}
}

func TestSourcesInvalid(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"dup":           {"SOURCES": "a=https://x/a.json,a=https://y/b.json"},
		"clash":         {"SOURCES": "a-b=https://x/a.json,a_b=https://y/b.json"},
		"badkey":        {"SOURCES": "A=https://x/a.json"},
		"noURL":         {"SOURCES": "a"},
		"scheme":        {"SOURCES": "a=ftp://x/a.json"},
		"exclusive":     {"SOURCES": "a=https://x/a.json", "DATA_URL": "https://x/m.json"},
		"fedAndData":    {"FEDERATION": "true", "DATA_URL": "https://x/m.json"},
		"nodeURLnoID":   {"SOURCES": "a=https://x/a.json", "SOURCE_A_NODE_URL": "https://x/"},
		"fedURLNotTLS":  {"FEDERATION": "true", "FEDERATION_URL": "http://x/dir.json"},
		"nothing":       {},
		"fwNeedsSource": {"DATA_URL": "https://x/m.json", "FIRMWARE_SOURCES": "a"},
	} {
		multiEnv(t)
		for k, v := range env {
			t.Setenv(k, v)
		}
		if _, err := Load(); err == nil {
			t.Errorf("%s: error expected", name)
		}
	}
}

func TestFederation(t *testing.T) {
	multiEnv(t)
	t.Setenv("FEDERATION", "true")
	t.Setenv("FEDERATION_INCLUDE", "ulm, muc")
	t.Setenv("FEDERATION_EXCLUDE", "bad")
	t.Setenv("FEDERATION_INTERVAL", "10m")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !c.Federation || c.FederationURL != "https://api.freifunk.net/data/ffSummarizedDir.json" ||
		len(c.FederationInclude) != 2 || c.FederationExclude[0] != "bad" || c.FederationInterval.Minutes() != 10 ||
		c.FederationRefresh.Hours() != 6 || c.FederationMaxNodes != 200000 || c.FederationMaxNodesPerSource != 20000 {
		t.Errorf("%+v", c)
	}
}
