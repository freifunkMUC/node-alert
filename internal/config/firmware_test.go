package config

import (
	"strings"
	"testing"
	"time"
)

func baseEnv(t *testing.T) {
	t.Helper()
	t.Setenv("BASE_URL", "https://alert.example.org")
	t.Setenv("DATA_URL", "https://map.example.org/meshviewer.json")
	t.Setenv("DATA_KEY", strings.Repeat("QUJD", 11))
}

func TestFirmwareDisabledByDefault(t *testing.T) {
	baseEnv(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.FirmwareManifestURL != "" || c.FirmwareOutdatedAfter != 0 {
		t.Errorf("feature not off by default: %+v", c)
	}
}

func TestFirmwareConfig(t *testing.T) {
	baseEnv(t)
	t.Setenv("FIRMWARE_MANIFEST_URL", "https://fw.example.org/{branch}/sysupgrade/{branch}.manifest")
	t.Setenv("FIRMWARE_BRANCHES", "parker, stable,,")
	t.Setenv("FIRMWARE_OUTDATED_AFTER", "336h")
	t.Setenv("FIRMWARE_HELP_URL", "https://wiki.example.org/update")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.FirmwareBranches) != 2 || c.FirmwareDefaultBranch != "parker" || c.FirmwareRefresh != time.Hour || c.FirmwareOutdatedAfter != 336*time.Hour {
		t.Errorf("unexpected config %+v", c)
	}
}

func TestFirmwareConfigErrors(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"http url":     {"FIRMWARE_MANIFEST_URL": "http://fw.example.org/{branch}"},
		"no branch":    {"FIRMWARE_MANIFEST_URL": "https://fw.example.org/manifest"},
		"bad delay":    {"FIRMWARE_MANIFEST_URL": "https://fw.example.org/{branch}", "FIRMWARE_OUTDATED_AFTER": "-1h"},
		"bad help url": {"FIRMWARE_HELP_URL": "javascript:alert(1)"},
	} {
		baseEnv(t)
		for k, v := range env {
			t.Setenv(k, v)
		}
		if _, err := Load(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		for k := range env {
			t.Setenv(k, "")
		}
	}
}
