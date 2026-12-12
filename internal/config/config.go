// Package config reads the configuration from environment variables.
// Every variable can also be read from a file named by <NAME>_FILE.
package config

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

// SourceSpec is one SOURCES entry.
type SourceSpec struct {
	Key, URL string
}

var sourceKeyRe = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
var nodeURLVarRe = regexp.MustCompile(`^SOURCE_([A-Z0-9_]+)_NODE_URL(_FILE)?$`)

type Config struct {
	Listen        string // LISTEN, default ":8080"
	MetricsListen string // METRICS_LISTEN, default empty (disabled): internal address for /metrics
	BaseURL       string // BASE_URL, public URL, required
	DataURL       string // DATA_URL, meshviewer.json; one of DATA_URL, SOURCES, FEDERATION is required
	DBPath        string // DB_PATH, default "/data/node-alert.sqlite3"
	SiteName      string // SITE_NAME, default "Freifunk"
	TimeZone      string // TZ_NAME, default "Europe/Berlin"
	NodeURL       string // NODE_URL, map link template with {id}
	// Several communities (all optional, DATA_URL excludes them).
	Sources                     []SourceSpec      // SOURCES: key=url,key=url
	SourceNodeURLs              map[string]string // SOURCE_<KEY>_NODE_URL, keyed by core.TemplateKey
	Federation                  bool              // FEDERATION: discover communities from the Freifunk directory
	FederationURL               string            // FEDERATION_URL
	FederationRefresh           time.Duration     // FEDERATION_REFRESH, default 6h: directory refresh
	FederationInterval          time.Duration     // FEDERATION_INTERVAL, default 5m: fetch pace of federation sources
	FederationInclude           []string          // FEDERATION_INCLUDE: community keys
	FederationExclude           []string          // FEDERATION_EXCLUDE: community keys
	FederationMaxNodes          int               // FEDERATION_MAX_NODES, default 200000 in total
	FederationMaxNodesPerSource int               // FEDERATION_MAX_NODES_PER_SOURCE, default 20000
	FirmwareSources             []string          // FIRMWARE_SOURCES: source keys that get firmware notices
	LegacySource                string            // LEGACY_SOURCE: source key of node states stored before several sources
	PrivacyURL                  string            // PRIVACY_URL
	ImprintURL                  string            // IMPRINT_URL
	Logo                        []byte            // LOGO_FILE: path to an SVG, PNG or WebP (at most 512 KiB), read at startup
	LogoType                    string            // MIME type of Logo
	Favicon                     []byte            // FAVICON_FILE: path to an ICO, SVG or PNG (at most 512 KiB); default is built in
	FaviconType                 string            // MIME type of Favicon
	PollInterval                time.Duration     // POLL_INTERVAL, default 1m
	OfflineAfter                time.Duration     // OFFLINE_AFTER, default 15m
	StaleAfter                  time.Duration     // STALE_AFTER, default 10m: skip cycles on older data
	// A domain counts as mass outage when at least MassOutageMin nodes and
	// MassOutageRatio of its nodes went offline within MassOutageWindow.
	MassOutageMin    int           // MASS_OUTAGE_MIN, default 10
	MassOutageRatio  float64       // MASS_OUTAGE_RATIO, default 0.2
	MassOutageWindow time.Duration // MASS_OUTAGE_WINDOW, default 10m
	MaxNodes         int           // MAX_NODES_PER_SUBSCRIBER, default 20
	VerifyTTL        time.Duration // VERIFY_TTL, default 24h
	TrustProxy       bool          // TRUST_PROXY: client IP from X-Forwarded-For (last hop)
	// DataKey encrypts personal data at rest: DATA_KEY, base64 of at least 32
	// random bytes (openssl rand -base64 32), required.
	DataKey []byte

	SMTPHost     string // SMTP_HOST; email channel enabled when set
	SMTPPort     int    // SMTP_PORT, default 587
	SMTPUser     string // SMTP_USER
	SMTPPassword string // SMTP_PASSWORD
	SMTPFrom     string // SMTP_FROM, e.g. "Freifunk <alert@example.org>"
	SMTPTLS      string // SMTP_TLS: starttls (default), tls, none

	TelegramToken string // TELEGRAM_TOKEN; Telegram channel enabled when set

	MatrixHomeserver string // MATRIX_HOMESERVER, e.g. https://matrix.example.org
	MatrixToken      string // MATRIX_TOKEN; Matrix channel enabled when set

	Webhooks         bool // WEBHOOKS, default true
	WebhookAllowHTTP bool // WEBHOOK_ALLOW_HTTP, default false
	Ntfy             bool // NTFY, default true

	// Firmware update notices are disabled unless FirmwareManifestURL is set.
	FirmwareManifestURL   string        // FIRMWARE_MANIFEST_URL, https template with {branch}
	FirmwareBranches      []string      // FIRMWARE_BRANCHES, comma separated, default "stable"
	FirmwareDefaultBranch string        // FIRMWARE_DEFAULT_BRANCH, for nodes without a branch; default: first of the branches
	FirmwareRefresh       time.Duration // FIRMWARE_REFRESH, default 1h
	FirmwareOutdatedAfter time.Duration // FIRMWARE_OUTDATED_AFTER, default 0 (off): also notify nodes with autoupdater that lag this long
	FirmwareHelpURL       string        // FIRMWARE_HELP_URL, update instructions linked in messages
}

// Load reads the configuration from the environment.
func Load() (Config, error) {
	var errs []string
	c := Config{
		Listen:           str("LISTEN", ":8080", &errs),
		MetricsListen:    str("METRICS_LISTEN", "", &errs),
		BaseURL:          strings.TrimRight(str("BASE_URL", "", &errs), "/"),
		DataURL:          str("DATA_URL", "", &errs),
		DBPath:           str("DB_PATH", "/data/node-alert.sqlite3", &errs),
		SiteName:         str("SITE_NAME", "Freifunk", &errs),
		TimeZone:         str("TZ_NAME", "Europe/Berlin", &errs),
		NodeURL:          str("NODE_URL", "", &errs),
		PrivacyURL:       str("PRIVACY_URL", "", &errs),
		ImprintURL:       str("IMPRINT_URL", "", &errs),
		SMTPHost:         str("SMTP_HOST", "", &errs),
		SMTPUser:         str("SMTP_USER", "", &errs),
		SMTPPassword:     str("SMTP_PASSWORD", "", &errs),
		SMTPFrom:         str("SMTP_FROM", "", &errs),
		SMTPTLS:          str("SMTP_TLS", "starttls", &errs),
		TelegramToken:    str("TELEGRAM_TOKEN", "", &errs),
		MatrixHomeserver: strings.TrimRight(str("MATRIX_HOMESERVER", "", &errs), "/"),
		MatrixToken:      str("MATRIX_TOKEN", "", &errs),
	}
	dur := func(dst *time.Duration, name string, def time.Duration) {
		*dst = def
		if v := str(name, "", &errs); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				errs = append(errs, name+": positive duration expected, e.g. 15m")
				return
			}
			*dst = d
		}
	}
	num := func(dst *int, name string, def int) {
		*dst = def
		if v := str(name, "", &errs); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				errs = append(errs, name+": positive integer expected")
				return
			}
			*dst = n
		}
	}
	flag := func(dst *bool, name string, def bool) {
		*dst = def
		if v := str(name, "", &errs); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				errs = append(errs, name+": true or false expected")
				return
			}
			*dst = b
		}
	}
	dur(&c.PollInterval, "POLL_INTERVAL", time.Minute)
	dur(&c.OfflineAfter, "OFFLINE_AFTER", 15*time.Minute)
	dur(&c.StaleAfter, "STALE_AFTER", 10*time.Minute)
	dur(&c.MassOutageWindow, "MASS_OUTAGE_WINDOW", 10*time.Minute)
	dur(&c.VerifyTTL, "VERIFY_TTL", 24*time.Hour)
	dur(&c.FederationRefresh, "FEDERATION_REFRESH", 6*time.Hour)
	dur(&c.FederationInterval, "FEDERATION_INTERVAL", 5*time.Minute)
	num(&c.FederationMaxNodes, "FEDERATION_MAX_NODES", 200000)
	num(&c.FederationMaxNodesPerSource, "FEDERATION_MAX_NODES_PER_SOURCE", 20000)
	flag(&c.Federation, "FEDERATION", false)
	c.FederationURL = str("FEDERATION_URL", "https://api.freifunk.net/data/ffSummarizedDir.json", &errs)
	c.FederationInclude = list(str("FEDERATION_INCLUDE", "", &errs))
	c.FederationExclude = list(str("FEDERATION_EXCLUDE", "", &errs))
	c.FirmwareSources = list(str("FIRMWARE_SOURCES", "", &errs))
	c.LegacySource = str("LEGACY_SOURCE", "", &errs)
	c.parseSources(str("SOURCES", "", &errs), &errs)
	num(&c.MassOutageMin, "MASS_OUTAGE_MIN", 10)
	num(&c.MaxNodes, "MAX_NODES_PER_SUBSCRIBER", 20)
	num(&c.SMTPPort, "SMTP_PORT", 587)
	flag(&c.TrustProxy, "TRUST_PROXY", false)
	flag(&c.Webhooks, "WEBHOOKS", true)
	flag(&c.WebhookAllowHTTP, "WEBHOOK_ALLOW_HTTP", false)
	flag(&c.Ntfy, "NTFY", true)

	c.FirmwareManifestURL = str("FIRMWARE_MANIFEST_URL", "", &errs)
	c.FirmwareHelpURL = str("FIRMWARE_HELP_URL", "", &errs)
	c.FirmwareDefaultBranch = str("FIRMWARE_DEFAULT_BRANCH", "", &errs)
	for _, b := range strings.Split(str("FIRMWARE_BRANCHES", "stable", &errs), ",") {
		if b = strings.TrimSpace(b); b != "" {
			c.FirmwareBranches = append(c.FirmwareBranches, b)
		}
	}
	dur(&c.FirmwareRefresh, "FIRMWARE_REFRESH", time.Hour)
	if v := str("FIRMWARE_OUTDATED_AFTER", "", &errs); v != "" && v != "0" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			errs = append(errs, "FIRMWARE_OUTDATED_AFTER: duration such as 336h, or 0 for off")
		}
		c.FirmwareOutdatedAfter = d
	}
	if c.FirmwareManifestURL != "" {
		if len(c.FirmwareBranches) == 0 {
			errs = append(errs, "FIRMWARE_BRANCHES: at least one branch expected")
		} else if c.FirmwareDefaultBranch == "" {
			c.FirmwareDefaultBranch = c.FirmwareBranches[0]
		}
		if !strings.HasPrefix(c.FirmwareManifestURL, "https://") || !strings.Contains(c.FirmwareManifestURL, "{branch}") {
			errs = append(errs, "FIRMWARE_MANIFEST_URL: https URL containing {branch} expected")
		}
	}
	if u := c.FirmwareHelpURL; u != "" && !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		errs = append(errs, "FIRMWARE_HELP_URL: http(s) URL expected")
	}

	c.MassOutageRatio = 0.2
	if v := str("MASS_OUTAGE_RATIO", "", &errs); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f <= 0 || f > 1 {
			errs = append(errs, "MASS_OUTAGE_RATIO: number in (0,1] expected")
		} else {
			c.MassOutageRatio = f
		}
	}

	if k := str("DATA_KEY", "", &errs); k == "" {
		errs = append(errs, "DATA_KEY is required (openssl rand -base64 32)")
	} else if b, err := base64.StdEncoding.DecodeString(k); err != nil || len(b) < 32 {
		errs = append(errs, "DATA_KEY: base64 of at least 32 bytes expected")
	} else {
		c.DataKey = b
	}
	if c.BaseURL == "" {
		errs = append(errs, "BASE_URL is required")
	}
	switch {
	case c.DataURL != "" && (len(c.Sources) > 0 || c.Federation):
		errs = append(errs, "DATA_URL excludes SOURCES and FEDERATION (use SOURCES for a single named source)")
	case c.DataURL == "" && len(c.Sources) == 0 && !c.Federation:
		errs = append(errs, "DATA_URL (or SOURCES, or FEDERATION) is required")
	}
	if c.Federation && !strings.HasPrefix(c.FederationURL, "https://") {
		errs = append(errs, "FEDERATION_URL: https URL expected")
	}
	if c.DataURL != "" {
		for _, n := range []string{"FIRMWARE_SOURCES", "LEGACY_SOURCE"} {
			if str(n, "", &errs) != "" {
				errs = append(errs, n+" needs SOURCES or FEDERATION")
			}
		}
	}
	if c.LegacySource != "" && !sourceKeyRe.MatchString(c.LegacySource) {
		errs = append(errs, "LEGACY_SOURCE: key of "+"[a-z0-9_-]{1,32} expected")
	}
	for _, k := range c.FirmwareSources {
		if !sourceKeyRe.MatchString(k) {
			errs = append(errs, "FIRMWARE_SOURCES: invalid key "+k)
		}
	}
	if c.SMTPHost != "" && c.SMTPFrom == "" {
		errs = append(errs, "SMTP_FROM is required with SMTP_HOST")
	}
	switch c.SMTPTLS {
	case "starttls", "tls", "none":
	default:
		errs = append(errs, "SMTP_TLS: starttls, tls or none expected")
	}
	if (c.MatrixHomeserver == "") != (c.MatrixToken == "") {
		errs = append(errs, "MATRIX_HOMESERVER and MATRIX_TOKEN go together")
	}
	if p := os.Getenv("LOGO_FILE"); p != "" {
		var err error
		if c.Logo, c.LogoType, err = loadLogo(p); err != nil {
			errs = append(errs, "LOGO_FILE: "+err.Error())
		}
	}
	if p := os.Getenv("FAVICON_FILE"); p != "" {
		var err error
		if c.Favicon, c.FaviconType, err = loadImage(p, true); err != nil {
			errs = append(errs, "FAVICON_FILE: "+err.Error())
		}
	}
	if _, err := time.LoadLocation(c.TimeZone); err != nil {
		errs = append(errs, "TZ_NAME: "+err.Error())
	}
	if len(errs) > 0 {
		return c, fmt.Errorf("config: %s", strings.Join(errs, "; "))
	}
	return c, nil
}

// str returns $NAME, else the trimmed content of the file $NAME_FILE, else def.
func str(name, def string, errs *[]string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	if p := os.Getenv(name + "_FILE"); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			*errs = append(*errs, name+"_FILE: "+err.Error())
			return def
		}
		return strings.TrimSpace(string(b))
	}
	return def
}

const maxLogo = 512 << 10

// loadLogo reads an SVG, PNG or WebP file; the type follows the extension and is verified.
func loadLogo(path string) ([]byte, string, error) { return loadImage(path, false) }

// loadImage is loadLogo that also accepts .ico when ico is set.
func loadImage(path string, ico bool) ([]byte, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	if len(b) > maxLogo {
		return nil, "", fmt.Errorf("larger than %d KiB", maxLogo>>10)
	}
	var typ string
	switch strings.ToLower(filepath.Ext(path)) {
	case ".svg":
		typ = "image/svg+xml"
		t := bytes.TrimSpace(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")))
		if !bytes.HasPrefix(t, []byte("<svg")) && !bytes.HasPrefix(t, []byte("<?xml")) {
			return nil, "", fmt.Errorf("not an SVG file")
		}
	case ".png":
		typ = "image/png"
	case ".webp":
		typ = "image/webp"
	case ".ico":
		if !ico {
			return nil, "", fmt.Errorf("extension must be .svg, .png or .webp")
		}
		typ = "image/x-icon"
	default:
		return nil, "", fmt.Errorf("extension must be .svg, .png or .webp")
	}
	if typ != "image/svg+xml" && http.DetectContentType(b) != typ {
		return nil, "", fmt.Errorf("content does not match %s", typ)
	}
	return b, typ, nil
}

// list splits a comma separated value, dropping empty entries.
func list(v string) []string {
	var out []string
	for _, e := range strings.Split(v, ",") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

// parseSources reads SOURCES ("key=url,...") and the SOURCE_<KEY>_NODE_URL
// variables (for explicit and federation keys alike).
func (c *Config) parseSources(v string, errs *[]string) {
	seen := map[string]string{}
	for _, e := range list(v) {
		k, u, ok := strings.Cut(e, "=")
		k, u = strings.TrimSpace(k), strings.TrimSpace(u)
		switch {
		case !ok || !sourceKeyRe.MatchString(k):
			*errs = append(*errs, "SOURCES: entries of the form key=url with key [a-z0-9_-]{1,32} expected")
			return
		case !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://"):
			*errs = append(*errs, "SOURCES: http(s) URL expected for "+k)
			return
		}
		if _, dup := seen[core.TemplateKey(k)]; dup {
			*errs = append(*errs, "SOURCES: duplicate key "+k+" (keys differing only in - and _ clash in SOURCE_<KEY>_NODE_URL)")
			return
		}
		seen[core.TemplateKey(k)] = k
		c.Sources = append(c.Sources, SourceSpec{Key: k, URL: u})
	}
	c.SourceNodeURLs = map[string]string{}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		m := nodeURLVarRe.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		val := str("SOURCE_"+m[1]+"_NODE_URL", "", errs)
		if val == "" {
			continue
		}
		if !strings.Contains(val, "{id}") || (!strings.HasPrefix(val, "https://") && !strings.HasPrefix(val, "http://")) {
			*errs = append(*errs, "SOURCE_"+m[1]+"_NODE_URL: http(s) URL containing {id} expected")
			continue
		}
		c.SourceNodeURLs[m[1]] = val
	}
}
