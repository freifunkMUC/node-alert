// Package federation turns the Freifunk community directory
// (api.freifunk.net ffSummarizedDir.json) into a list of data sources.
// The directory and every URL in it are untrusted third-party input.
package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

const (
	maxDirectory = 16 << 20
	retryAfter   = 10 * time.Minute
)

var keyRe = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

// Community is one fetchable data source. Communities of the directory that
// share a data URL (metacommunities) are merged into one; Key is the smallest
// of their keys and Keys lists all.
type Community struct {
	Key  string
	Name string
	URL  string
	Keys []string
}

type entry struct {
	Name          string `json:"name"`
	Metacommunity string `json:"metacommunity"`
	NodeMaps      []struct {
		URL           string `json:"url"`
		TechnicalType string `json:"technicalType"`
	} `json:"nodeMaps"`
}

// dataURL maps a nodeMaps entry to a data URL, or "" if it is not usable.
// meshviewer: a URL whose path ends in .json is used as is, otherwise
// /data/meshviewer.json is appended to the (map) URL. nodelist: used as is.
// Other types (hopglass, ffmap, ...) are not supported.
func dataURL(technicalType, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
		return ""
	}
	u.Fragment = ""
	switch strings.ToLower(technicalType) {
	case "nodelist":
		return u.String()
	case "meshviewer":
		u.RawQuery = ""
		if !strings.HasSuffix(strings.ToLower(u.Path), ".json") {
			u.Path = strings.TrimRight(u.Path, "/") + "/data/meshviewer.json"
			u.RawPath = ""
		}
		return u.String()
	}
	return ""
}

// Parse reads the directory. include (if not empty) and exclude are community
// keys; keys that are no valid source keys are skipped. A community uses its
// first meshviewer map, else its first nodelist. The result is sorted by key.
func Parse(r io.Reader, include, exclude []string) ([]Community, error) {
	var dir map[string]entry
	if err := json.NewDecoder(io.LimitReader(r, maxDirectory)).Decode(&dir); err != nil {
		return nil, fmt.Errorf("federation: decode: %w", err)
	}
	set := func(l []string) map[string]bool {
		m := make(map[string]bool, len(l))
		for _, k := range l {
			m[strings.ToLower(strings.TrimSpace(k))] = true
		}
		return m
	}
	inc, exc := set(include), set(exclude)
	type item struct{ key, name, meta string }
	byURL := map[string][]item{}
	for key, e := range dir {
		if !keyRe.MatchString(key) || exc[key] || (len(inc) > 0 && !inc[key]) {
			continue
		}
		var mv, nl string
		for _, nm := range e.NodeMaps {
			switch strings.ToLower(nm.TechnicalType) {
			case "meshviewer":
				if u := dataURL("meshviewer", nm.URL); u != "" && mv == "" {
					mv = u
				}
			case "nodelist":
				if u := dataURL("nodelist", nm.URL); u != "" && nl == "" {
					nl = u
				}
			}
		}
		u := mv
		if u == "" {
			u = nl
		}
		if u != "" {
			byURL[u] = append(byURL[u], item{key, core.CleanHostname(e.Name), core.CleanHostname(e.Metacommunity)})
		}
	}
	out := make([]Community, 0, len(byURL))
	for u, items := range byURL {
		sort.Slice(items, func(i, j int) bool { return items[i].key < items[j].key })
		c := Community{Key: items[0].key, Name: items[0].name, URL: u}
		same := items[0].meta != ""
		for _, it := range items {
			c.Keys = append(c.Keys, it.key)
			same = same && it.meta == items[0].meta
		}
		if len(items) > 1 && same {
			c.Name = items[0].meta
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// Directory keeps the community list fresh. On failure the last good list stays.
type Directory struct {
	URL     string
	Client  *http.Client // must be an SSRF-guarded client for untrusted URLs
	Refresh time.Duration
	Include []string
	Exclude []string
	Log     *slog.Logger
	Now     func() time.Time // default time.Now

	mu      sync.Mutex
	list    []Community
	ok      bool
	nextTry time.Time
}

// Current returns the community list, refreshing it when due. It only fails
// while no directory could be fetched yet.
func (d *Directory) Current(ctx context.Context) ([]Community, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	if !now().Before(d.nextTry) {
		list, err := d.fetch(ctx)
		if err == nil {
			d.list, d.ok = list, true
			d.nextTry = now().Add(d.Refresh)
		} else {
			d.nextTry = now().Add(min(retryAfter, d.Refresh))
			if d.Log != nil {
				d.Log.Warn("federation directory refresh failed", "err", err, "keeping", len(d.list))
			}
		}
	}
	if !d.ok {
		return nil, errors.New("federation: no directory yet")
	}
	return d.list, nil
}

func (d *Directory) fetch(ctx context.Context) ([]Community, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.URL, nil)
	if err != nil {
		return nil, errors.New("federation: invalid request")
	}
	req.Header.Set("User-Agent", "node-alert")
	resp, err := d.Client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("federation: request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("federation: unexpected status %d", resp.StatusCode)
	}
	list, err := Parse(resp.Body, d.Include, d.Exclude)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, errors.New("federation: directory has no usable communities")
	}
	return list, nil
}
