package firmware

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
	"github.com/freifunkMUC/node-alert/internal/opsmetrics"
)

const (
	maxAge          = 24 * time.Hour // manifests older than this (since the last fetch) are ignored
	fetchTimeout    = 30 * time.Second
	maxRedirects    = 3
	defaultInterval = time.Hour
)

var branchRe = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

// Config configures a Service.
type Config struct {
	// URLTemplate is an https URL containing "{branch}".
	URLTemplate string
	// Branches are the autoupdater branches to fetch; nodes on other branches are never reported.
	Branches []string
	// DefaultBranch is assumed for nodes that report no branch (autoupdater
	// off); it must be one of Branches.
	DefaultBranch string
	Interval      time.Duration // default 1h
	Client        *http.Client  // optional; redirects are restricted to https in any case
	Metrics       *opsmetrics.Registry
	Now           func() time.Time
}

type fetched struct {
	m  *Manifest
	at time.Time
}

// Service keeps the manifests current and answers per-node queries.
type Service struct {
	cfg    Config
	client *http.Client
	log    *slog.Logger
	mu     sync.RWMutex
	mans   map[string]fetched
}

var _ core.UpdateChecker = (*Service)(nil)

// New validates the configuration.
func New(cfg Config, log *slog.Logger) (*Service, error) {
	u, err := url.Parse(strings.ReplaceAll(cfg.URLTemplate, "{branch}", "x"))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("firmware: manifest URL must be an https URL")
	}
	if !strings.Contains(cfg.URLTemplate, "{branch}") {
		return nil, errors.New("firmware: manifest URL must contain {branch}")
	}
	if len(cfg.Branches) == 0 {
		return nil, errors.New("firmware: no branches")
	}
	found := false
	for _, b := range cfg.Branches {
		if !branchRe.MatchString(b) {
			return nil, fmt.Errorf("firmware: bad branch name %q", b)
		}
		found = found || b == cfg.DefaultBranch
	}
	if !found {
		return nil, errors.New("firmware: default branch must be one of the branches")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = defaultInterval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	c := http.Client{Timeout: fetchTimeout}
	if cfg.Client != nil {
		c = *cfg.Client
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" {
			return errors.New("redirect to non-https URL")
		}
		if len(via) > 0 && req.URL.Host != via[0].URL.Host {
			return errors.New("redirect to another host")
		}
		return nil
	}
	return &Service{cfg: cfg, client: &c, log: log, mans: map[string]fetched{}}, nil
}

// Run refreshes the manifests now and then every Interval until ctx is done.
func (s *Service) Run(ctx context.Context) error {
	s.Refresh(ctx)
	t := time.NewTicker(s.cfg.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			s.Refresh(ctx)
		}
	}
}

// Refresh fetches every branch; a failing branch keeps its previous manifest
// (until it is too old).
func (s *Service) Refresh(ctx context.Context) {
	for _, b := range s.cfg.Branches {
		m, err := s.fetch(ctx, b)
		now := s.cfg.Now()
		if err != nil {
			s.cfg.Metrics.Firmware(b, false, now)
			s.log.Warn("firmware manifest fetch failed", "branch", b, "err", err)
			continue
		}
		s.cfg.Metrics.Firmware(b, true, now)
		s.mu.Lock()
		s.mans[b] = fetched{m: m, at: now}
		s.mu.Unlock()
	}
}

func (s *Service) fetch(ctx context.Context, branch string) (*Manifest, error) {
	u := strings.ReplaceAll(s.cfg.URLTemplate, "{branch}", branch)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, errors.New("invalid request")
	}
	req.Header.Set("User-Agent", "node-alert")
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("request failed") // url.Error would repeat the URL
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return ParseManifest(resp.Body, branch)
}

func (s *Service) manifest(branch string) *Manifest {
	s.mu.RLock()
	f, ok := s.mans[branch]
	s.mu.RUnlock()
	if !ok || s.cfg.Now().Sub(f.at) > maxAge {
		return nil
	}
	return f.m
}

// Check compares a node's firmware with the newest one for its model in the
// manifest of its branch. known is false when that cannot be decided: no
// statistics, not a Gluon node, unparsable version, unknown branch or model,
// or no fresh manifest. Available is empty when the node is up to date or newer.
func (s *Service) Check(n core.Node) (core.UpdateInfo, bool) {
	st := n.Stats
	if st == nil || !strings.HasPrefix(st.FirmwareBase, "gluon") || st.Model == "" {
		return core.UpdateInfo{}, false
	}
	branch := st.AutoupdaterBranch
	if branch == "" {
		branch = s.cfg.DefaultBranch
	}
	m := s.manifest(branch)
	if m == nil {
		return core.UpdateInfo{}, false
	}
	target, ok := m.Images[ImageName(st.Model)]
	if !ok {
		return core.UpdateInfo{}, false
	}
	cur, err := ParseVersion(st.FirmwareRelease)
	if err != nil {
		return core.UpdateInfo{}, false
	}
	c, err := Compare(cur, target)
	if err != nil {
		return core.UpdateInfo{}, false
	}
	info := core.UpdateInfo{Current: cur.Raw, Branch: branch, Released: m.Date}
	if c < 0 {
		info.Available = target.Raw
	}
	return info, true
}
