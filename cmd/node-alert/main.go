// Command node-alert notifies Freifunk node operators when their node goes offline.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata" // the image has no zoneinfo

	"github.com/freifunkMUC/node-alert/internal/config"
	"github.com/freifunkMUC/node-alert/internal/core"
	"github.com/freifunkMUC/node-alert/internal/federation"
	"github.com/freifunkMUC/node-alert/internal/firmware"
	"github.com/freifunkMUC/node-alert/internal/monitor"
	"github.com/freifunkMUC/node-alert/internal/notify/email"
	"github.com/freifunkMUC/node-alert/internal/notify/matrix"
	"github.com/freifunkMUC/node-alert/internal/notify/telegram"
	"github.com/freifunkMUC/node-alert/internal/notify/webhook"
	"github.com/freifunkMUC/node-alert/internal/opsmetrics"
	"github.com/freifunkMUC/node-alert/internal/safehttp"
	"github.com/freifunkMUC/node-alert/internal/source"
	"github.com/freifunkMUC/node-alert/internal/store"
	"github.com/freifunkMUC/node-alert/internal/web"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	if err := run(log); err != nil {
		log.Error("exit", "err", err)
		os.Exit(1)
	}
}

// healthcheck is used by the container HEALTHCHECK (the image has no shell or curl).
func healthcheck() int {
	addr := os.Getenv("LISTEN")
	if addr == "" || addr[0] == ':' {
		addr = "127.0.0.1" + addr
		if addr == "127.0.0.1" {
			addr += ":8080"
		}
	}
	c := http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	loc, err := time.LoadLocation(cfg.TimeZone)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	syscall.Umask(0o077) // database, WAL and SHM files readable by us only
	keys, err := store.DeriveKeys(cfg.DataKey)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath, keys)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = st.Close() }()

	warnLegacy(ctx, cfg, st, log)

	texts := core.Texts{Site: cfg.SiteName, Loc: loc, VerifyTTL: cfg.VerifyTTL, HelpURL: cfg.FirmwareHelpURL,
		URLs: core.URLs{Base: cfg.BaseURL, NodeTemplate: cfg.NodeURL, SourceTemplates: cfg.SourceNodeURLs}}
	senders := map[core.Channel]core.Sender{}
	var bot *telegram.Bot
	if cfg.SMTPHost != "" {
		s, err := email.New(email.Config{
			Host: cfg.SMTPHost, Port: cfg.SMTPPort, User: cfg.SMTPUser,
			Password: cfg.SMTPPassword, From: cfg.SMTPFrom, TLS: cfg.SMTPTLS,
		}, log)
		if err != nil {
			return fmt.Errorf("email: %w", err)
		}
		senders[core.ChannelEmail] = s
	}
	if cfg.TelegramToken != "" {
		bot, err = telegram.New(ctx, telegram.Config{Token: cfg.TelegramToken, MaxNodes: cfg.MaxNodes}, st, texts, log)
		if err != nil {
			return fmt.Errorf("telegram: %w", err)
		}
		senders[core.ChannelTelegram] = bot
	}
	if cfg.MatrixToken != "" {
		m, err := matrix.New(ctx, matrix.Config{Homeserver: cfg.MatrixHomeserver, Token: cfg.MatrixToken}, log)
		if err != nil {
			return fmt.Errorf("matrix: %w", err)
		}
		senders[core.ChannelMatrix] = m
	}
	if cfg.Webhooks {
		senders[core.ChannelWebhook] = webhook.New(webhook.Config{AllowHTTP: cfg.WebhookAllowHTTP}, log)
	}
	if cfg.Ntfy {
		senders[core.ChannelNtfy] = webhook.NewNtfy(webhook.Config{AllowHTTP: cfg.WebhookAllowHTTP}, log)
	}
	enabled := make([]string, 0, len(senders))
	for ch := range senders {
		enabled = append(enabled, string(ch))
	}
	log.Info("starting", "channels", enabled)

	var metrics *opsmetrics.Registry
	if cfg.MetricsListen != "" {
		metrics = opsmetrics.New()
	}
	var fw *firmware.Service
	if cfg.FirmwareManifestURL != "" {
		fw, err = firmware.New(firmware.Config{
			URLTemplate: cfg.FirmwareManifestURL, Branches: cfg.FirmwareBranches, DefaultBranch: cfg.FirmwareDefaultBranch,
			Interval: cfg.FirmwareRefresh, Metrics: metrics,
		}, log)
		if err != nil {
			return err
		}
	}
	var updates core.UpdateChecker // stays a nil interface when disabled
	if fw != nil {
		updates = fw
	}
	mon := monitor.New(monitor.Config{
		Interval: cfg.PollInterval, OfflineAfter: cfg.OfflineAfter, StaleAfter: cfg.StaleAfter,
		MassOutageWindow: cfg.MassOutageWindow, MassOutageMin: cfg.MassOutageMin,
		MassOutageRatio: cfg.MassOutageRatio, Metrics: metrics,
		Updates: updates, UpdateOutdatedAfter: cfg.FirmwareOutdatedAfter,
		FirmwareSources: cfg.FirmwareSources, LegacySource: cfg.LegacySource,
	}, st, newFetcher(cfg, log), senders, texts, log)

	handler := web.New(web.Config{
		SiteName: cfg.SiteName, PrivacyURL: cfg.PrivacyURL, ImprintURL: cfg.ImprintURL,
		MaxNodes: cfg.MaxNodes, VerifyTTL: cfg.VerifyTTL, OfflineAfter: cfg.OfflineAfter,
		MultiSource: cfg.DataURL == "", TrustProxy: cfg.TrustProxy, Logo: cfg.Logo, LogoType: cfg.LogoType, Favicon: cfg.Favicon, FaviconType: cfg.FaviconType, Updates: updates,
	}, st, senders, mon, texts, log)

	srv := &http.Server{
		Addr: cfg.Listen, Handler: handler,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute,
	}

	var msrv *http.Server // internal listener, never public
	if metrics != nil {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", metrics.Handler(st))
		msrv = &http.Server{
			Addr: cfg.MetricsListen, Handler: mux,
			ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute,
		}
	}

	errc := make(chan error, 5)
	var bg sync.WaitGroup // monitor and bot must return before the store closes
	bg.Go(func() { errc <- mon.Run(ctx) })
	if fw != nil {
		bg.Go(func() { errc <- fw.Run(ctx) })
	}
	if bot != nil {
		bg.Go(func() { errc <- bot.Run(ctx) })
	}
	go func() {
		if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()

	if msrv != nil {
		go func() {
			if err := msrv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}()
	}

	select {
	case <-ctx.Done():
	case err = <-errc:
		if errors.Is(err, context.Canceled) {
			err = nil
		}
	}
	stop()
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	if msrv != nil {
		_ = msrv.Shutdown(sctx)
	}
	bg.Wait() // a running cycle finishes its sends first
	log.Info("stopped")
	return err
}

// newFetcher is a single Fetcher for DATA_URL, otherwise a Multi over SOURCES
// and the federation directory (fetched through the SSRF-guarded client).
func newFetcher(cfg config.Config, log *slog.Logger) monitor.Fetcher {
	trusted := &http.Client{Timeout: time.Minute}
	if cfg.DataURL != "" {
		return source.New(cfg.DataURL, trusted)
	}
	mc := source.MultiConfig{Client: trusted, StaleAfter: cfg.StaleAfter, Log: log}
	for _, s := range cfg.Sources {
		mc.Static = append(mc.Static, source.Spec{Key: s.Key, URL: s.URL})
	}
	if cfg.Federation {
		safe := safehttp.NewClient(time.Minute)
		mc.SafeClient = safe
		mc.FederationInterval = cfg.FederationInterval
		mc.MaxNodesPerSource, mc.MaxNodesFederation = cfg.FederationMaxNodesPerSource, cfg.FederationMaxNodes
		mc.Directory = &federation.Directory{
			URL: cfg.FederationURL, Client: safe, Refresh: cfg.FederationRefresh,
			Include: cfg.FederationInclude, Exclude: cfg.FederationExclude, Log: log,
		}
	}
	return source.NewMulti(mc)
}

// warnLegacy warns when several sources are configured without LEGACY_SOURCE
// while stored node states have no source: those nodes stay held while missing.
func warnLegacy(ctx context.Context, cfg config.Config, st core.Store, log *slog.Logger) {
	if cfg.DataURL != "" || cfg.LegacySource != "" {
		return
	}
	states, err := st.NodeStates(ctx)
	if err != nil {
		return
	}
	n := 0
	for _, s := range states {
		if s.Source == "" {
			n++
		}
	}
	if n > 0 {
		log.Warn("stored node states without a source: set LEGACY_SOURCE to the key of the former DATA_URL source, or they are held while missing from the data", "nodes", n)
	}
}
