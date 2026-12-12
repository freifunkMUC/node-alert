// Package monitor turns map snapshots into offline and recovery notifications.
package monitor

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
	"github.com/freifunkMUC/node-alert/internal/firmware"
	"github.com/freifunkMUC/node-alert/internal/opsmetrics"
)

const (
	maxConcurrentSends = 8
	maxAttempts        = 10 // failed delivery cycles before an alert or retry is dropped
	maxDropRejects     = 30 // snapshots rejected for a node count drop before one is accepted anyway
	defaultSendTimeout = 30 * time.Second
)

// Config holds the monitor timings and mass-outage thresholds.
type Config struct {
	Interval, OfflineAfter, StaleAfter, MassOutageWindow, SendTimeout time.Duration
	MassOutageMin                                                     int
	MassOutageRatio                                                   float64
	Metrics                                                           *opsmetrics.Registry // optional
	// Updates enables firmware update notices (nil: disabled). Nodes with the
	// autoupdater switched off are reported at once, others only when still
	// outdated UpdateOutdatedAfter after the release (0: never).
	Updates             core.UpdateChecker
	UpdateOutdatedAfter time.Duration
	// FirmwareSources lists the sources (communities) whose nodes get firmware
	// notices when the data merges several sources; ignored with a single one.
	FirmwareSources []string
	// LegacySource is the source key assumed for stored node states without one
	// (created with a single unnamed source); applied when read and persisted
	// with the node's next state change.
	LegacySource string
}

// Fetcher provides map snapshots.
type Fetcher interface {
	Fetch(ctx context.Context) (core.Snapshot, error)
}

// Monitor polls the map data and sends notifications.
type Monitor struct {
	cfg     Config
	st      core.Store
	f       Fetcher
	senders map[core.Channel]core.Sender
	texts   core.Texts
	log     *slog.Logger
	latest  atomic.Pointer[core.Snapshot]

	// State below is only touched by Cycle, which never runs concurrently.
	hist        map[string]seen        // node id -> last time seen online in an accepted snapshot
	lastCount   int                    // node count of the last accepted snapshot
	firstT      time.Time              // timestamp of the first accepted snapshot
	dropRejects int                    // consecutive snapshots rejected for a node count drop
	downSince   map[string]time.Time   // node id -> start of the outage an online retry refers to
	downMu      sync.Mutex             // guards downSince (send goroutines touch it)
	updTries    map[core.NoticeKey]int // failed update-notice cycles per subscription
}

// seen is the in-memory history entry of a node.
type seen struct {
	domain, source, group string
	at                    time.Time
}

// group is the mass-outage grouping key of a node: its domain, and with
// several sources the source as well.
func group(multi bool, source, domain string) string {
	if multi {
		return source + "/" + domain
	}
	return domain
}

// New creates a Monitor.
func New(cfg Config, st core.Store, f Fetcher, senders map[core.Channel]core.Sender, texts core.Texts, log *slog.Logger) *Monitor {
	if log == nil {
		log = slog.Default()
	}
	if cfg.SendTimeout <= 0 {
		cfg.SendTimeout = defaultSendTimeout
	}
	return &Monitor{cfg: cfg, st: st, f: f, senders: senders, texts: texts, log: log, hist: map[string]seen{}, downSince: map[string]time.Time{}, updTries: map[core.NoticeKey]int{}}
}

// Latest returns the most recent snapshot, or nil before the first fetch.
func (m *Monitor) Latest() *core.Snapshot { return m.latest.Load() }

// Run runs a cycle at once and then every Interval until ctx is done.
func (m *Monitor) Run(ctx context.Context) error {
	_ = m.Cycle(ctx, time.Now())
	t := time.NewTicker(m.cfg.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case now := <-t.C:
			_ = m.Cycle(ctx, now)
		}
	}
}

type counts struct{ recent, base int }

// Cycle runs one fetch and evaluation round.
func (m *Monitor) Cycle(ctx context.Context, now time.Time) error {
	result := opsmetrics.CycleStoreError
	defer func() { m.cfg.Metrics.Cycle(result, now) }()
	snap, err := m.f.Fetch(ctx)
	if err != nil {
		result = opsmetrics.CycleFetchError
		m.log.Error("fetch failed", "err", err)
		return err
	}
	T := snap.Timestamp
	multi := snap.Multi()
	if !multi {
		m.cfg.Metrics.Data(snap.Timestamp, len(snap.Nodes))
	}
	if multi {
		// Staleness and count drops are judged per source (source.Multi); the
		// nodes of unhealthy sources are held below.
		healthy := 0
		var newest time.Time
		held := map[string]int{}
		for _, si := range snap.Sources {
			if si.Held {
				held[si.Reason]++
				continue
			}
			healthy++
			if si.Timestamp.After(newest) {
				newest = si.Timestamp
			}
		}
		m.cfg.Metrics.SourceHealth(len(snap.Sources), healthy, held)
		if healthy > 0 {
			// the data age is that of the freshest healthy source, not the fetch time
			m.cfg.Metrics.Data(newest, len(snap.Nodes))
		}
		if len(snap.Sources) > 0 && healthy == 0 {
			m.latest.Store(&snap)
			result = opsmetrics.CycleStale
			m.log.Warn("no healthy source, skipping cycle", "sources", len(snap.Sources))
			return nil
		}
	} else {
		age := now.Sub(T)
		if age > m.cfg.StaleAfter {
			m.latest.Store(&snap)
			result = opsmetrics.CycleStale
			m.log.Warn("data is stale, skipping cycle", "age", age.Round(time.Second))
			return nil
		}
		if -age > m.cfg.StaleAfter {
			result = opsmetrics.CycleFuture
			m.log.Warn("data is from the future, skipping cycle", "ahead", (-age).Round(time.Second))
			return nil
		}
		if n := len(snap.Nodes); m.lastCount > 0 && 2*n < m.lastCount {
			m.dropRejects++
			if m.dropRejects <= maxDropRejects {
				result = opsmetrics.CycleRejectedDrop
				m.log.Warn("node count dropped by more than half, skipping cycle", "nodes", n, "previous", m.lastCount)
				return nil
			}
		}
	}
	m.dropRejects = 0
	m.latest.Store(&snap)
	m.lastCount = len(snap.Nodes)
	if m.firstT.IsZero() {
		m.firstT = T
	}
	warm := T.Sub(m.firstT) >= m.cfg.MassOutageWindow

	// The fetch is cancellable; once data is in, finish the cycle (sends have
	// their own timeout) so deliveries and stored state stay consistent.
	ctx = context.WithoutCancel(ctx)

	m.updateHistory(snap)
	global, domains := m.outages(snap)

	ids, err := m.st.SubscribedNodeIDs(ctx)
	if err != nil {
		m.log.Error("list subscribed nodes failed", "err", err)
		return err
	}
	states, err := m.st.NodeStates(ctx)
	if err != nil {
		m.log.Error("load node states failed", "err", err)
		return err
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrentSends)
	var offlineN, onlineN, suppressed, retried atomic.Int32
	heldN, unknownN := 0, 0
	var tally opsmetrics.States
	var tallyMu sync.Mutex
	count := func(ns core.NodeState) {
		tallyMu.Lock()
		defer tallyMu.Unlock()
		switch {
		case ns.Online:
			tally.Online++
		default:
			tally.Offline++
			switch ns.Alert {
			case core.AlertSent:
				tally.Sent++
			case core.AlertSuppressed:
				tally.Suppressed++
			case core.AlertPending:
				tally.Pending++
			}
		}
	}

	for _, id := range ids {
		st, hasState := states[id]
		node, present := snap.Nodes[id]
		src := ""
		if multi {
			// Only act on nodes whose source delivered usable data this cycle:
			// a missing node is not offline when its source is unknown or unhealthy.
			src = node.Source
			if !present {
				src = st.Source
				if src == "" {
					src = m.cfg.LegacySource
				}
			}
			si, known := snap.Sources[src]
			if src == "" || !known || si.Held || (present && snap.HeldNodes[id]) {
				if src == "" || !known {
					unknownN++
				} else {
					heldN++
				}
				m.log.Debug("node held", "node", id, "source", src, "known", known)
				if hasState {
					count(st)
				}
				continue
			}
		}
		domain := node.Domain
		if !present {
			domain = st.Domain
			if h, ok := m.hist[id]; domain == "" && ok {
				domain = h.domain
			}
			node = core.Node{ID: id, Hostname: st.Hostname, Domain: domain, Source: src, Community: snap.Sources[src].Name, LastSeen: T.Add(-m.cfg.OfflineAfter)}
		}
		grp := group(multi, src, domain)
		offline := !present || T.Sub(node.LastSeen) > m.cfg.OfflineAfter

		if !hasState {
			ns := core.NodeState{NodeID: id, Hostname: node.Hostname, Domain: domain, Source: src, Online: !offline, Alert: core.AlertNone, ChangedAt: T}
			if offline {
				ns.ChangedAt = node.LastSeen
			}
			m.put(ctx, ns)
			count(ns)
			continue
		}

		ns := st
		changed := false
		if present && node.Hostname != "" && node.Hostname != st.Hostname {
			ns.Hostname = node.Hostname
			changed = true
		}
		if ns.Domain != domain {
			ns.Domain = domain
			changed = true
		}
		if multi && ns.Source != src {
			ns.Source = src
			changed = true
		}
		// hold: a mass outage or missing history makes offline alerts wait.
		hold := !warm || global || domains[grp]
		deliverOffline := false
		switch {
		case st.Online && offline:
			ns.Online, ns.ChangedAt, changed = false, node.LastSeen, true
			ns.Retry, ns.RetryKind = nil, ""
			if hold {
				ns.Alert = core.AlertSuppressed
				suppressed.Add(1)
			} else {
				ns.Alert, ns.Attempts = core.AlertPending, 0
				deliverOffline = true
			}
		case !st.Online && offline:
			switch {
			case st.Alert == core.AlertSuppressed && !hold:
				ns.Alert, ns.Attempts, changed = core.AlertPending, 0, true
				deliverOffline = true
			case st.Alert == core.AlertPending:
				deliverOffline = true
				retried.Add(1)
			}
		case !st.Online && !offline:
			ns.Online, ns.Alert, ns.Attempts, ns.ChangedAt, changed = true, core.AlertNone, 0, T, true
			ns.Retry, ns.RetryKind = nil, ""
			if st.Alert == core.AlertSent {
				subs, err := m.st.SubscribersForNode(ctx, id)
				if err != nil {
					m.log.Error("load subscribers failed", "node", id, "err", err)
					continue // retry next cycle
				}
				count(ns)
				onlineN.Add(1)
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, failed := m.sendAll(ctx, sem, subs, core.EventOnline, func(sub core.Subscriber) core.Message {
						return m.texts.Online(node, st.ChangedAt, T, sub.ManageToken)
					})
					if len(failed) > 0 {
						ns.Retry, ns.RetryKind = failed, core.EventOnline
						m.setDown(id, st.ChangedAt)
					}
					m.put(ctx, ns)
				}()
				continue
			}
		}
		if len(ns.Retry) > 0 && !deliverOffline {
			if !retryApplies(ns) {
				ns.Retry, ns.RetryKind, ns.Attempts, changed = nil, "", 0, true
				m.setDown(id, time.Time{})
			} else {
				since := m.down(id)
				if since.IsZero() {
					since = ns.ChangedAt // after a restart the outage start is unknown
				}
				retried.Add(1)
				wg.Add(1)
				go func() {
					defer wg.Done()
					ns = m.retry(ctx, sem, ns, node, since, T)
					count(ns)
					m.put(ctx, ns)
				}()
				continue
			}
		}
		if deliverOffline {
			subs, err := m.st.SubscribersForNode(ctx, id)
			if err != nil {
				m.log.Error("load subscribers failed", "node", id, "err", err)
				continue // retry next cycle
			}
			offlineN.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				ok := len(subs) == 0 // nobody left to notify
				var failed []int64
				if len(subs) > 0 {
					var n int
					n, failed = m.sendAll(ctx, sem, subs, core.EventOffline, func(sub core.Subscriber) core.Message {
						return m.texts.Offline(node, ns.ChangedAt, sub.ManageToken)
					})
					ok = n > 0
				}
				switch {
				case ok:
					ns.Alert, ns.Attempts = core.AlertSent, 0
					if len(failed) > 0 {
						ns.Retry, ns.RetryKind = failed, core.EventOffline
					}
				case ns.Attempts+1 >= maxAttempts:
					m.log.Warn("giving up offline alert", "node", id, "attempts", ns.Attempts+1)
					ns.Alert, ns.Attempts = core.AlertSent, 0
				default:
					ns.Attempts++
				}
				count(ns)
				m.put(ctx, ns)
			}()
			continue
		}
		count(ns)
		if changed {
			m.put(ctx, ns)
		}
	}
	wg.Wait()
	m.cfg.Metrics.Evaluated(len(ids), tally, len(domains), global, warm)
	if multi {
		m.cfg.Metrics.HeldNodes(heldN, unknownN)
		if heldN+unknownN > 0 {
			m.log.Info("nodes held", "source_unhealthy", heldN, "source_unknown", unknownN)
		}
	}
	result = opsmetrics.CycleOK
	m.updateNotices(ctx, snap, ids, global, domains, now)

	if exp, err := m.st.DeleteExpiredPending(ctx, now); err != nil {
		m.log.Error("delete expired pending failed", "err", err)
	} else if len(exp) > 0 {
		m.log.Debug("expired pending deleted", "count", len(exp))
		m.forget(ctx, exp)
	}
	if _, err := m.st.PruneNodeStates(ctx); err != nil {
		m.log.Error("prune node states failed", "err", err)
	}
	m.log.Info("cycle done", "subscribed", len(ids), "offline_alerts", offlineN.Load(), "retries", retried.Load(),
		"recoveries", onlineN.Load(), "suppressed", suppressed.Load(), "warm", warm)
	return nil
}

// updateNotices announces newer firmware to subscribers who opted in, once per
// (subscription, version). Like offline alerts it only runs on accepted data
// and not for nodes in a mass outage; the notice is recorded after delivery.
func (m *Monitor) updateNotices(ctx context.Context, snap core.Snapshot, ids []string, global bool, domains map[string]bool, now time.Time) {
	if m.cfg.Updates == nil {
		return
	}
	var tally opsmetrics.Updates
	var due []core.Node
	infos := map[string]core.UpdateInfo{}
	multi := snap.Multi()
	for _, id := range ids {
		n, ok := snap.Nodes[id]
		if !ok || snap.Timestamp.Sub(n.LastSeen) > m.cfg.OfflineAfter {
			continue
		}
		if multi && (!slices.Contains(m.cfg.FirmwareSources, n.Source) || snap.Sources[n.Source].Held || snap.HeldNodes[id]) {
			continue
		}
		info, known := m.cfg.Updates.Check(n)
		switch {
		case !known:
			tally.Unknown++
		case info.Available == "":
			tally.Current++
		default:
			tally.Available++
			if global || domains[group(multi, n.Source, n.Domain)] {
				continue
			}
			autoupdater := n.Stats != nil && n.Stats.AutoupdaterEnabled
			if autoupdater && (m.cfg.UpdateOutdatedAfter <= 0 || now.Sub(info.Released) < m.cfg.UpdateOutdatedAfter) {
				continue
			}
			due = append(due, n)
			infos[id] = info
		}
	}
	m.cfg.Metrics.FirmwareStates(tally)
	if len(due) == 0 {
		return
	}
	notices, err := m.st.UpdateNotices(ctx)
	if err != nil {
		m.log.Error("load update notices failed", "err", err)
		return
	}
	optins, err := m.st.UpdateOptIns(ctx)
	if err != nil {
		m.log.Error("load update opt-ins failed", "err", err)
		return
	}
	// Retry counts only live while a notice is owed: drop the rest, so a later
	// version starts with a fresh count.
	owedKeys, owedNodes := map[core.NoticeKey]bool{}, map[string]bool{}
	for k := range optins {
		if info, ok := infos[k.NodeID]; ok {
			if last, had := notices[k]; !had || firmware.Newer(last, info.Available) {
				owedKeys[k], owedNodes[k.NodeID] = true, true
			}
		}
	}
	m.downMu.Lock()
	for k := range m.updTries {
		if !owedKeys[k] {
			delete(m.updTries, k)
		}
	}
	m.downMu.Unlock()
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrentSends)
	var sent atomic.Int32
	for _, n := range due {
		info := infos[n.ID]
		if !owedNodes[n.ID] {
			continue // nobody opted in or everyone already has it: no decryption
		}
		subs, err := m.st.SubscribersForNode(ctx, n.ID)
		if err != nil {
			m.log.Error("load subscribers failed", "node", n.ID, "err", err)
			continue
		}
		var owed []core.Subscriber
		for _, sub := range subs {
			last, had := notices[core.NoticeKey{SubscriberID: sub.ID, NodeID: n.ID}]
			if _, ok := m.senders[sub.Channel]; ok && sub.NotifyUpdates && (!had || firmware.Newer(last, info.Available)) {
				owed = append(owed, sub)
			}
		}
		if len(owed) == 0 {
			continue
		}
		sent.Add(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, failed := m.sendAll(ctx, sem, owed, core.EventUpdate, func(sub core.Subscriber) core.Message {
				return m.texts.Update(n, info, now, sub.ManageToken)
			})
			for _, sub := range owed {
				k := core.NoticeKey{SubscriberID: sub.ID, NodeID: n.ID}
				if slices.Contains(failed, sub.ID) {
					// Retried next cycle; given up after maxAttempts like offline alerts.
					if m.bumpTries(k) < maxAttempts {
						continue
					}
					m.log.Warn("giving up update notice", "node", n.ID, "subscriber", sub.ID)
				}
				m.resetTries(k)
				if err := m.st.PutUpdateNotice(ctx, k, info.Available, now); err != nil {
					m.log.Error("store update notice failed", "node", n.ID, "err", err)
				}
			}
		}()
	}
	wg.Wait()
	if s := sent.Load(); s > 0 {
		m.log.Info("update notices", "nodes", s)
	}
}

func (m *Monitor) bumpTries(k core.NoticeKey) int {
	m.downMu.Lock()
	defer m.downMu.Unlock()
	m.updTries[k]++
	return m.updTries[k]
}

func (m *Monitor) resetTries(k core.NoticeKey) {
	m.downMu.Lock()
	defer m.downMu.Unlock()
	delete(m.updTries, k)
}

// forget lets channels clean up after expired requests whose room nobody uses.
func (m *Monitor) forget(ctx context.Context, exp []core.Pending) {
	done := map[string]bool{}
	for _, p := range exp {
		key := string(p.Channel) + "\x00" + p.RoomID
		if p.RoomID == "" || done[key] {
			continue
		}
		done[key] = true
		if _, err := m.st.SubscriberByAddress(ctx, p.Channel, p.Address); !errors.Is(err, core.ErrNotFound) {
			continue // in use, or unknown: leave the room alone
		}
		s, ok := m.senders[p.Channel]
		if !ok {
			continue
		}
		fctx, cancel := context.WithTimeout(ctx, m.cfg.SendTimeout)
		if err := s.Forget(fctx, p.Recipient); err != nil {
			m.log.Warn("forget failed", "channel", p.Channel)
		}
		cancel()
	}
}

func (m *Monitor) put(ctx context.Context, ns core.NodeState) {
	if err := m.st.PutNodeState(ctx, ns); err != nil {
		m.log.Error("store node state failed", "node", ns.NodeID, "err", err)
	}
}

// updateHistory records the last time each node of an accepted snapshot was seen online.
func (m *Monitor) updateHistory(snap core.Snapshot) {
	T := snap.Timestamp
	multi := snap.Multi()
	for id, n := range snap.Nodes {
		if multi && (snap.Sources[n.Source].Held || snap.HeldNodes[id]) {
			continue
		}
		at := n.LastSeen
		if at.IsZero() {
			continue
		}
		if at.After(T) {
			at = T
		}
		h := m.hist[id]
		if at.After(h.at) {
			h.at = at
		}
		h.domain, h.source, h.group = n.Domain, n.Source, group(multi, n.Source, n.Domain)
		m.hist[id] = h
	}
}

// outages evaluates the mass-outage rule globally and per domain. Nodes seen
// online within the period that are offline or missing from the data count as
// recent outages, so vanishing nodes are not overlooked.
func (m *Monitor) outages(snap core.Snapshot) (bool, map[string]bool) {
	T := snap.Timestamp
	edge := T.Add(-m.cfg.OfflineAfter)
	start := edge.Add(-m.cfg.MassOutageWindow)
	multi := snap.Multi()
	var all counts
	per := map[string]*counts{}
	for id, h := range m.hist {
		if !h.at.After(start) {
			delete(m.hist, id)
			continue
		}
		if multi {
			if si, ok := snap.Sources[h.source]; !ok || si.Held || snap.HeldNodes[id] {
				continue // no usable data of its source: neither base nor outage
			}
		}
		c := per[h.group]
		if c == nil {
			c = &counts{}
			per[h.group] = c
		}
		c.base++
		all.base++
		if _, present := snap.Nodes[id]; !present || !h.at.After(edge) {
			c.recent++
			all.recent++
		}
	}
	is := func(c counts) bool {
		return c.recent >= m.cfg.MassOutageMin && float64(c.recent) >= m.cfg.MassOutageRatio*float64(c.base)
	}
	global := is(all)
	res := map[string]bool{}
	for d, c := range per {
		if is(*c) {
			res[d] = true
			m.log.Warn("mass outage", "domain", d, "recent", c.recent, "base", c.base)
		}
	}
	if global {
		m.log.Warn("mass outage", "domain", "*", "recent", all.recent, "base", all.base)
	}
	return global, res
}

// sendAll delivers a message to every subscriber (bounded by the semaphore),
// waits for all of them and returns how many deliveries succeeded and the ids
// of subscribers whose send failed (not those without a sender).
func (m *Monitor) sendAll(ctx context.Context, sem chan struct{}, subs []core.Subscriber, kind core.EventKind, msg func(core.Subscriber) core.Message) (int, []int64) {
	var wg sync.WaitGroup
	var ok atomic.Int32
	var mu sync.Mutex
	var failed []int64
	for _, sub := range subs {
		s, has := m.senders[sub.Channel]
		if !has {
			m.log.Warn("no sender for channel", "channel", sub.Channel, "subscriber", sub.ID)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			sctx, cancel := context.WithTimeout(ctx, m.cfg.SendTimeout)
			defer cancel()
			if err := s.Send(sctx, sub.Recipient, msg(sub)); err != nil {
				res := opsmetrics.SendError
				if sctx.Err() != nil {
					res = opsmetrics.SendTimeout
				}
				m.cfg.Metrics.Send(string(sub.Channel), string(kind), res)
				// The error text may contain addresses, so it is not logged.
				m.log.Warn("send failed", "subscriber", sub.ID, "channel", sub.Channel, "timeout", sctx.Err() != nil)
				mu.Lock()
				failed = append(failed, sub.ID)
				mu.Unlock()
				return
			}
			m.cfg.Metrics.Send(string(sub.Channel), string(kind), opsmetrics.SendOK)
			ok.Add(1)
		}()
	}
	wg.Wait()
	slices.Sort(failed)
	return int(ok.Load()), failed
}

// retryApplies reports whether the node still is in the situation its retry list refers to.
func retryApplies(ns core.NodeState) bool {
	switch ns.RetryKind {
	case core.EventOffline:
		return !ns.Online && ns.Alert == core.AlertSent
	case core.EventOnline:
		return ns.Online
	}
	return false
}

// retry resends the message of ns.RetryKind to the subscribers still owed it
// and returns the updated state; it gives up after maxAttempts cycles.
func (m *Monitor) retry(ctx context.Context, sem chan struct{}, ns core.NodeState, node core.Node, since, T time.Time) core.NodeState {
	subs, err := m.st.SubscribersForNode(ctx, ns.NodeID)
	if err != nil {
		m.log.Error("load subscribers failed", "node", ns.NodeID, "err", err)
		return ns // retry next cycle
	}
	var owed []core.Subscriber
	for _, sub := range subs {
		if slices.Contains(ns.Retry, sub.ID) {
			owed = append(owed, sub)
		}
	}
	kind := ns.RetryKind
	var failed []int64
	if len(owed) > 0 {
		_, failed = m.sendAll(ctx, sem, owed, kind, func(sub core.Subscriber) core.Message {
			if kind == core.EventOnline {
				return m.texts.Online(node, since, T, sub.ManageToken)
			}
			return m.texts.Offline(node, ns.ChangedAt, sub.ManageToken)
		})
	}
	ns.Attempts++
	switch {
	case len(failed) == 0:
		ns.Retry, ns.RetryKind, ns.Attempts = nil, "", 0
	case ns.Attempts >= maxAttempts:
		m.log.Warn("giving up retry", "node", ns.NodeID, "kind", kind, "failed", len(failed), "attempts", ns.Attempts)
		ns.Retry, ns.RetryKind, ns.Attempts = nil, "", 0
	default:
		ns.Retry = failed
	}
	if len(ns.Retry) == 0 {
		m.setDown(ns.NodeID, time.Time{})
	}
	return ns
}

// setDown remembers when the outage of a node began; a zero time forgets it.
func (m *Monitor) setDown(id string, t time.Time) {
	m.downMu.Lock()
	defer m.downMu.Unlock()
	if t.IsZero() {
		delete(m.downSince, id)
		return
	}
	m.downSince[id] = t
}

func (m *Monitor) down(id string) time.Time {
	m.downMu.Lock()
	defer m.downMu.Unlock()
	return m.downSince[id]
}
