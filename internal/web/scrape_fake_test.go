package web

import (
	"context"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

type scrapeTok struct {
	token   string
	created time.Time
}

func (f *fakeStore) SetScrapeToken(_ context.Context, id int64, token string, now time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.scrape == nil {
		f.scrape = map[int64]scrapeTok{}
	}
	f.scrape[id] = scrapeTok{token, now}
	return nil
}

func (f *fakeStore) DeleteScrapeToken(_ context.Context, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.scrape, id)
	return nil
}

func (f *fakeStore) ScrapeTokenCreated(_ context.Context, id int64) (time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.scrape[id].created, nil
}

func (f *fakeStore) SubscriberByScrapeToken(_ context.Context, token string) (core.Subscriber, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, t := range f.scrape {
		if t.token == token {
			if s, ok := f.subs[id]; ok {
				return s, nil
			}
		}
	}
	return core.Subscriber{}, core.ErrNotFound
}

func (f *fakeStore) Stats(context.Context) (core.StoreStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return core.StoreStats{Subscriptions: len(f.subs), ScrapeTokens: len(f.scrape)}, nil
}
