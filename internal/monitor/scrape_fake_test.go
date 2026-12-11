package monitor

import (
	"context"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

func (f *fakeStore) SetScrapeToken(context.Context, int64, string, time.Time) error { return nil }
func (f *fakeStore) DeleteScrapeToken(context.Context, int64) error                 { return nil }
func (f *fakeStore) ScrapeTokenCreated(context.Context, int64) (time.Time, error) {
	return time.Time{}, nil
}
func (f *fakeStore) SubscriberByScrapeToken(context.Context, string) (core.Subscriber, error) {
	return core.Subscriber{}, core.ErrNotFound
}
func (f *fakeStore) Stats(context.Context) (core.StoreStats, error) { return core.StoreStats{}, nil }
