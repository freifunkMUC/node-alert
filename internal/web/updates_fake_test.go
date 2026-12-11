package web

import (
	"context"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

func (f *fakeStore) SetNotifyUpdates(_ context.Context, id int64, on bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.subs[id]
	if !ok {
		return core.ErrNotFound
	}
	s.NotifyUpdates = on
	f.subs[id] = s
	return nil
}

func (f *fakeStore) UpdateNotices(context.Context) (map[core.NoticeKey]string, error) {
	return nil, nil
}

func (f *fakeStore) UpdateOptIns(context.Context) (map[core.NoticeKey]bool, error) {
	return nil, nil
}

func (f *fakeStore) PutUpdateNotice(context.Context, core.NoticeKey, string, time.Time) error {
	return nil
}
