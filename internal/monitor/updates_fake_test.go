package monitor

import (
	"context"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

func (s *fakeStore) SetNotifyUpdates(_ context.Context, id int64, on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for node, subs := range s.subs {
		for i := range subs {
			if subs[i].ID == id {
				s.subs[node][i].NotifyUpdates = on
			}
		}
	}
	return nil
}

func (s *fakeStore) UpdateNotices(context.Context) (map[core.NoticeKey]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[core.NoticeKey]string, len(s.notices))
	for k, v := range s.notices {
		out[k] = v
	}
	return out, nil
}

func (s *fakeStore) UpdateOptIns(context.Context) (map[core.NoticeKey]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[core.NoticeKey]bool{}
	for node, subs := range s.subs {
		for _, sub := range subs {
			if sub.NotifyUpdates {
				out[core.NoticeKey{SubscriberID: sub.ID, NodeID: node}] = true
			}
		}
	}
	return out, nil
}

func (s *fakeStore) PutUpdateNotice(_ context.Context, k core.NoticeKey, v string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.notices == nil {
		s.notices = map[core.NoticeKey]string{}
	}
	s.notices[k] = v
	return nil
}
