package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/freifunkMUC/node-alert/internal/core"
)

var ctx = context.Background()

func testKeys(t *testing.T, seed string) Keys {
	t.Helper()
	k, err := DeriveKeys([]byte(strings.Repeat(seed, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func open(t *testing.T) *SQLite {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"), testKeys(t, "k"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func pend(token string, ch core.Channel, addr string, nodes ...string) core.Pending {
	now := time.Now()
	return core.Pending{
		Token:     token,
		Recipient: core.Recipient{Channel: ch, Address: addr},
		NodeIDs:   nodes,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}
}

func TestPendingLifecycle(t *testing.T) {
	s := open(t)
	p := pend("t1", core.ChannelEmail, "a@example.org", "n2", "n1")
	p.RoomID, p.Secret = "room", "sec"
	if err := s.CreatePending(ctx, p); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetPending(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Address != p.Address || got.RoomID != "room" || got.Secret != "sec" || !slices.Equal(got.NodeIDs, []string{"n2", "n1"}) {
		t.Fatalf("got %+v", got)
	}
	if got.ExpiresAt.Location() != time.UTC || got.ExpiresAt.Unix() != p.ExpiresAt.Unix() {
		t.Fatalf("expires %v", got.ExpiresAt)
	}
	if _, err := s.GetPending(ctx, "nope"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	expired := pend("old", core.ChannelEmail, "a@example.org")
	expired.CreatedAt = time.Now().Add(-2 * time.Hour)
	expired.ExpiresAt = time.Now().Add(-time.Hour)
	if err := s.CreatePending(ctx, expired); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetPending(ctx, "old"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("expired: %v", err)
	}
	n, err := s.CountPendingForAddress(ctx, core.ChannelEmail, "a@example.org", time.Now().Add(-3*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("count %d %v", n, err)
	}
	n, _ = s.CountPendingForAddress(ctx, core.ChannelEmail, "a@example.org", time.Now().Add(-time.Minute))
	if n != 1 {
		t.Fatalf("count since %d", n)
	}
	if del, err := s.DeleteExpiredPending(ctx, time.Now()); err != nil || len(del) != 1 {
		t.Fatalf("delete expired %v %v", del, err)
	}
}

func TestTelegramEmptyAddressNoCollision(t *testing.T) {
	s := open(t)
	for i := range 3 {
		if err := s.CreatePending(ctx, pend(fmt.Sprint("tg", i), core.ChannelTelegram, "", "n1")); err != nil {
			t.Fatal(err)
		}
	}
	a, err := s.ConfirmPending(ctx, "tg0", "111", "m1", time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.ConfirmPending(ctx, "tg1", "222", "m2", time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == b.ID || a.Address != "111" || b.Address != "222" {
		t.Fatalf("%+v %+v", a, b)
	}
}

func TestConfirmPending(t *testing.T) {
	s := open(t)
	now := time.Now().Truncate(time.Second)
	p := pend("t1", core.ChannelMatrix, "@u:example.org", "b", "a", "a")
	if err := s.CreatePending(ctx, p); err != nil {
		t.Fatal(err)
	}
	sub, err := s.ConfirmPending(ctx, "t1", "", "manage1", now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if sub.ID == 0 || sub.ManageToken != "manage1" || !sub.VerifiedAt.Equal(now) || !sub.CreatedAt.Equal(now) || sub.Address != "@u:example.org" {
		t.Fatalf("%+v", sub)
	}
	ids, _ := s.NodeIDs(ctx, sub.ID)
	if !slices.Equal(ids, []string{"a", "b"}) {
		t.Fatalf("ids %v", ids)
	}
	if _, err := s.GetPending(ctx, "t1"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("pending not deleted: %v", err)
	}
	if _, err := s.ConfirmPending(ctx, "t1", "", "x", now, 0); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("second confirm: %v", err)
	}

	// Reuse: keeps token, fills empty room, adds node, secret stays empty.
	p2 := pend("t2", core.ChannelMatrix, "@u:example.org", "c", "a")
	p2.RoomID = "!room"
	if err := s.CreatePending(ctx, p2); err != nil {
		t.Fatal(err)
	}
	sub2, err := s.ConfirmPending(ctx, "t2", "", "manage2", now.Add(time.Minute), 0)
	if err != nil {
		t.Fatal(err)
	}
	if sub2.ID != sub.ID || sub2.ManageToken != "manage1" || sub2.RoomID != "!room" || !sub2.VerifiedAt.Equal(now) {
		t.Fatalf("%+v", sub2)
	}
	ids, _ = s.NodeIDs(ctx, sub.ID)
	if !slices.Equal(ids, []string{"a", "b", "c"}) {
		t.Fatalf("ids %v", ids)
	}

	// Existing non-empty RoomID is not overwritten.
	p3 := pend("t3", core.ChannelMatrix, "@u:example.org")
	p3.RoomID = "!other"
	_ = s.CreatePending(ctx, p3)
	sub3, err := s.ConfirmPending(ctx, "t3", "", "m3", now, 0)
	if err != nil || sub3.RoomID != "!room" {
		t.Fatalf("%+v %v", sub3, err)
	}
	got, _ := s.SubscriberByAddress(ctx, core.ChannelMatrix, "@u:example.org")
	if got.RoomID != "!room" {
		t.Fatalf("persisted %+v", got)
	}

	// Override address + webhook secret fill.
	p4 := pend("t4", core.ChannelWebhook, "https://x.example/hook")
	p4.Secret = "s"
	_ = s.CreatePending(ctx, p4)
	sub4, err := s.ConfirmPending(ctx, "t4", "https://y.example/hook", "m4", now, 0)
	if err != nil || sub4.Address != "https://y.example/hook" || sub4.Secret != "s" {
		t.Fatalf("%+v %v", sub4, err)
	}

	// Expired.
	pe := pend("t5", core.ChannelEmail, "e@example.org", "a")
	pe.ExpiresAt = now.Add(time.Minute)
	_ = s.CreatePending(ctx, pe)
	if _, err := s.ConfirmPending(ctx, "t5", "", "m5", now.Add(2*time.Minute), 0); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("expired confirm: %v", err)
	}
	if _, err := s.SubscriberByAddress(ctx, core.ChannelEmail, "e@example.org"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("subscriber created: %v", err)
	}
}

func TestSubscribersAndCascade(t *testing.T) {
	s := open(t)
	now := time.Now()
	mk := func(tok, addr string, nodes ...string) core.Subscriber {
		if err := s.CreatePending(ctx, pend(tok, core.ChannelEmail, addr, nodes...)); err != nil {
			t.Fatal(err)
		}
		sub, err := s.ConfirmPending(ctx, tok, "", "mt-"+tok, now, 0)
		if err != nil {
			t.Fatal(err)
		}
		return sub
	}
	a := mk("a", "a@example.org", "n1", "n2")
	b := mk("b", "b@example.org", "n2", "n3")

	if got, err := s.SubscriberByManageToken(ctx, "mt-a"); err != nil || got.ID != a.ID {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := s.SubscriberByManageToken(ctx, "zzz"); !errors.Is(err, core.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.SubscriberByAddress(ctx, core.ChannelEmail, "zzz"); !errors.Is(err, core.ErrNotFound) {
		t.Fatal(err)
	}
	subs, err := s.SubscribersForNode(ctx, "n2")
	if err != nil || len(subs) != 2 {
		t.Fatalf("%v %v", subs, err)
	}
	if err := s.AddSubscription(ctx, a.ID, "n9", now, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.AddSubscription(ctx, a.ID, "n9", now, 0); err != nil {
		t.Fatalf("duplicate add: %v", err)
	}
	if err := s.RemoveSubscription(ctx, a.ID, "n1"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveSubscription(ctx, a.ID, "n1"); err != nil {
		t.Fatalf("remove twice: %v", err)
	}
	ids, _ := s.NodeIDs(ctx, a.ID)
	if !slices.Equal(ids, []string{"n2", "n9"}) {
		t.Fatalf("%v", ids)
	}
	all, _ := s.SubscribedNodeIDs(ctx)
	if !slices.Equal(all, []string{"n2", "n3", "n9"}) {
		t.Fatalf("%v", all)
	}

	if err := s.DeleteSubscriber(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSubscriber(ctx, a.ID); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("delete unknown: %v", err)
	}
	if ids, _ := s.NodeIDs(ctx, a.ID); len(ids) != 0 {
		t.Fatalf("cascade failed: %v", ids)
	}
	all, _ = s.SubscribedNodeIDs(ctx)
	if !slices.Equal(all, []string{"n2", "n3"}) {
		t.Fatalf("%v", all)
	}
	if ids, _ := s.NodeIDs(ctx, b.ID); len(ids) != 2 {
		t.Fatalf("b affected: %v", ids)
	}
}

func TestNodeStates(t *testing.T) {
	s := open(t)
	now := time.Now()
	sub := func() core.Subscriber {
		_ = s.CreatePending(ctx, pend("t", core.ChannelEmail, "a@example.org", "n1"))
		r, err := s.ConfirmPending(ctx, "t", "", "m", now, 0)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}()
	st := core.NodeState{NodeID: "n1", Hostname: "h1", Online: false, Alert: core.AlertSent, ChangedAt: now}
	if err := s.PutNodeState(ctx, st); err != nil {
		t.Fatal(err)
	}
	if err := s.PutNodeState(ctx, core.NodeState{NodeID: "gone", Online: true}); err != nil {
		t.Fatal(err)
	}
	m, err := s.NodeStates(ctx)
	if err != nil || len(m) != 2 {
		t.Fatalf("%v %v", m, err)
	}
	got := m["n1"]
	if got.Hostname != "h1" || got.Online || got.Alert != core.AlertSent || got.ChangedAt.Unix() != now.Unix() {
		t.Fatalf("%+v", got)
	}
	if !m["gone"].ChangedAt.IsZero() || !m["gone"].Online {
		t.Fatalf("%+v", m["gone"])
	}
	st.Online, st.Alert = true, core.AlertNone
	_ = s.PutNodeState(ctx, st)
	m, _ = s.NodeStates(ctx)
	if !m["n1"].Online || m["n1"].Alert != core.AlertNone {
		t.Fatalf("%+v", m["n1"])
	}
	n, err := s.PruneNodeStates(ctx)
	if err != nil || n != 1 {
		t.Fatalf("prune %d %v", n, err)
	}
	m, _ = s.NodeStates(ctx)
	if _, ok := m["n1"]; !ok || len(m) != 1 {
		t.Fatalf("%v", m)
	}
	_ = s.DeleteSubscriber(ctx, sub.ID)
	if n, _ = s.PruneNodeStates(ctx); n != 1 {
		t.Fatalf("prune after delete %d", n)
	}
}

func TestReopenIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	s, err := Open(path, testKeys(t, "k"))
	if err != nil {
		t.Fatal(err)
	}
	_ = s.CreatePending(ctx, pend("t", core.ChannelEmail, "a@example.org", "n1"))
	var v int
	_ = s.db.QueryRow(`PRAGMA user_version`).Scan(&v)
	if v != len(migrations) {
		t.Fatalf("version %d", v)
	}
	var fk int
	_ = s.db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk)
	if fk != 1 {
		t.Fatal("foreign keys off")
	}
	_ = s.Close()
	s, err = Open(path, testKeys(t, "k"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.GetPending(ctx, "t"); err != nil {
		t.Fatalf("data lost: %v", err)
	}
}

func TestConcurrent(t *testing.T) {
	s := open(t)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok := fmt.Sprint("t", i)
			addr := fmt.Sprintf("u%d@example.org", i%5)
			if err := s.CreatePending(ctx, pend(tok, core.ChannelEmail, addr, "n1", fmt.Sprint("n", i))); err != nil {
				t.Error(err)
				return
			}
			sub, err := s.ConfirmPending(ctx, tok, "", core.NewToken(), time.Now(), 0)
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = s.SubscribersForNode(ctx, "n1")
			_ = s.PutNodeState(ctx, core.NodeState{NodeID: "n1", Online: i%2 == 0})
			_, _ = s.NodeIDs(ctx, sub.ID)
		}()
	}
	wg.Wait()
	subs, err := s.SubscribersForNode(ctx, "n1")
	if err != nil || len(subs) != 5 {
		t.Fatalf("%d %v", len(subs), err)
	}
}

func TestDeriveKeys(t *testing.T) {
	if _, err := DeriveKeys([]byte("short")); err == nil {
		t.Fatal("short master accepted")
	}
	k := testKeys(t, "k")
	if string(k.enc) == string(k.index) {
		t.Fatal("enc and index keys equal")
	}
	if _, err := Open(filepath.Join(t.TempDir(), "z.db"), Keys{}); err == nil {
		t.Fatal("zero keys accepted")
	}
}

func TestNoPlaintextAtRest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "p.db")
	s, err := Open(path, testKeys(t, "k"))
	if err != nil {
		t.Fatal(err)
	}
	secrets := []string{"alice.secret@example.org", "!roomid:example.org", "hmac-secret-value", "manage-token-abcdef", "pending-token-123456"}
	p := pend(secrets[4], core.ChannelEmail, secrets[0], "n1")
	p.RoomID, p.Secret = secrets[1], secrets[2]
	if err := s.CreatePending(ctx, p); err != nil {
		t.Fatal(err)
	}
	// A second pending stays unconfirmed so pending rows are on disk too.
	p2 := pend("other-pending-token", core.ChannelWebhook, "https://hook.example/x", "n2")
	p2.RoomID, p2.Secret = secrets[1], secrets[2]
	if err := s.CreatePending(ctx, p2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfirmPending(ctx, "other-pending-token", "", secrets[3], time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	// secrets[4] stays pending, so pending rows are on disk too; read all files before checkpointing.
	check := func() {
		t.Helper()
		files, _ := filepath.Glob(path + "*")
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, sec := range append(secrets, "https://hook.example/x", "other-pending-token") {
				if strings.Contains(string(b), sec) {
					t.Fatalf("plaintext value found in %s", filepath.Base(f))
				}
			}
		}
	}
	check()
	if _, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	check()
	_ = s.Close()
	check()
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
}

func TestWrongKeyAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.db")
	s, err := Open(path, testKeys(t, "a"))
	if err != nil {
		t.Fatal(err)
	}
	_ = s.CreatePending(ctx, pend("t", core.ChannelEmail, "a@example.org", "n1"))
	if _, err := s.ConfirmPending(ctx, "t", "", "mt", time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	if _, err := Open(path, testKeys(t, "b")); err == nil || !strings.Contains(err.Error(), "wrong DATA_KEY") {
		t.Fatalf("different key: %v", err)
	}
	s, err = Open(path, testKeys(t, "a"))
	if err != nil {
		t.Fatalf("same key: %v", err)
	}
	defer func() { _ = s.Close() }()
	if sub, err := s.SubscriberByAddress(ctx, core.ChannelEmail, "a@example.org"); err != nil || sub.ManageToken != "mt" {
		t.Fatalf("%+v %v", sub, err)
	}
	if sub, err := s.SubscriberByManageToken(ctx, "mt"); err != nil || sub.Address != "a@example.org" {
		t.Fatalf("%+v %v", sub, err)
	}
	if _, err := s.SubscriberByAddress(ctx, core.ChannelMatrix, "a@example.org"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("channel not part of lookup: %v", err)
	}
}

func TestTamperDetected(t *testing.T) {
	s := open(t)
	_ = s.CreatePending(ctx, pend("t", core.ChannelEmail, "a@example.org", "n1"))
	sub, err := s.ConfirmPending(ctx, "t", "", "mt", time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	// Flip a ciphertext byte.
	if _, err := s.db.Exec(`UPDATE subscribers SET address = substr(address,1,20) || x'00' || substr(address,22) WHERE id = ?`, sub.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SubscriberByManageToken(ctx, "mt"); err == nil || errors.Is(err, core.ErrNotFound) {
		t.Fatalf("tamper undetected: %v", err)
	}
	// Swapping ciphertext between columns fails via AAD.
	if _, err := s.db.Exec(`UPDATE subscribers SET address = manage_token, room_id = NULL WHERE id = ?`, sub.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SubscriberByManageToken(ctx, "mt"); err == nil || strings.Contains(err.Error(), "example.org") {
		t.Fatalf("swap undetected or leaky error: %v", err)
	}
}

func confirm(t *testing.T, s *SQLite, tok, addr string, max int, nodes ...string) (core.Subscriber, error) {
	t.Helper()
	if err := s.CreatePending(ctx, pend(tok, core.ChannelEmail, addr, nodes...)); err != nil {
		t.Fatal(err)
	}
	return s.ConfirmPending(ctx, tok, "", "m-"+tok, time.Now(), max)
}

func TestConfirmLimit(t *testing.T) {
	s := open(t)
	if _, err := confirm(t, s, "t1", "a@example.org", 2, "n1", "n2", "n3"); !errors.Is(err, core.ErrLimit) {
		t.Fatalf("new subscriber: %v", err)
	}
	if _, err := s.GetPending(ctx, "t1"); err != nil {
		t.Fatalf("pending must stay: %v", err)
	}
	if _, err := s.SubscriberByAddress(ctx, core.ChannelEmail, "a@example.org"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("subscriber created despite limit: %v", err)
	}
	sub, err := confirm(t, s, "t2", "b@example.org", 2, "n1", "n2")
	if err != nil {
		t.Fatal(err)
	}
	// Union, not sum: n2 is already subscribed, so 2 nodes in total.
	if _, err := confirm(t, s, "t3", "b@example.org", 2, "n2"); err != nil {
		t.Fatalf("union within limit: %v", err)
	}
	if _, err := confirm(t, s, "t4", "b@example.org", 2, "n3"); !errors.Is(err, core.ErrLimit) {
		t.Fatalf("existing subscriber: %v", err)
	}
	ids, _ := s.NodeIDs(ctx, sub.ID)
	if !slices.Equal(ids, []string{"n1", "n2"}) {
		t.Fatalf("nodes %v", ids)
	}
	if _, err := s.GetPending(ctx, "t4"); err != nil {
		t.Fatalf("pending must stay: %v", err)
	}
}

func TestAddSubscriptionLimit(t *testing.T) {
	s := open(t)
	sub, err := confirm(t, s, "t", "a@example.org", 0, "n1", "n2")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := s.AddSubscription(ctx, sub.ID, "n1", now, 2); err != nil {
		t.Fatalf("existing node is a no-op: %v", err)
	}
	if err := s.AddSubscription(ctx, sub.ID, "n3", now, 2); !errors.Is(err, core.ErrLimit) {
		t.Fatalf("want ErrLimit: %v", err)
	}
	if err := s.AddSubscription(ctx, sub.ID, "n3", now, 3); err != nil {
		t.Fatal(err)
	}
	if ids, _ := s.NodeIDs(ctx, sub.ID); len(ids) != 3 {
		t.Fatalf("nodes %v", ids)
	}
}

func TestDeleteExpiredPendingReturnsRows(t *testing.T) {
	s := open(t)
	p := pend("old", core.ChannelMatrix, "@a:example.org", "n1", "n2")
	p.RoomID, p.Secret = "!r:example.org", "sec"
	p.CreatedAt = time.Now().Add(-2 * time.Hour)
	p.ExpiresAt = time.Now().Add(-time.Hour)
	if err := s.CreatePending(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := s.CreatePending(ctx, pend("fresh", core.ChannelEmail, "b@example.org", "n1")); err != nil {
		t.Fatal(err)
	}
	got, err := s.DeleteExpiredPending(ctx, time.Now())
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	g := got[0]
	if g.Token != "" || g.Channel != core.ChannelMatrix || g.Address != "@a:example.org" || g.RoomID != "!r:example.org" ||
		g.Secret != "sec" || !slices.Equal(g.NodeIDs, p.NodeIDs) || g.ExpiresAt.Unix() != p.ExpiresAt.Unix() || g.CreatedAt.Unix() != p.CreatedAt.Unix() {
		t.Fatalf("%+v", g)
	}
	if got, err := s.DeleteExpiredPending(ctx, time.Now()); err != nil || len(got) != 0 {
		t.Fatalf("second run %v %v", got, err)
	}
	if _, err := s.GetPending(ctx, "fresh"); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteSubscriberRemovesPendings(t *testing.T) {
	s := open(t)
	sub, err := confirm(t, s, "t", "a@example.org", 0, "n1")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []core.Pending{
		pend("same", core.ChannelEmail, "a@example.org", "n2"),
		pend("otheraddr", core.ChannelEmail, "b@example.org", "n2"),
		pend("otherchan", core.ChannelWebhook, "a@example.org", "n2"),
	} {
		if err := s.CreatePending(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteSubscriber(ctx, sub.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetPending(ctx, "same"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("same-address pending survived: %v", err)
	}
	for _, tok := range []string{"otheraddr", "otherchan"} {
		if _, err := s.GetPending(ctx, tok); err != nil {
			t.Fatalf("%s: %v", tok, err)
		}
	}
	if err := s.DeleteSubscriber(ctx, sub.ID); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestNodeStateDomainAttempts(t *testing.T) {
	s := open(t)
	now := time.Now()
	st := core.NodeState{NodeID: "n1", Hostname: "h", Domain: "dom-a", Alert: core.AlertPending, Attempts: 3, ChangedAt: now}
	if err := s.PutNodeState(ctx, st); err != nil {
		t.Fatal(err)
	}
	st.Attempts, st.Alert = 4, core.AlertSent
	if err := s.PutNodeState(ctx, st); err != nil {
		t.Fatal(err)
	}
	m, err := s.NodeStates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if g := m["n1"]; g.Domain != "dom-a" || g.Attempts != 4 || g.Alert != core.AlertSent {
		t.Fatalf("%+v", g)
	}
	st.Alert = core.AlertPending
	_ = s.PutNodeState(ctx, st)
	m, _ = s.NodeStates(ctx)
	if m["n1"].Alert != core.AlertPending {
		t.Fatalf("%+v", m["n1"])
	}
}

func TestRowSwapDetected(t *testing.T) {
	s := open(t)
	a, err := confirm(t, s, "ta", "a@example.org", 0, "n1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := confirm(t, s, "tb", "b@example.org", 0, "n1"); err != nil {
		t.Fatal(err)
	}
	// Move b's address ciphertext (and index) onto a's row.
	if _, err := s.db.Exec(`UPDATE subscribers SET address = (SELECT address FROM subscribers WHERE manage_idx = ?)
		WHERE id = ?`, s.keys.manageIdx("m-tb"), a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SubscriberByManageToken(ctx, "m-ta"); err == nil || errors.Is(err, core.ErrNotFound) {
		t.Fatalf("address swap undetected: %v", err)
	}
	// Swapping a secret column between rows is detected as well.
	s2 := open(t)
	for _, x := range []string{"a", "b"} {
		p := pend("t"+x, core.ChannelEmail, x+"@example.org", "n1")
		p.Secret = "secret-" + x
		if err := s2.CreatePending(ctx, p); err != nil {
			t.Fatal(err)
		}
		if _, err := s2.ConfirmPending(ctx, "t"+x, "", "m-"+x, time.Now(), 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s2.db.Exec(`UPDATE subscribers SET secret = (SELECT secret FROM subscribers WHERE manage_idx = ?)
		WHERE manage_idx = ?`, s2.keys.manageIdx("m-b"), s2.keys.manageIdx("m-a")); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.SubscriberByManageToken(ctx, "m-a"); err == nil || errors.Is(err, core.ErrNotFound) {
		t.Fatalf("secret swap undetected: %v", err)
	}
	// Pending rows are bound to their token.
	s3 := open(t)
	for _, x := range []string{"a", "b"} {
		if err := s3.CreatePending(ctx, pend("p"+x, core.ChannelEmail, x+"@example.org", "n1")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s3.db.Exec(`UPDATE pending SET address = (SELECT address FROM pending WHERE token_idx = ?) WHERE token_idx = ?`,
		s3.keys.pendingIdx("pb"), s3.keys.pendingIdx("pa")); err != nil {
		t.Fatal(err)
	}
	if _, err := s3.GetPending(ctx, "pa"); err == nil || errors.Is(err, core.ErrNotFound) {
		t.Fatalf("pending swap undetected: %v", err)
	}
}

func TestScrapeTokens(t *testing.T) {
	s := open(t)
	a, err := confirm(t, s, "pa", "a@example.org", 0, "n1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := confirm(t, s, "pb", "b@example.org", 0, "n1")
	if err != nil {
		t.Fatal(err)
	}
	if c, err := s.ScrapeTokenCreated(ctx, a.ID); err != nil || !c.IsZero() {
		t.Fatalf("created = %v %v", c, err)
	}
	if err := s.DeleteScrapeToken(ctx, a.ID); err != nil {
		t.Fatalf("delete without token: %v", err)
	}
	if _, err := s.SubscriberByScrapeToken(ctx, "unknown"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	t1 := time.Unix(1_700_000_000, 0)
	if err := s.SetScrapeToken(ctx, a.ID, "scrape-old", t1); err != nil {
		t.Fatal(err)
	}
	if err := s.SetScrapeToken(ctx, b.ID, "scrape-b", t1); err != nil {
		t.Fatal(err)
	}
	got, err := s.SubscriberByScrapeToken(ctx, "scrape-old")
	if err != nil || got.ID != a.ID || got.Address != "a@example.org" {
		t.Fatalf("lookup: %+v %v", got, err)
	}
	if c, _ := s.ScrapeTokenCreated(ctx, a.ID); c.Unix() != t1.Unix() {
		t.Fatalf("created = %v", c)
	}
	// A manage token is not a scrape token.
	if _, err := s.SubscriberByScrapeToken(ctx, "m-pa"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("manage token accepted: %v", err)
	}
	t2 := t1.Add(time.Hour)
	if err := s.SetScrapeToken(ctx, a.ID, "scrape-new", t2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SubscriberByScrapeToken(ctx, "scrape-old"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("old token still valid: %v", err)
	}
	if got, err := s.SubscriberByScrapeToken(ctx, "scrape-new"); err != nil || got.ID != a.ID {
		t.Fatalf("new: %+v %v", got, err)
	}
	if c, _ := s.ScrapeTokenCreated(ctx, a.ID); c.Unix() != t2.Unix() {
		t.Fatalf("created after replace = %v", c)
	}
	if err := s.DeleteScrapeToken(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SubscriberByScrapeToken(ctx, "scrape-new"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("deleted token valid: %v", err)
	}
	if err := s.DeleteSubscriber(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SubscriberByScrapeToken(ctx, "scrape-b"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("token survived subscriber delete: %v", err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM scrape_tokens`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows = %d %v", n, err)
	}
	if err := s.SetScrapeToken(ctx, 9999, "x", t1); err == nil {
		t.Fatal("token for unknown subscriber accepted")
	}
}

func TestScrapeTokenNotAtRest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	s, err := Open(path, testKeys(t, "k"))
	if err != nil {
		t.Fatal(err)
	}
	sub, err := confirm(t, s, "pa", "a@example.org", 0, "n1")
	if err != nil {
		t.Fatal(err)
	}
	const tok = "scrape-token-plaintext-xyz"
	if err := s.SetScrapeToken(ctx, sub.ID, tok, time.Now()); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		files, _ := filepath.Glob(path + "*")
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), tok) {
				t.Fatalf("token in %s", filepath.Base(f))
			}
		}
	}
	check()
	if _, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	check()
	_ = s.Close()
	check()
}

func TestStats(t *testing.T) {
	s := open(t)
	st, err := s.Stats(ctx)
	if err != nil || len(st.Subscribers) != 0 || st.Subscriptions != 0 || st.Pending != 0 || st.ScrapeTokens != 0 {
		t.Fatalf("empty: %+v %v", st, err)
	}
	a, _ := confirm(t, s, "pa", "a@example.org", 0, "n1", "n2")
	if _, err := confirm(t, s, "pb", "b@example.org", 0, "n1"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreatePending(ctx, pend("ph", core.ChannelWebhook, "https://hook.example/x", "n3")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfirmPending(ctx, "ph", "", "m-ph", time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if err := s.CreatePending(ctx, pend("open", core.ChannelEmail, "c@example.org", "n1")); err != nil {
		t.Fatal(err)
	}
	exp := pend("gone", core.ChannelEmail, "d@example.org")
	exp.CreatedAt, exp.ExpiresAt = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	if err := s.CreatePending(ctx, exp); err != nil {
		t.Fatal(err)
	}
	if err := s.SetScrapeToken(ctx, a.ID, "tok", time.Now()); err != nil {
		t.Fatal(err)
	}
	st, err = s.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Subscribers[core.ChannelEmail] != 2 || st.Subscribers[core.ChannelWebhook] != 1 ||
		st.Subscriptions != 4 || st.Pending != 1 || st.ScrapeTokens != 1 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestNodeStateRetryRoundTrip(t *testing.T) {
	s := open(t)
	st := core.NodeState{NodeID: "aa0000000001", Online: false, Alert: core.AlertSent, Attempts: 2,
		ChangedAt: time.Now(), Retry: []int64{3, 7}, RetryKind: core.EventOffline}
	if err := s.PutNodeState(ctx, st); err != nil {
		t.Fatal(err)
	}
	m, err := s.NodeStates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if g := m[st.NodeID]; !slices.Equal(g.Retry, []int64{3, 7}) || g.RetryKind != core.EventOffline {
		t.Fatalf("%+v", g)
	}
	st.Retry, st.RetryKind = nil, ""
	if err := s.PutNodeState(ctx, st); err != nil {
		t.Fatal(err)
	}
	m, _ = s.NodeStates(ctx)
	if g := m[st.NodeID]; g.Retry != nil || g.RetryKind != "" {
		t.Fatalf("not cleared: %+v", g)
	}
}

func TestRotateManageToken(t *testing.T) {
	s := open(t)
	a, err := confirm(t, s, "pa", "a@example.org", 0, "n1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := confirm(t, s, "pb", "b@example.org", 0, "n1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetScrapeToken(ctx, a.ID, "scrape-a", time.Now()); err != nil {
		t.Fatal(err)
	}
	old := a.ManageToken
	got, err := s.RotateManageToken(ctx, a.ID, "new-token")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != a.ID || got.ManageToken != "new-token" || got.Address != a.Address {
		t.Fatalf("%+v", got)
	}
	if _, err := s.SubscriberByManageToken(ctx, old); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("old token: %v", err)
	}
	if g, err := s.SubscriberByManageToken(ctx, "new-token"); err != nil || g.ID != a.ID || g.ManageToken != "new-token" {
		t.Fatalf("new token: %+v %v", g, err)
	}
	if g, err := s.SubscriberByScrapeToken(ctx, "scrape-a"); err != nil || g.ID != a.ID {
		t.Fatalf("scrape token: %+v %v", g, err)
	}
	if g, err := s.SubscriberByManageToken(ctx, b.ManageToken); err != nil || g.ID != b.ID {
		t.Fatalf("other subscriber: %+v %v", g, err)
	}
	if _, err := s.RotateManageToken(ctx, 9999, "x"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unknown id: %v", err)
	}
}

func TestNotifyUpdatesFlag(t *testing.T) {
	s := open(t)
	now := time.Now()
	p := pend("t1", core.ChannelEmail, "a@example.org", "n1")
	if err := s.CreatePending(ctx, p); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetPending(ctx, "t1"); got.NotifyUpdates {
		t.Error("pending opted in by default")
	}
	sub, err := s.ConfirmPending(ctx, "t1", "", "m1", now, 20)
	if err != nil || sub.NotifyUpdates {
		t.Fatalf("default must be off: %v %+v", err, sub)
	}
	// A later request with the opt-in switches it on for the existing subscriber.
	p2 := pend("t2", core.ChannelEmail, "a@example.org", "n2")
	p2.NotifyUpdates = true
	if err := s.CreatePending(ctx, p2); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetPending(ctx, "t2"); !got.NotifyUpdates {
		t.Error("pending lost the opt-in")
	}
	if sub, err = s.ConfirmPending(ctx, "t2", "", "m2", now, 20); err != nil || !sub.NotifyUpdates {
		t.Fatalf("opt-in not applied: %v %+v", err, sub)
	}
	// A request without the opt-in never switches it off.
	if err := s.CreatePending(ctx, pend("t3", core.ChannelEmail, "a@example.org", "n3")); err != nil {
		t.Fatal(err)
	}
	if sub, err = s.ConfirmPending(ctx, "t3", "", "m3", now, 20); err != nil || !sub.NotifyUpdates {
		t.Fatalf("opt-in lost: %v %+v", err, sub)
	}
	if err := s.SetNotifyUpdates(ctx, sub.ID, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.SubscriberByManageToken(ctx, sub.ManageToken); got.NotifyUpdates {
		t.Error("opt-out not stored")
	}
	subs, _ := s.SubscribersForNode(ctx, "n1")
	if len(subs) != 1 || subs[0].NotifyUpdates {
		t.Errorf("SubscribersForNode flag: %+v", subs)
	}
	if err := s.SetNotifyUpdates(ctx, sub.ID, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.SubscriberByManageToken(ctx, sub.ManageToken); !got.NotifyUpdates {
		t.Error("opt-in not stored")
	}
}

func TestUpdateNotices(t *testing.T) {
	s := open(t)
	now := time.Now()
	if err := s.CreatePending(ctx, pend("t1", core.ChannelEmail, "a@example.org", "n1", "n2")); err != nil {
		t.Fatal(err)
	}
	sub, err := s.ConfirmPending(ctx, "t1", "", "m1", now, 20)
	if err != nil {
		t.Fatal(err)
	}
	k1, k2 := core.NoticeKey{SubscriberID: sub.ID, NodeID: "n1"}, core.NoticeKey{SubscriberID: sub.ID, NodeID: "n2"}
	for _, k := range []core.NoticeKey{k1, k2} {
		if err := s.PutUpdateNotice(ctx, k, "v1", now); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutUpdateNotice(ctx, k1, "v2", now); err != nil {
		t.Fatal(err)
	}
	// Not subscribed: no row.
	if err := s.PutUpdateNotice(ctx, core.NoticeKey{SubscriberID: sub.ID, NodeID: "n9"}, "v1", now); err != nil {
		t.Fatal(err)
	}
	got, err := s.UpdateNotices(ctx)
	if err != nil || len(got) != 2 || got[k1] != "v2" || got[k2] != "v1" {
		t.Fatalf("notices %v %v", got, err)
	}
	if err := s.RemoveSubscription(ctx, sub.ID, "n2"); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.UpdateNotices(ctx); len(got) != 1 {
		t.Fatalf("notice survived RemoveSubscription: %v", got)
	}
	if err := s.DeleteSubscriber(ctx, sub.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.UpdateNotices(ctx); len(got) != 0 {
		t.Fatalf("notices survived DeleteSubscriber: %v", got)
	}
}

func TestMigrationFromV1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := Open(path, testKeys(t, "k"))
	if err != nil {
		t.Fatal(err)
	}
	// Roll the schema back to version 1 and reopen: the migration must apply cleanly.
	for _, q := range []string{`DROP TABLE update_notices`, `ALTER TABLE subscribers DROP COLUMN notify_updates`,
		`ALTER TABLE pending DROP COLUMN notify_updates`, `ALTER TABLE node_state DROP COLUMN source`, `PRAGMA user_version = 1`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	_ = s.Close()
	if s, err = Open(path, testKeys(t, "k")); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.UpdateNotices(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestMigrationFromV2AddsSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := Open(path, testKeys(t, "k"))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`ALTER TABLE node_state DROP COLUMN source`, `PRAGMA user_version = 2`,
		`INSERT INTO node_state (node_id, hostname, online) VALUES ('aa0000000001', 'old', 1)`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	_ = s.Close()
	if s, err = Open(path, testKeys(t, "k")); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	states, err := s.NodeStates(ctx)
	if err != nil || states["aa0000000001"].Source != "" || states["aa0000000001"].Hostname != "old" {
		t.Fatalf("old row: %+v %v", states, err)
	}
	ns := states["aa0000000001"]
	ns.Source = "ffa"
	if err := s.PutNodeState(ctx, ns); err != nil {
		t.Fatal(err)
	}
	if states, _ = s.NodeStates(ctx); states["aa0000000001"].Source != "ffa" {
		t.Fatalf("source not stored: %+v", states)
	}
}
