package source

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"testing"
	"time"
)

// genTransport builds the response body on demand, so the test holds no bodies.
type genTransport func(host string) []byte

func (g genTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(g(r.URL.Host))), Request: r}, nil
}

// TestMemoryLargeFederation measures the heap of a federation-sized fetch
// (150 sources x 1000 nodes with statistics) over two merged cycles, as the
// monitor holds the previous snapshot while the next is built. Run with
// NODE_ALERT_MEMTEST=1 go test -run MemoryLarge -v ./internal/source
func TestMemoryLargeFederation(t *testing.T) {
	if os.Getenv("NODE_ALERT_MEMTEST") == "" {
		t.Skip("set NODE_ALERT_MEMTEST=1")
	}
	const sources, perSource = 150, 1000
	now := tT
	var specs []Spec
	gen := genTransport(func(host string) []byte {
		var s int
		_, _ = fmt.Sscanf(host, "s%d.example", &s)
		var b bytes.Buffer
		fmt.Fprintf(&b, `{"timestamp":%q,"nodes":[`, tT.Format(time.RFC3339))
		for n := range perSource {
			if n > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"node_id":"%02x%010x","hostname":"freifunk-node-%d-%d","domain":"domain_%d","mac":"aa:bb:cc:dd:ee:ff","lastseen":%q,`+
				`"uptime":%q,"loadavg":0.3,"memory_usage":0.4,"rootfs_usage":0.2,"clients":5,"clients_wifi24":2,"clients_wifi5":3,"clients_other":0,`+
				`"model":"TP-Link TL-WR1043ND v4","firmware":{"base":"gluon-v2024.2","release":"v2024.2.5-parker12"},"autoupdater":{"enabled":true,"branch":"stable"}}`,
				s, n, s, n, n%4, tT.Format(time.RFC3339), tT.Add(-72*time.Hour).Format(time.RFC3339))
		}
		b.WriteString(`],"links":[]}`)
		return b.Bytes()
	})
	for s := range sources {
		specs = append(specs, Spec{Key: fmt.Sprintf("c%d", s), URL: fmt.Sprintf("https://s%d.example/meshviewer.json", s)})
	}
	m := NewMulti(MultiConfig{Static: specs, Client: &http.Client{Transport: gen}, StaleAfter: time.Hour,
		Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	debug.SetGCPercent(100)
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak atomic.Uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var ms runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
				runtime.ReadMemStats(&ms)
				if ms.HeapInuse > peak.Load() {
					peak.Store(ms.HeapInuse)
				}
			}
		}
	}()
	prev, err := m.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	next, err := m.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	close(stop)
	<-done
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("nodes %d (previous and next merged snapshot live): retained +%d MiB after GC, peak HeapInuse +%d MiB ",
		len(next.Nodes), (int64(ms.HeapAlloc)-int64(base.HeapAlloc))>>20, (int64(peak.Load())-int64(base.HeapInuse))>>20)
	runtime.KeepAlive(prev)
	runtime.KeepAlive(next)
}
