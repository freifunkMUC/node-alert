package promtext

import (
	"strings"
	"testing"
)

func TestWriter(t *testing.T) {
	var b strings.Builder
	p := New(&b)
	p.Sample("x_up", "gauge", "Up.\nTwo lines", Labels{"node_id": "a", "hostname": `q"\` + "\n"}, 1)
	p.Sample("x_up", "gauge", "ignored", Labels{"node_id": "b"}, 0)
	p.Sample("x_total", "counter", "Total.", nil, 2.5)
	want := "# HELP x_up Up.\\nTwo lines\n# TYPE x_up gauge\n" +
		`x_up{hostname="q\"\\\n",node_id="a"} 1` + "\n" +
		`x_up{node_id="b"} 0` + "\n" +
		"# HELP x_total Total.\n# TYPE x_total counter\nx_total 2.5\n"
	if b.String() != want || p.Err() != nil {
		t.Fatalf("got\n%s\nwant\n%s", b.String(), want)
	}
}
