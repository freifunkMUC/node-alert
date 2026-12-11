// Package promtext writes the Prometheus text exposition format (version 0.0.4).
package promtext

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
)

// ContentType is the Content-Type of the text format.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// Writer writes metric families; each family's HELP/TYPE lines are written
// once, before its first sample. Errors are sticky and returned by Err.
type Writer struct {
	w    io.Writer
	seen map[string]bool
	err  error
}

func New(w io.Writer) *Writer { return &Writer{w: w, seen: map[string]bool{}} }

// Labels are label name/value pairs; names must be valid Prometheus label names.
type Labels map[string]string

// Sample writes one sample of the family name with type typ ("gauge" or "counter").
func (p *Writer) Sample(name, typ, help string, labels Labels, value float64) {
	if p.err != nil {
		return
	}
	var b strings.Builder
	if !p.seen[name] {
		p.seen[name] = true
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, escapeHelp(help), name, typ)
	}
	b.WriteString(name)
	if len(labels) > 0 {
		keys := make([]string, 0, len(labels))
		for k := range labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(k + `="` + escapeValue(labels[k]) + `"`)
		}
		b.WriteByte('}')
	}
	b.WriteByte(' ')
	b.WriteString(formatFloat(value))
	b.WriteByte('\n')
	_, p.err = io.WriteString(p.w, b.String())
}

// Err returns the first write error.
func (p *Writer) Err() error { return p.err }

func escapeHelp(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(s)
}

func escapeValue(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`).Replace(s)
}

func formatFloat(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}
