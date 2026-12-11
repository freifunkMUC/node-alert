// Package firmware finds out whether a newer Gluon firmware is available for a
// node, from the signed sysupgrade manifests of the autoupdater branches.
package firmware

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// ErrIncomparable is returned when two versions cannot be ordered with certainty.
var ErrIncomparable = errors.New("firmware: versions not comparable")

var suffixRe = regexp.MustCompile(`^([A-Za-z][A-Za-z_]*?)(\d+)?$`)

// Version is a Gluon release such as v2025.12.3 or v2026.11.3-parker16.
// Build metadata after "~" (experimental builds) is dropped.
type Version struct {
	Raw    string // as given, without build metadata
	Core   []int  // 2025, 12, 3
	Suffix string // "parker"
	N      int    // 16
}

// ParseVersion parses a Gluon release string.
func ParseVersion(s string) (Version, error) {
	raw, _, _ := strings.Cut(strings.TrimSpace(s), "~")
	rest := strings.TrimPrefix(raw, "v")
	core, suffix, hasSuffix := strings.Cut(rest, "-")
	parts := strings.Split(core, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return Version{}, errors.New("firmware: bad version")
	}
	v := Version{Raw: raw}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 1<<20 || p == "" || p[0] == '+' {
			return Version{}, errors.New("firmware: bad version")
		}
		v.Core = append(v.Core, n)
	}
	if hasSuffix {
		m := suffixRe.FindStringSubmatch(suffix)
		if m == nil {
			return Version{}, errors.New("firmware: bad version suffix")
		}
		v.Suffix = m[1]
		if m[2] != "" {
			n, err := strconv.Atoi(m[2])
			if err != nil || n > 1<<20 {
				return Version{}, errors.New("firmware: bad version suffix")
			}
			v.N = n
		}
	}
	return v, nil
}

// Compare returns -1, 0 or 1. Different release numbers decide on their own;
// with equal numbers only versions of the same suffix train (parkerN) can be
// ordered, anything else is ErrIncomparable.
func Compare(a, b Version) (int, error) {
	for i := 0; i < max(len(a.Core), len(b.Core)); i++ {
		x, y := at(a.Core, i), at(b.Core, i)
		if x != y {
			if x < y {
				return -1, nil
			}
			return 1, nil
		}
	}
	if a.Suffix != b.Suffix {
		return 0, ErrIncomparable
	}
	switch {
	case a.N < b.N:
		return -1, nil
	case a.N > b.N:
		return 1, nil
	}
	return 0, nil
}

func at(s []int, i int) int {
	if i < len(s) {
		return s[i]
	}
	return 0
}

// Newer reports whether available is certainly newer than current; false when unsure.
func Newer(current, available string) bool {
	c, err := ParseVersion(current)
	if err != nil {
		return false
	}
	a, err := ParseVersion(available)
	if err != nil {
		return false
	}
	r, err := Compare(c, a)
	return err == nil && r < 0
}
