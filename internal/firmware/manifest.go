package firmware

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// MaxManifestBytes bounds a manifest download (real ones are below 100 KiB).
const MaxManifestBytes = 4 << 20

const maxLine = 4096

// Manifest is the parsed sysupgrade manifest of one autoupdater branch.
type Manifest struct {
	Branch  string
	Date    time.Time // DATE header: when the manifest was generated
	Images  map[string]Version
	Skipped int // image lines left out: unparsable or ambiguous version
}

// ImageName maps the model reported in meshviewer.json (/tmp/sysinfo/model) to
// the Gluon image name: lower case, runs of characters other than a-z, 0-9,
// "." and "+" become "-". It is reliable for most hardware; models that Gluon
// names differently (x86, VMs, some Raspberry Pi) or no longer builds are
// simply absent from the manifest and never match.
func ImageName(model string) string {
	var b strings.Builder
	dash := true
	for _, r := range strings.ToLower(model) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '+' {
			b.WriteRune(r)
			dash = false
		} else if !dash {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}

// ParseManifest reads a manifest: KEY=VALUE header, blank line, "image version
// sha256 size filename" lines, "---", signatures. Signatures are not verified
// here (the transport is HTTPS from a fixed host); only their presence is
// required, which catches truncated downloads. A structural error rejects the
// whole manifest; an image line with a version we cannot order is skipped
// (counted in Skipped), and an image listed twice with incomparable versions is
// dropped, so a single odd build does not switch off the whole branch.
func ParseManifest(r io.Reader, branch string) (*Manifest, error) {
	lr := &io.LimitedReader{R: r, N: MaxManifestBytes + 1}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 0, 4096), maxLine)
	m := &Manifest{Images: map[string]Version{}}
	hdr := map[string]string{}
	state := 0 // 0 header, 1 images, 2 signatures
	sigs := 0
	ambiguous := map[string]bool{}
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		switch state {
		case 0:
			if line == "" {
				state = 1
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok || k == "" {
				return nil, errors.New("firmware: bad manifest header")
			}
			hdr[k] = v
		case 1:
			if line == "---" {
				state = 2
				continue
			}
			f := strings.Fields(line)
			if len(f) != 5 {
				return nil, errors.New("firmware: bad manifest line")
			}
			if n, err := strconv.ParseInt(f[3], 10, 64); err != nil || n <= 0 || len(f[2]) != 64 {
				return nil, errors.New("firmware: bad manifest line")
			}
			if ambiguous[f[0]] {
				continue
			}
			v, err := ParseVersion(f[1])
			if err != nil {
				m.Skipped++
				continue
			}
			if old, ok := m.Images[f[0]]; ok {
				c, err := Compare(old, v)
				if err != nil {
					ambiguous[f[0]] = true
					delete(m.Images, f[0])
					m.Skipped++
					continue
				}
				if c >= 0 {
					continue
				}
			}
			m.Images[f[0]] = v
		default:
			if strings.TrimSpace(line) != "" {
				sigs++
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("firmware: read manifest: %w", err)
	}
	if lr.N <= 0 {
		return nil, errors.New("firmware: manifest too large")
	}
	if state != 2 || sigs == 0 || len(m.Images) == 0 {
		return nil, errors.New("firmware: incomplete manifest")
	}
	if hdr["BRANCH"] != branch {
		return nil, errors.New("firmware: manifest is for another branch")
	}
	m.Branch = branch
	d, err := time.Parse("2006-01-02 15:04:05Z07:00", hdr["DATE"])
	if err != nil {
		return nil, errors.New("firmware: bad manifest date")
	}
	m.Date = d
	return m, nil
}
