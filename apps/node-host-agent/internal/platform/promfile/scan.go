package promfile

import (
	"bufio"
	"bytes"
	"io"
	"strings"
)

// ScanLines streams r through a 64 KiB bufio.Scanner, keeping lines matching
// keep up to maxBytes of kept output (<=0 = unlimited). truncated reports
// whether scanning stopped early at the cap.
func ScanLines(r io.Reader, keep func([]byte) bool, maxBytes int) (string, bool, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 64<<10)
	var kept []string
	size := 0
	truncated := false
	for sc.Scan() {
		ln := sc.Bytes()
		if keep(ln) {
			kept = append(kept, string(ln))
			size += len(ln) + 1
			if maxBytes > 0 && size >= maxBytes {
				truncated = true
				break
			}
		}
	}
	if err := sc.Err(); err != nil {
		return "", false, err
	}
	return strings.Join(kept, "\n"), truncated, nil
}

// ScanLinesWithPrefixes streams a Prometheus /metrics body through a 64 KiB
// bufio.Scanner, keeping only lines that start with one of prefixes, capped at
// maxBytes of kept output so a multi-MiB /metrics response never gets
// materialized in full.
func ScanLinesWithPrefixes(r io.Reader, prefixes [][]byte, maxBytes int) (string, error) {
	kept, _, err := ScanLines(r, func(ln []byte) bool {
		for _, p := range prefixes {
			if bytes.HasPrefix(ln, p) {
				return true
			}
		}
		return false
	}, maxBytes)
	return kept, err
}
