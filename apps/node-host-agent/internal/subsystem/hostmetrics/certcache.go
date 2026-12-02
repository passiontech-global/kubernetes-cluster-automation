// certcache.go — FD-pinned stat-key memoization for X.509 expiry probes.
// PKI bundle files and the nebula host cert are rewritten ~yearly,
// yet every 15s scrape used to re-read + pem.Decode +
// x509.ParseCertificate / protobuf-walk them. procfs.PinnedFileCache
// opens once, fingerprints dev+ino+size+mtime_nsec on that open FD,
// and only reads/parses from the same FD on miss — zero TOCTOU race.
package hostmetrics

import (
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
)

// certNotAfterCache memoizes "earliest cert notAfter (unix)" per
// file path, keyed by the open FD's stat fingerprint. ok=false entries
// are cached too — an unparseable cert file stays unparseable until
// its content actually changes (the key covers that).
type certNotAfterCache struct {
	cache procfs.PinnedFileCache[certNotAfterEntry]
}

type certNotAfterEntry struct {
	notAfter int64
	ok       bool
}

// get returns the cached parse for path when its FD-pinned stat key is
// unchanged; otherwise it reads+parses via parse and stores the
// result. A missing/unstatable file returns ok=false WITHOUT
// caching — the file may appear next scrape.
func (c *certNotAfterCache) get(path string,
	parse func(data []byte) (int64, bool)) (int64, bool) {

	ent, err := c.cache.Get(path, nil, func(data []byte) (certNotAfterEntry, bool, error) {
		na, ok := parse(data)
		return certNotAfterEntry{notAfter: na, ok: ok}, true, nil
	})
	if err != nil {
		return 0, false
	}
	return ent.notAfter, ent.ok
}
