// x509_cache.go — shared X.509 PEM earliest-NotAfter parser and (UID, RV)
// cache for health checks inspecting tls.crt / CA bundle Secrets.
// Delegates PEM decoding to platform/certx so leaf+intermediate+root chains
// are parsed once per Secret (UID, ResourceVersion) across sweeps.
package probefw

import (
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/certx"
)

// ParsePEMChain decodes every CERTIFICATE PEM block in bundle (leaf +
// intermediates + roots). Re-exported from platform/certx for health checks.
func ParsePEMChain(bundle []byte) certx.PEMChainInfo {
	return certx.ParsePEMChain(bundle)
}

// EarliestPEMNotAfter returns the earliest NotAfter timestamp across every
// valid CERTIFICATE PEM block in bundle (leaf + intermediates + roots).
func EarliestPEMNotAfter(bundle []byte) (time.Time, bool) {
	return certx.EarliestPEMNotAfter(bundle)
}

// X509CacheEntry holds one cached PEM chain parse result keyed by (UID, RV).
type X509CacheEntry struct {
	UID             types.UID
	ResourceVersion string
	Chain           certx.PEMChainInfo
}

// X509Cache memoizes parsed X.509 PEM bundles keyed by caller-defined string
// (e.g. "<ns>/<name>" or "<ns>/<name>/<dataKey>") and validated against
// (obj.UID, obj.ResourceVersion). Safe for concurrent use; zero value is ready.
//
// Objects with an empty UID or ResourceVersion bypass the cache so synthetic
// test fixtures that mutate Secret.Data without bumping ResourceVersion never
// read stale certificates.
type X509Cache struct {
	mu      sync.RWMutex
	entries map[string]X509CacheEntry
}

// GetOrParse returns the cached certx.PEMChainInfo when obj carries non-empty
// UID and ResourceVersion matching the stored entry, otherwise parses pemData
// via certx.ParsePEMChain and stores the result.
func (c *X509Cache) GetOrParse(key string, obj metav1.Object, pemData []byte) certx.PEMChainInfo {
	if c == nil || obj == nil {
		return certx.ParsePEMChain(pemData)
	}
	uid := obj.GetUID()
	rv := obj.GetResourceVersion()
	if uid == "" || rv == "" {
		return certx.ParsePEMChain(pemData)
	}
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if ok && entry.UID == uid && entry.ResourceVersion == rv {
		return entry.Chain
	}

	chain := certx.ParsePEMChain(pemData)
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[string]X509CacheEntry{}
	}
	c.entries[key] = X509CacheEntry{
		UID:             uid,
		ResourceVersion: rv,
		Chain:           chain,
	}
	c.mu.Unlock()
	return chain
}

// EarliestNotAfter returns the earliest NotAfter timestamp across all
// CERTIFICATE blocks in pemData, using the (UID, ResourceVersion) cache when
// obj has both fields populated.
func (c *X509Cache) EarliestNotAfter(key string, obj metav1.Object, pemData []byte) (time.Time, bool) {
	info := c.GetOrParse(key, obj, pemData)
	return info.EarliestNotAfter, info.HasCert
}

// Prune removes every cached entry for which keep(key) returns false.
func (c *X509Cache) Prune(keep func(key string) bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.entries {
		if keep == nil || !keep(k) {
			delete(c.entries, k)
		}
	}
}

// Len returns the number of currently cached entries.
func (c *X509Cache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}
