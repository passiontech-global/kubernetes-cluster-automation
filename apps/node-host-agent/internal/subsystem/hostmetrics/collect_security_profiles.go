// collect_security_profiles.go — W20-13 read-only Localhost seccomp & AppArmor
// profile drift detector (observe-only, zero NodeConditions).
//
// Exports node_host_agent_localhost_profile_missing{node,kind,profile} with
// kind in {"seccomp","apparmor"} (1 = missing/corrupt/unloaded, 0 = healthy).
//
// Zero false positives on minimal nodes:
//   - Seccomp: checks explicitly configured ExpectedSeccompProfiles plus any
//     JSON profiles discovered under <SeccompRoot>/profiles (and remembers
//     discovered profiles across scrapes so a later deletion surfaces as 1).
//     On a node with neither configured expectations nor installed profiles,
//     no seccomp series are emitted.
//   - AppArmor: checks explicitly configured ExpectedAppArmorProfiles, known
//     hostconfig-managed profiles (buildkit-rootless, nativelink-sandbox) when
//     enabled in VarsDir on a userns-restricted kernel, and known managed
//     profile files present in /etc/apparmor.d when AppArmorFS is mounted.
package hostmetrics

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/topology"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

const (
	seccompProfilesSubdir     = "profiles"
	maxSeccompProfileBytes    = 1 << 20 // 1 MiB safety cap for seccomp JSON files
	maxTrackedSeccompProfiles = 64      // strict Prometheus label cardinality bound
	apparmorUsernsRestrictRel = "sys/kernel/apparmor_restrict_unprivileged_userns"
)

type managedAppArmorSpec struct {
	varName string
	profile string
}

// managedAppArmorProfiles mirrors hostconfig/group_apparmor.go.
var managedAppArmorProfiles = []managedAppArmorSpec{
	{varName: "buildkit_rootless_apparmor_enabled", profile: "buildkit-rootless"},
	{varName: "nativelink_sandbox_apparmor_enabled", profile: "nativelink-sandbox"},
}

var securityProfileVarsFiles = []string{
	"defaults.yaml",
	"cluster.yaml",
	"interdc_nodes.yaml",
	"interdc_dns_zone.yaml",
}

var descLocalhostProfileMissing = prometheus.NewDesc(
	"node_host_agent_localhost_profile_missing",
	"Expected Localhost seccomp or AppArmor security profile is missing, corrupt, or unloaded (1 = missing/drift, 0 = healthy).",
	[]string{"node", "kind", "profile"}, nil)

type seccompCacheEntry struct {
	statKey string
	valid   bool
}

type secProfilesState struct {
	mu           sync.Mutex
	seenSeccomp  map[string]bool
	seccompValid map[string]seccompCacheEntry
	varsDir      string
	varsNode     string
	varsKey      string
	varsEnabled  map[string]bool
	varsErr      bool
}

func (c *Collector) collectSecurityProfiles(ch chan<- prometheus.Metric) {
	c.collectSeccompProfiles(ch)
	c.collectAppArmorProfiles(ch)
}

func (c *Collector) resolveSeccompRoot() string {
	for _, dir := range c.cfg.SeccompRootDirs {
		if dir == "" {
			continue
		}
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			return dir
		}
	}
	return ""
}

func sanitizeRelativeProfile(raw string) (string, bool) {
	p := filepath.ToSlash(strings.TrimSpace(raw))
	if p == "" || strings.HasPrefix(p, "/") {
		return "", false
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", false
	}
	return clean, true
}

func (c *Collector) collectSeccompProfiles(ch chan<- prometheus.Metric) {
	seccompRoot := c.resolveSeccompRoot()
	expected := map[string]bool{}

	for _, raw := range c.cfg.ExpectedSeccompProfiles {
		if prof, ok := sanitizeRelativeProfile(raw); ok {
			expected[prof] = true
		}
	}

	var discovered []string
	if seccompRoot != "" {
		profDir := filepath.Join(seccompRoot, seccompProfilesSubdir)
		if entries, err := os.ReadDir(profDir); err == nil {
			for _, ent := range entries {
				if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
					continue
				}
				rel := seccompProfilesSubdir + "/" + ent.Name()
				if prof, ok := sanitizeRelativeProfile(rel); ok {
					discovered = append(discovered, prof)
					if len(discovered) >= maxTrackedSeccompProfiles {
						break
					}
				}
			}
		}
	}

	c.secProf.mu.Lock()
	if len(discovered) > 0 && c.secProf.seenSeccomp == nil {
		c.secProf.seenSeccomp = make(map[string]bool, len(discovered))
	}
	for _, prof := range discovered {
		if !c.secProf.seenSeccomp[prof] {
			if len(c.secProf.seenSeccomp) >= maxTrackedSeccompProfiles {
				continue
			}
			c.secProf.seenSeccomp[prof] = true
		}
		expected[prof] = true
	}
	for prof := range c.secProf.seenSeccomp {
		expected[prof] = true
	}
	c.secProf.mu.Unlock()

	if len(expected) == 0 {
		return
	}

	profiles := make([]string, 0, len(expected))
	for prof := range expected {
		profiles = append(profiles, prof)
	}
	slices.Sort(profiles)

	var root *os.Root
	if seccompRoot != "" {
		if r, err := os.OpenRoot(seccompRoot); err == nil {
			root = r
			defer func() { _ = root.Close() }()
		}
	}

	for _, prof := range profiles {
		missing := 1.0
		if root != nil && c.isHealthySeccompProfileCached(root, seccompRoot, prof) {
			missing = 0.0
		}
		emitConstMetric(ch, descLocalhostProfileMissing,
			prometheus.GaugeValue, missing, c.cfg.NodeName, "seccomp", prof)
	}
}

func seccompFileStatKey(fi os.FileInfo) string {
	var ino, dev uint64
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		ino, dev = st.Ino, st.Dev
	}
	return fmt.Sprintf("%d:%d:%d:%d", dev, ino, fi.Size(), fi.ModTime().UnixNano())
}

// isHealthySeccompProfileCached caches parsed seccomp JSON validation by
// (dev, ino, size, mtime) so scrapes never re-read and re-unmarshal up to
// 64x1MiB JSON profiles every 10s when files are unchanged.
func (c *Collector) isHealthySeccompProfileCached(root *os.Root, seccompRoot, rel string) bool {
	cacheKey := seccompRoot + "\x00" + rel
	f, err := root.Open(rel)
	if err != nil {
		c.secProf.mu.Lock()
		delete(c.secProf.seccompValid, cacheKey)
		c.secProf.mu.Unlock()
		return false
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > maxSeccompProfileBytes {
		c.secProf.mu.Lock()
		delete(c.secProf.seccompValid, cacheKey)
		c.secProf.mu.Unlock()
		return false
	}
	sk := seccompFileStatKey(fi)
	c.secProf.mu.Lock()
	if ent, ok := c.secProf.seccompValid[cacheKey]; ok && ent.statKey == sk {
		c.secProf.mu.Unlock()
		return ent.valid
	}
	c.secProf.mu.Unlock()

	data, err := io.ReadAll(io.LimitReader(f, maxSeccompProfileBytes+1))
	if err != nil || int64(len(data)) > maxSeccompProfileBytes {
		return false
	}
	valid := isValidSeccompJSON(data)
	c.secProf.mu.Lock()
	if c.secProf.seccompValid == nil {
		c.secProf.seccompValid = make(map[string]seccompCacheEntry)
	}
	if len(c.secProf.seccompValid) >= maxTrackedSeccompProfiles*2 {
		clear(c.secProf.seccompValid)
	}
	c.secProf.seccompValid[cacheKey] = seccompCacheEntry{statKey: sk, valid: valid}
	c.secProf.mu.Unlock()
	return valid
}

// validSeccompActions is the closed set of LinuxSeccompAction values allowed
// for defaultAction by OCI runtime-spec v1.2.1.
var validSeccompActions = map[string]bool{
	"SCMP_ACT_KILL":         true,
	"SCMP_ACT_KILL_PROCESS": true,
	"SCMP_ACT_KILL_THREAD":  true,
	"SCMP_ACT_TRAP":         true,
	"SCMP_ACT_ERRNO":        true,
	"SCMP_ACT_TRACE":        true,
	"SCMP_ACT_ALLOW":        true,
	"SCMP_ACT_LOG":          true,
	"SCMP_ACT_NOTIFY":       true,
}

func isValidSeccompJSON(data []byte) bool {
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil || len(obj) == 0 {
		return false
	}
	da, ok := obj["defaultAction"]
	if !ok {
		return false
	}
	s, isStr := da.(string)
	if !isStr {
		return false
	}
	return validSeccompActions[s]
}

func (c *Collector) collectAppArmorProfiles(ch chan<- prometheus.Metric) {
	// expected maps profile name -> strict (true when explicitly configured or
	// enabled via VarsDir on a userns-restricted kernel; false when only
	// inferred from a managed file on disk in /etc/apparmor.d).
	expected := map[string]bool{}

	for _, p := range c.cfg.ExpectedAppArmorProfiles {
		name := strings.TrimSpace(p)
		if name != "" {
			expected[name] = true
		}
	}

	if c.cfg.VarsDir != "" {
		usernsPath := filepath.Join(c.cfg.ProcRoot, apparmorUsernsRestrictRel)
		if _, err := os.Stat(usernsPath); err == nil {
			for prof, enabled := range c.appArmorVarsEnabled() {
				if enabled {
					expected[prof] = true
				}
			}
		}
	}

	if c.cfg.AppArmorDropInDir != "" {
		if root, err := os.OpenRoot(c.cfg.AppArmorDropInDir); err == nil {
			for _, spec := range managedAppArmorProfiles {
				if fi, serr := root.Stat(spec.profile); serr == nil && fi.Mode().IsRegular() {
					if !expected[spec.profile] {
						expected[spec.profile] = false
					}
				}
			}
			_ = root.Close()
		}
	}

	if len(expected) == 0 {
		return
	}

	loaded, readErr := readLoadedAppArmorProfiles(c.cfg.AppArmorProfilesFile)
	profiles := make([]string, 0, len(expected))
	for name := range expected {
		profiles = append(profiles, name)
	}
	slices.Sort(profiles)

	for _, name := range profiles {
		strict := expected[name]
		if readErr != nil {
			if os.IsNotExist(readErr) && !strict {
				// Non-AppArmor kernel with a leftover file in /etc/apparmor.d:
				// skip emitting to avoid false positives.
				continue
			}
			emitConstMetric(ch, descLocalhostProfileMissing,
				prometheus.GaugeValue, 1, c.cfg.NodeName, "apparmor", name)
			continue
		}
		missing := 1.0
		if loaded[name] {
			missing = 0.0
		}
		emitConstMetric(ch, descLocalhostProfileMissing,
			prometheus.GaugeValue, missing, c.cfg.NodeName, "apparmor", name)
	}
}

func readLoadedAppArmorProfiles(path string) (map[string]bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	loaded := map[string]bool{}
	for line := range strings.SplitSeq(string(b), "\n") {
		l := strings.TrimSpace(line)
		if l == "" {
			continue
		}
		if idx := strings.Index(l, " ("); idx > 0 {
			loaded[l[:idx]] = true
		} else {
			loaded[l] = true
		}
	}
	return loaded, nil
}

func (c *Collector) appArmorVarsEnabled() map[string]bool {
	varsDir := c.cfg.VarsDir
	if varsDir == "" {
		return nil
	}
	c.secProf.mu.Lock()
	defer c.secProf.mu.Unlock()

	if c.secProf.varsDir != varsDir || c.secProf.varsNode != c.cfg.NodeName {
		c.secProf.varsDir = varsDir
		c.secProf.varsNode = c.cfg.NodeName
		c.secProf.varsKey = ""
		c.secProf.varsEnabled = nil
		c.secProf.varsErr = false
	}

	key, complete := securityProfileVarsStatKey(varsDir)
	if complete && key == c.secProf.varsKey && !c.secProf.varsErr {
		return c.secProf.varsEnabled
	}

	res, err := loadAppArmorVars(varsDir, c.cfg.NodeName, c.cfg.Clock)
	if err != nil {
		if !c.secProf.varsErr {
			c.secProf.varsErr = true
			logger().Warn("hostmetrics: security profile vars load failed — keeping last good values",
				"varsDir", varsDir, "error", err)
		}
		return c.secProf.varsEnabled
	}
	c.secProf.varsErr = false
	c.secProf.varsEnabled = res
	if complete {
		c.secProf.varsKey = key
	} else {
		c.secProf.varsKey = ""
	}
	return c.secProf.varsEnabled
}

func securityProfileVarsStatKey(varsDir string) (string, bool) {
	var b strings.Builder
	for _, name := range securityProfileVarsFiles {
		p := filepath.Join(varsDir, name)
		sk, err := fsx.FileStatKey(p)
		if err == nil {
			b.WriteString(name)
			b.WriteByte('=')
			b.WriteString(sk)
			b.WriteByte(';')
		} else if os.IsNotExist(err) {
			b.WriteString(name)
			b.WriteString("=absent;")
		} else {
			return "", false
		}
	}
	return b.String(), true
}

func loadAppArmorVars(varsDir, nodeName string, clock *timex.Cell) (map[string]bool, error) {
	if t, err := topology.Load(topology.Config{
		VarsDir:  varsDir,
		NodeName: nodeName,
		Clock:    clock,
	}); err == nil {
		for _, terr := range t.Errors {
			if strings.HasPrefix(terr, "defaults.yaml:") {
				// topology.Load records defaults.yaml read/decode errors in
				// Topology.Errors while returning a nil error; propagate
				// failures when the file is not simply absent (partial layout).
				if _, statErr := os.Stat(filepath.Join(varsDir, "defaults.yaml")); !errors.Is(statErr, os.ErrNotExist) {
					return nil, errors.New(terr)
				}
			}
		}
		out := map[string]bool{}
		for _, spec := range managedAppArmorProfiles {
			if t.Vars.BoolDef(spec.varName, false) {
				out[spec.profile] = true
			}
		}
		return out, nil
	}
	return loadRawAppArmorVars(varsDir)
}

// loadRawAppArmorVars handles partial VarsDir layouts (e.g. defaults.yaml or
// cluster.yaml without full interdc files) without mutating or failing closed.
func loadRawAppArmorVars(varsDir string) (map[string]bool, error) {
	root, err := os.OpenRoot(varsDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	raw := jinja.NewOMap()
	for _, name := range []string{"defaults.yaml", "cluster.yaml"} {
		f, oerr := root.Open(name)
		if oerr != nil {
			if os.IsNotExist(oerr) {
				continue
			}
			return nil, oerr
		}
		data, rerr := io.ReadAll(f)
		_ = f.Close()
		if rerr != nil {
			return nil, rerr
		}
		if len(bytes.TrimSpace(data)) == 0 {
			continue
		}
		decoded, derr := jinja.DecodeYAML(data)
		if derr != nil {
			return nil, derr
		}
		if decoded == nil {
			continue
		}
		m, ok := decoded.(*jinja.OMap)
		if !ok {
			continue
		}
		for _, k := range m.Keys() {
			vv, _ := m.Get(k)
			raw.Set(k, vv)
		}
	}
	out := map[string]bool{}
	for _, spec := range managedAppArmorProfiles {
		if raw.BoolDef(spec.varName, false) {
			out[spec.profile] = true
		}
	}
	return out, nil
}
