// rotate.go — in-cluster Nebula node certificate rotator + verified
// nebula-cert tarball downloader (replacing nebula-pki/scripts.yaml).
package nebulapki

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	defaultRotateNamespace  = "node-ops"
	defaultSecretName       = "nebula-node-certs"
	defaultStatusConfigMap  = "nebula-cert-rotator-status"
	defaultMinRemaining     = 30 * 24 * time.Hour
	defaultRotateDuration   = "2160h"
	pruneAnnotationKey      = "kustomize.toolkit.fluxcd.io/prune"
	maxTarballBytes         = 128 << 20
	maxNebulaCertBinarySize = 64 << 20
)

var (
	validCertNameRE = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)
	pkiCommonLabels = map[string]string{
		"app.kubernetes.io/name":      "nebula-pki",
		"app.kubernetes.io/component": "pki",
		"app.kubernetes.io/part-of":   "node-ops",
	}
)

// DesiredNodeSpec describes one Nebula node certificate to inspect/sign.
type DesiredNodeSpec struct {
	Hostname       string
	Name           string
	PubkeyB64      string
	PubkeyHex      string
	Network        string
	UnsafeNetworks []string
	Groups         []string
}

// RotateConfig configures one nebula-rotate execution.
type RotateConfig struct {
	Namespace        string
	SecretName       string
	StatusConfigMap  string
	CaCrtPath        string
	CaKeyPath        string
	NodesJSONPath    string
	DefaultsJSONPath string
	NodesYAMLPath    string
	DefaultsYAMLPath string
	NebulaCertBin    string
	MinRemaining     time.Duration
	Duration         string

	// Test/runtime seams.
	Kube       kubernetes.Interface
	HTTPClient *http.Client
	Now        func() time.Time
	Out        io.Writer
	ErrOut     io.Writer
}

// RotateConfigFromEnv builds RotateConfig from standard nebula-pki env vars.
func RotateConfigFromEnv() RotateConfig {
	ns := strings.TrimSpace(os.Getenv("POD_NAMESPACE"))
	if ns == "" {
		ns = defaultRotateNamespace
	}
	sec := strings.TrimSpace(os.Getenv("NEBULA_SECRET_NAME"))
	if sec == "" {
		sec = defaultSecretName
	}
	cm := strings.TrimSpace(os.Getenv("STATUS_CONFIGMAP"))
	if cm == "" {
		cm = defaultStatusConfigMap
	}
	caCrt := strings.TrimSpace(os.Getenv("NEBULA_CA_CRT"))
	if caCrt == "" {
		caCrt = "/ca/ca.crt"
	}
	caKey := strings.TrimSpace(os.Getenv("NEBULA_CA_KEY"))
	if caKey == "" {
		caKey = "/ca/ca.key"
	}
	nodesJSON := strings.TrimSpace(os.Getenv("NEBULA_NODES_JSON"))
	if nodesJSON == "" {
		nodesJSON = "/work/nodes.json"
	}
	defaultsJSON := strings.TrimSpace(os.Getenv("NEBULA_DEFAULTS_JSON"))
	if defaultsJSON == "" {
		defaultsJSON = "/work/defaults.json"
	}
	nodesYAML := strings.TrimSpace(os.Getenv("NEBULA_NODES_YAML"))
	if nodesYAML == "" {
		nodesYAML = "/config/vars/interdc_nodes.yaml"
	}
	defaultsYAML := strings.TrimSpace(os.Getenv("NEBULA_DEFAULTS_YAML"))
	if defaultsYAML == "" {
		defaultsYAML = "/config/defaults/defaults.yaml"
	}
	certBin := strings.TrimSpace(os.Getenv("NEBULA_CERT_BIN"))
	if certBin == "" {
		certBin = "/work/bin/nebula-cert"
	}
	return RotateConfig{
		Namespace:        ns,
		SecretName:       sec,
		StatusConfigMap:  cm,
		CaCrtPath:        caCrt,
		CaKeyPath:        caKey,
		NodesJSONPath:    nodesJSON,
		DefaultsJSONPath: defaultsJSON,
		NodesYAMLPath:    nodesYAML,
		DefaultsYAMLPath: defaultsYAML,
		NebulaCertBin:    certBin,
		MinRemaining:     defaultMinRemaining,
		Duration:         defaultRotateDuration,
	}
}

func (c *RotateConfig) applyDefaults() {
	if c.Namespace == "" {
		c.Namespace = defaultRotateNamespace
	}
	if c.SecretName == "" {
		c.SecretName = defaultSecretName
	}
	if c.StatusConfigMap == "" {
		c.StatusConfigMap = defaultStatusConfigMap
	}
	if c.CaCrtPath == "" {
		c.CaCrtPath = "/ca/ca.crt"
	}
	if c.CaKeyPath == "" {
		c.CaKeyPath = "/ca/ca.key"
	}
	if c.MinRemaining <= 0 {
		c.MinRemaining = defaultMinRemaining
	}
	if c.Duration == "" {
		c.Duration = defaultRotateDuration
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Out == nil {
		c.Out = os.Stdout
	}
	if c.ErrOut == nil {
		c.ErrOut = os.Stderr
	}
}

// PEMArmorPubkey wraps a raw base64 X25519 key in Nebula PEM armor.
func PEMArmorPubkey(pubkeyB64 string) string {
	clean := strings.TrimSpace(pubkeyB64)
	return "-----BEGIN NEBULA X25519 PUBLIC KEY-----\n" +
		clean + "\n" +
		"-----END NEBULA X25519 PUBLIC KEY-----\n"
}

func toCIDR(addr string) (netip.Prefix, error) {
	val := strings.TrimSpace(addr)
	if val == "" {
		return netip.Prefix{}, errors.New("empty IP/CIDR in node spec")
	}
	if strings.Contains(val, "/") {
		p, err := netip.ParsePrefix(val)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	ip, err := netip.ParseAddr(val)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

func asBool(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

func asInt(v any) (int, bool) {
	switch t := v.(type) {
	case int:
		return t, true
	case int64:
		return int(t), true
	case float64:
		return int(t), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(t))
		return n, err == nil
	default:
		return 0, false
	}
}

// BuildDesiredSpecs derives sorted DesiredNodeSpec entries from parsed
// nodes (interdc_nodes) and defaults maps — matching rotate.py exactly.
func BuildDesiredSpecs(nodes, defaults map[string]any) ([]DesiredNodeSpec, error) {
	if nodes == nil {
		return nil, errors.New("nodes.json must be a mapping keyed by hostname")
	}
	markerBase := asString(defaults["interdc_marker_base"])
	if markerBase == "" {
		markerBase = "172.29.0"
	}
	overlayDefault := asString(defaults["interdc_overlay_default"])
	if overlayDefault == "" {
		overlayDefault = "nebula"
	}

	hostnames := make([]string, 0, len(nodes))
	for h := range nodes {
		hostnames = append(hostnames, h)
	}
	sort.Strings(hostnames)

	var specs []DesiredNodeSpec
	seenOctets := map[int]string{}
	seenNames := map[string]string{}

	for _, hostname := range hostnames {
		entry, ok := nodes[hostname].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("node entry %q must be a mapping", hostname)
		}
		overlay := asString(entry["overlay"])
		if overlay == "" {
			overlay = overlayDefault
		}
		if overlay != "nebula" {
			continue
		}

		certName := asString(entry["name"])
		if certName == "" || !validCertNameRE.MatchString(certName) {
			return nil, fmt.Errorf("node %q has invalid or missing 'name': %q", hostname, certName)
		}
		if prev, dup := seenNames[certName]; dup {
			return nil, fmt.Errorf("duplicate nebula cert name %q (%s and %s)", certName, prev, hostname)
		}
		seenNames[certName] = hostname

		ipStr := asString(entry["ip"])
		if ipStr == "" {
			return nil, fmt.Errorf("node %q missing required 'ip'", hostname)
		}

		var octet int
		if rawOctet, hasOctet := entry["marker_octet"]; hasOctet && rawOctet != nil {
			n, ok := asInt(rawOctet)
			if !ok {
				return nil, fmt.Errorf("node %q invalid marker_octet %v", hostname, rawOctet)
			}
			octet = n
		} else {
			ipAddr, err := netip.ParseAddr(ipStr)
			if err != nil || !ipAddr.Is4() {
				return nil, fmt.Errorf("node %q invalid IPv4 %q for octet fallback", hostname, ipStr)
			}
			b := ipAddr.As4()
			octet = int(b[3])
		}
		if octet < 1 || octet > 254 {
			return nil, fmt.Errorf("node %q has out-of-range marker_octet: %d", hostname, octet)
		}
		if prev, dup := seenOctets[octet]; dup {
			return nil, fmt.Errorf("duplicate marker_octet %d (%s and %s)", octet, prev, hostname)
		}
		seenOctets[octet] = hostname

		pubkeyB64 := asString(entry["nebula_key"])
		if pubkeyB64 == "" {
			return nil, fmt.Errorf("node %q (%s) missing required 'nebula_key'", hostname, certName)
		}
		pubkeyRaw, err := base64.StdEncoding.DecodeString(pubkeyB64)
		if err != nil {
			return nil, fmt.Errorf("node %q (%s) has invalid base64 nebula_key: %w", hostname, certName, err)
		}
		if len(pubkeyRaw) != 32 {
			return nil, fmt.Errorf("node %q (%s) nebula_key must decode to 32 bytes (X25519), got %d",
				hostname, certName, len(pubkeyRaw))
		}

		unsafeMap := map[netip.Prefix]bool{}
		mainPfx, err := toCIDR(ipStr)
		if err != nil {
			return nil, fmt.Errorf("node %q invalid ip %q: %w", hostname, ipStr, err)
		}
		unsafeMap[mainPfx] = true

		var relays []any
		if rawRelays, exists := entry["relay"]; exists && rawRelays != nil {
			sl, ok := rawRelays.([]any)
			if !ok {
				return nil, fmt.Errorf("node %q field 'relay' must be a list", hostname)
			}
			relays = sl
		}
		for _, r := range relays {
			switch rv := r.(type) {
			case map[string]any:
				if rip := asString(rv["ip"]); rip != "" {
					pfx, err := toCIDR(rip)
					if err != nil {
						return nil, fmt.Errorf("node %q relay ip %q: %w", hostname, rip, err)
					}
					unsafeMap[pfx] = true
				}
			case string:
				if strings.TrimSpace(rv) != "" {
					pfx, err := toCIDR(rv)
					if err != nil {
						return nil, fmt.Errorf("node %q relay %q: %w", hostname, rv, err)
					}
					unsafeMap[pfx] = true
				}
			}
		}

		unsafePrefixes := make([]netip.Prefix, 0, len(unsafeMap))
		for pfx := range unsafeMap {
			unsafePrefixes = append(unsafePrefixes, pfx)
		}
		sort.Slice(unsafePrefixes, func(i, j int) bool {
			ai, aj := unsafePrefixes[i].Addr(), unsafePrefixes[j].Addr()
			if ai.Is4() != aj.Is4() {
				return ai.Is4()
			}
			if cmp := ai.Compare(aj); cmp != 0 {
				return cmp < 0
			}
			return unsafePrefixes[i].Bits() < unsafePrefixes[j].Bits()
		})
		unsafeStrs := make([]string, len(unsafePrefixes))
		for i, pfx := range unsafePrefixes {
			unsafeStrs[i] = pfx.String()
		}

		rawGroups := entry["groups"]
		groupList, hasExplicitGroups := rawGroups.([]any)
		groups := deriveGroups(hasExplicitGroups, groupList, asBool(entry["hub"]), asString(entry["site"]), len(relays) > 0)

		specs = append(specs, DesiredNodeSpec{
			Hostname:       hostname,
			Name:           certName,
			PubkeyB64:      pubkeyB64,
			PubkeyHex:      strings.ToLower(hex.EncodeToString(pubkeyRaw)),
			Network:        fmt.Sprintf("%s.%d/24", markerBase, octet),
			UnsafeNetworks: unsafeStrs,
			Groups:         groups,
		})
	}
	return specs, nil
}

func loadMappingFile(jsonPath, yamlPath string) (map[string]any, error) {
	if jsonPath != "" {
		if b, err := os.ReadFile(jsonPath); err == nil && len(bytes.TrimSpace(b)) > 0 {
			var m map[string]any
			if err := json.Unmarshal(b, &m); err != nil {
				return nil, fmt.Errorf("parse JSON %s: %w", jsonPath, err)
			}
			return m, nil
		}
	}
	if yamlPath != "" {
		b, err := os.ReadFile(yamlPath)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", yamlPath, err)
		}
		var m map[string]any
		if err := yaml.Unmarshal(b, &m); err != nil {
			return nil, fmt.Errorf("parse YAML %s: %w", yamlPath, err)
		}
		return m, nil
	}
	return nil, errors.New("no input JSON or YAML file configured")
}

// EnsureNebulaCert resolves an existing nebula-cert binary or downloads and
// SHA-256 verifies the tarball from defaults.interdc_nebula_tgz_url.
func EnsureNebulaCert(ctx context.Context, binPath string, defaults map[string]any, client *http.Client) (string, error) {
	if binPath != "" {
		if info, err := os.Stat(binPath); err == nil && !info.IsDir() {
			return binPath, nil
		}
	}
	if p, err := exec.LookPath("nebula-cert"); err == nil {
		return p, nil
	}
	tgzURL := asString(defaults["interdc_nebula_tgz_url"])
	wantSHA := strings.ToLower(asString(defaults["interdc_nebula_tgz_sha256"]))
	if tgzURL == "" || wantSHA == "" || binPath == "" {
		return "", errors.New("nebula-cert not found and missing interdc_nebula_tgz_url/interdc_nebula_tgz_sha256")
	}

	if client == nil {
		tr := httpx.PooledTransport(2, nil)
		defer tr.CloseIdleConnections()
		client = &http.Client{
			Timeout:   60 * time.Second,
			Transport: tr,
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tgzURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "nebula-cert-rotator/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download nebula-cert: %w", httpx.StripURLError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download nebula-cert HTTP %d", resp.StatusCode)
	}
	tgzBytes, truncated, err := httpx.ReadBounded(resp.Body, maxTarballBytes)
	if err != nil {
		return "", err
	}
	if truncated {
		return "", fmt.Errorf("nebula-cert tarball exceeded %d MiB", maxTarballBytes>>20)
	}
	sum := sha256.Sum256(tgzBytes)
	gotSHA := hex.EncodeToString(sum[:])
	if gotSHA != wantSHA {
		return "", fmt.Errorf("SHA256 mismatch for %s: got %s, expected %s", tgzURL, gotSHA, wantSHA)
	}

	gz, err := gzip.NewReader(bytes.NewReader(tgzBytes))
	if err != nil {
		return "", fmt.Errorf("gunzip nebula tarball: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("read nebula tarball: %w", err)
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == "nebula-cert" {
			if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
				return "", err
			}
			f, err := os.CreateTemp(filepath.Dir(binPath), ".nebula-cert-*.tmp")
			if err != nil {
				return "", err
			}
			tmp := f.Name()
			renamed := false
			defer func() {
				if !renamed {
					_ = os.Remove(tmp)
				}
			}()
			n, err := io.Copy(f, io.LimitReader(tr, maxNebulaCertBinarySize+1))
			if err != nil {
				_ = f.Close()
				return "", err
			}
			if n > maxNebulaCertBinarySize {
				_ = f.Close()
				return "", fmt.Errorf("nebula-cert binary exceeded %d MiB cap", maxNebulaCertBinarySize>>20)
			}
			if err := f.Chmod(0o755); err != nil {
				_ = f.Close()
				return "", err
			}
			if err := f.Sync(); err != nil {
				_ = f.Close()
				return "", err
			}
			if err := f.Close(); err != nil {
				return "", err
			}
			if err := os.Rename(tmp, binPath); err != nil {
				return "", err
			}
			renamed = true
			return binPath, nil
		}
	}
	return "", errors.New("nebula-cert binary not found inside downloaded tarball")
}

type nebulaPrintItem struct {
	PublicKey string `json:"publicKey"`
	Details   struct {
		IsCA           bool     `json:"isCa"`
		Name           string   `json:"name"`
		Networks       []string `json:"networks"`
		UnsafeNetworks []string `json:"unsafeNetworks"`
		Groups         []string `json:"groups"`
		NotAfter       string   `json:"notAfter"`
	} `json:"details"`
}

func parseNebulaPrintJSON(raw []byte) (nebulaPrintItem, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var items []nebulaPrintItem
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nebulaPrintItem{}, err
		}
		if len(items) == 0 {
			return nebulaPrintItem{}, errors.New("empty nebula-cert print output")
		}
		return items[0], nil
	}
	var item nebulaPrintItem
	if err := json.Unmarshal(trimmed, &item); err != nil {
		return nebulaPrintItem{}, err
	}
	return item, nil
}

func sameStringSet(a, b []string) bool {
	sa := slices.Clone(a)
	sb := slices.Clone(b)
	slices.Sort(sa)
	slices.Sort(sb)
	sa = slices.Compact(sa)
	sb = slices.Compact(sb)
	return slices.Equal(sa, sb)
}

// InspectCert checks whether an existing certificate needs re-signing.
func InspectCert(
	ctx context.Context,
	crtPath, caCrtPath string,
	spec DesiredNodeSpec,
	now time.Time,
	minRemaining time.Duration,
	nebulaCertBin string,
) (needSign bool, reason string, notAfterTS int64) {
	info, err := os.Stat(crtPath)
	if err != nil || info.Size() == 0 {
		return true, "missing", 0
	}

	if out, err := hostexec.RunCombined(ctx, nebulaCertBin, "verify", "-ca", caCrtPath, "-crt", crtPath); err != nil {
		return true, "verify_failed: " + strings.TrimSpace(out), 0
	}

	pOut, err := hostexec.RunCombined(ctx, nebulaCertBin, "print", "-json", "-path", crtPath)
	if err != nil {
		return true, "print_failed: " + strings.TrimSpace(pOut), 0
	}
	certObj, err := parseNebulaPrintJSON([]byte(pOut))
	if err != nil {
		return true, fmt.Sprintf("print_parse_failed: %v", err), 0
	}

	if certObj.Details.IsCA {
		return true, "is_ca", 0
	}
	if certObj.Details.Name != spec.Name {
		return true, fmt.Sprintf("name_mismatch (%s != %s)", certObj.Details.Name, spec.Name), 0
	}
	if strings.ToLower(strings.TrimSpace(certObj.PublicKey)) != spec.PubkeyHex {
		return true, "pubkey_mismatch", 0
	}
	if !slices.Equal(certObj.Details.Networks, []string{spec.Network}) {
		return true, fmt.Sprintf("networks_mismatch (%v != [%s])", certObj.Details.Networks, spec.Network), 0
	}
	if !sameStringSet(certObj.Details.UnsafeNetworks, spec.UnsafeNetworks) {
		return true, "unsafe_networks_mismatch", 0
	}
	if !sameStringSet(certObj.Details.Groups, spec.Groups) {
		return true, "groups_mismatch", 0
	}
	notAfter, err := time.Parse(time.RFC3339, certObj.Details.NotAfter)
	if err != nil {
		return true, fmt.Sprintf("not_after_parse_failed: %v", err), 0
	}
	remaining := notAfter.Sub(now)
	if remaining < minRemaining {
		return true, fmt.Sprintf("expiring_soon (%ds < %ds)", int64(remaining.Seconds()), int64(minRemaining.Seconds())), notAfter.Unix()
	}
	return false, "valid", notAfter.Unix()
}

func deriveGroups(hasGroups bool, rawGroups []any, hub bool, site string, hasRelay bool) []string {
	if hasGroups {
		gset := map[string]bool{}
		for _, g := range rawGroups {
			if gs := asString(g); gs != "" {
				gset[gs] = true
			}
		}
		groups := make([]string, 0, len(gset))
		for g := range gset {
			groups = append(groups, g)
		}
		sort.Strings(groups)
		return groups
	}
	gset := map[string]bool{}
	if hub {
		gset["lighthouse"] = true
	}
	if site != "" {
		gset["site-"+site] = true
	}
	if hasRelay {
		gset["relay"] = true
	}
	groups := make([]string, 0, len(gset))
	for g := range gset {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	return groups
}

func signAndVerifyCert(
	ctx context.Context,
	spec DesiredNodeSpec,
	caCrtPath, caKeyPath, tmpDir, duration, nebulaCertBin string,
) (string, error) {
	pubPath := filepath.Join(tmpDir, spec.Name+".pub")
	crtPath := filepath.Join(tmpDir, spec.Name+".crt")
	if err := os.WriteFile(pubPath, []byte(PEMArmorPubkey(spec.PubkeyB64)), 0o600); err != nil {
		return "", err
	}
	args := []string{
		nebulaCertBin,
		"sign",
		"-ca-crt", caCrtPath,
		"-ca-key", caKeyPath,
		"-in-pub", pubPath,
		"-name", spec.Name,
		"-networks", spec.Network,
		"-duration", duration,
		"-out-crt", crtPath,
	}
	if len(spec.UnsafeNetworks) > 0 {
		args = append(args, "-unsafe-networks", strings.Join(spec.UnsafeNetworks, ","))
	}
	if len(spec.Groups) > 0 {
		args = append(args, "-groups", strings.Join(spec.Groups, ","))
	}
	if out, err := hostexec.RunCombined(ctx, args...); err != nil {
		return "", fmt.Errorf("nebula-cert sign: %w: %s", err, strings.TrimSpace(out))
	}
	if out, err := hostexec.RunCombined(ctx, nebulaCertBin, "verify", "-ca", caCrtPath, "-crt", crtPath); err != nil {
		return "", fmt.Errorf("nebula-cert verify: %w: %s", err, strings.TrimSpace(out))
	}
	return crtPath, nil
}

// SignCert signs a node certificate using nebula-cert sign -in-pub and verifies it.
func SignCert(
	ctx context.Context,
	spec DesiredNodeSpec,
	caCrtPath, caKeyPath, tmpDir, duration, nebulaCertBin string,
) ([]byte, int64, error) {
	crtPath, err := signAndVerifyCert(ctx, spec, caCrtPath, caKeyPath, tmpDir, duration, nebulaCertBin)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", spec.Name, err)
	}
	pOut, err := hostexec.RunCombined(ctx, nebulaCertBin, "print", "-json", "-path", crtPath)
	if err != nil {
		return nil, 0, fmt.Errorf("nebula-cert print failed for %s: %w: %s", spec.Name, err, strings.TrimSpace(pOut))
	}
	certObj, err := parseNebulaPrintJSON([]byte(pOut))
	if err != nil {
		return nil, 0, err
	}
	notAfter, err := time.Parse(time.RFC3339, certObj.Details.NotAfter)
	if err != nil {
		return nil, 0, err
	}
	crtBytes, err := os.ReadFile(crtPath)
	if err != nil {
		return nil, 0, err
	}
	return crtBytes, notAfter.Unix(), nil
}

func upsertRotatorStatusCM(
	ctx context.Context,
	cs kubernetes.Interface,
	ns, cmName string,
	caPresent bool,
	lastSuccessTS int64,
	notAfterMap map[string]int64,
) error {
	existingCM, err := kubeutil.GetConfigMap(ctx, cs, ns, cmName)
	if err != nil {
		return err
	}
	if !caPresent && existingCM != nil && len(existingCM.Data) > 0 {
		if len(notAfterMap) == 0 && existingCM.Data["node_not_after_json"] != "" {
			var prev map[string]int64
			if json.Unmarshal([]byte(existingCM.Data["node_not_after_json"]), &prev) == nil {
				notAfterMap = prev
			}
		}
		if lastSuccessTS == 0 && existingCM.Data["last_success_timestamp"] != "" {
			if v, perr := strconv.ParseInt(strings.TrimSpace(existingCM.Data["last_success_timestamp"]), 10, 64); perr == nil {
				lastSuccessTS = v
			}
		}
	}
	if notAfterMap == nil {
		notAfterMap = map[string]int64{}
	}
	jsonBytes, err := json.Marshal(notAfterMap)
	if err != nil {
		return err
	}
	caVal := "0"
	if caPresent {
		caVal = "1"
	}
	data := map[string]string{
		"ca_present":             caVal,
		"last_success_timestamp": strconv.FormatInt(lastSuccessTS, 10),
		"node_not_after_json":    string(jsonBytes),
	}
	return kubeutil.UpsertConfigMap(ctx, cs, ns, cmName, pkiCommonLabels, nil, data)
}

func secretDataEqual(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || !bytes.Equal(va, vb) {
			return false
		}
	}
	return true
}

// RunRotation executes one dynamic Nebula PKI certificate rotation pass.
func RunRotation(ctx context.Context, cfg RotateConfig) error {
	cfg.applyDefaults()
	now := cfg.Now().UTC()

	cs := cfg.Kube
	if cs == nil {
		var err error
		cs, err = kubeutil.InClusterOrKubeconfigClient(15 * time.Second)
		if err != nil {
			return err
		}
	}

	caCrtInfo, crtErr := os.Stat(cfg.CaCrtPath)
	caKeyInfo, keyErr := os.Stat(cfg.CaKeyPath)
	caOK := crtErr == nil && caCrtInfo.Size() > 0 && keyErr == nil && caKeyInfo.Size() > 0
	if !caOK {
		_, _ = fmt.Fprintf(cfg.Out,
			"Secret/nebula-ca not mounted or missing ca.crt/ca.key (%s, %s); writing ca_present=0 and exiting cleanly (cold-start).\n",
			cfg.CaCrtPath, cfg.CaKeyPath)
		return upsertRotatorStatusCM(ctx, cs, cfg.Namespace, cfg.StatusConfigMap, false, 0, map[string]int64{})
	}

	nodes, err := loadMappingFile(cfg.NodesJSONPath, cfg.NodesYAMLPath)
	if err != nil {
		return fmt.Errorf("load nodes: %w", err)
	}
	defaults, err := loadMappingFile(cfg.DefaultsJSONPath, cfg.DefaultsYAMLPath)
	if err != nil {
		return fmt.Errorf("load defaults: %w", err)
	}
	caCrtBytes, err := os.ReadFile(cfg.CaCrtPath)
	if err != nil {
		return err
	}

	specs, err := BuildDesiredSpecs(nodes, defaults)
	if err != nil {
		return err
	}
	if len(specs) == 0 {
		return errors.New("no overlay=nebula nodes found in nodes registry")
	}

	certBin, err := EnsureNebulaCert(ctx, cfg.NebulaCertBin, defaults, cfg.HTTPClient)
	if err != nil {
		return err
	}

	existingSec, err := kubeutil.GetSecret(ctx, cs, cfg.Namespace, cfg.SecretName)
	if err != nil {
		return err
	}
	var existingBytes map[string][]byte
	if existingSec != nil && existingSec.Data != nil {
		existingBytes = existingSec.Data
	}

	newBytes := map[string][]byte{
		"nebula-ca.crt": caCrtBytes,
	}
	notAfterMap := map[string]int64{}
	rotated, reused := 0, 0

	tmpDir, err := os.MkdirTemp("", "nebula-rotator-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	for _, spec := range specs {
		key := "nebula-" + spec.Name + ".crt"
		cur := existingBytes[key]
		curPath := filepath.Join(tmpDir, "cur-"+spec.Name+".crt")
		if len(cur) > 0 {
			if err := os.WriteFile(curPath, cur, 0o600); err != nil {
				return err
			}
		}
		needSign, reason, notAfterTS := InspectCert(
			ctx, curPath, cfg.CaCrtPath, spec, now, cfg.MinRemaining, certBin)
		if needSign {
			_, _ = fmt.Fprintf(cfg.Out, "Signing %s (host=%s, reason=%s)\n", key, spec.Hostname, reason)
			signed, naTS, err := SignCert(ctx, spec, cfg.CaCrtPath, cfg.CaKeyPath, tmpDir, cfg.Duration, certBin)
			if err != nil {
				return err
			}
			newBytes[key] = signed
			notAfterTS = naTS
			rotated++
		} else {
			_, _ = fmt.Fprintf(cfg.Out, "Keeping %s (host=%s, valid, remaining=%ds)\n",
				key, spec.Hostname, notAfterTS-now.Unix())
			newBytes[key] = slices.Clone(cur)
			reused++
		}
		notAfterMap[spec.Name] = notAfterTS
	}

	if existingSec == nil || !secretDataEqual(newBytes, existingBytes) {
		annos := map[string]string{pruneAnnotationKey: "disabled"}
		if err := kubeutil.UpsertSecret(ctx, cs, cfg.Namespace, cfg.SecretName,
			maps.Clone(pkiCommonLabels), annos, newBytes); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(cfg.Out, "Updated Secret/%s (rotated=%d, reused=%d, total=%d)\n",
			cfg.SecretName, rotated, reused, len(specs))
	} else {
		_, _ = fmt.Fprintf(cfg.Out, "Secret/%s unchanged (reused=%d, total=%d)\n",
			cfg.SecretName, reused, len(specs))
	}

	return upsertRotatorStatusCM(ctx, cs, cfg.Namespace, cfg.StatusConfigMap, true, now.Unix(), notAfterMap)
}
