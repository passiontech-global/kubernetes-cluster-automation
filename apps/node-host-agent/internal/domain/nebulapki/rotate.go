// rotate.go — in-cluster Nebula node certificate rotator + verified
// nebula-cert tarball downloader (replacing nebula-pki/scripts.yaml).
package nebulapki

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"k8s.io/client-go/kubernetes"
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

func parsePodCIDR(raw string) (netip.Prefix, error) {
	val := strings.TrimSpace(raw)
	p, err := netip.ParsePrefix(val)
	if err != nil {
		return netip.Prefix{}, err
	}
	if !p.Addr().Is4() || p.Bits() <= 0 || p.Bits() > 32 {
		return netip.Prefix{}, fmt.Errorf("pod_cidr %q must be a non-default IPv4 prefix", val)
	}
	return p.Masked(), nil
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

		if rawPodCIDR := strings.TrimSpace(asString(entry["pod_cidr"])); rawPodCIDR != "" {
			podPfx, err := parsePodCIDR(rawPodCIDR)
			if err != nil {
				return nil, fmt.Errorf("node %q invalid pod_cidr %q: %w", hostname, rawPodCIDR, err)
			}
			unsafeMap[podPfx] = true
		}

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
