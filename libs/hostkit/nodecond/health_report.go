// health_report.go — Stdlib-only wire contract for Wave 18 Tier-2 off-node
// NodeHealthReport Lease projection (node-host-agent -> node-automation-controller).
package nodecond

import (
	"cmp"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/k8sname"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
)

const (
	// HealthReportSchemaVersion is the wire schema version of NodeHealthReport.
	HealthReportSchemaVersion = 1

	// HealthReportLeasePrefix prefixes every per-node NodeHealthReport Lease name.
	HealthReportLeasePrefix = "node-health-"

	// HealthReportDefaultNamespace is the default namespace holding per-node
	// NodeHealthReport Leases (covered by existing Lease RBAC in node-ops).
	HealthReportDefaultNamespace = "node-ops"

	// HealthReportProjectionLabel and HealthReportProjectionValue identify
	// NodeHealthReport Leases for single-selector namespaced listing.
	HealthReportProjectionLabel = "passiontech.dev/projection"
	HealthReportProjectionValue = "node-health-report"

	// HealthReportNodeLabel carries the sanitized/bounded node name label on
	// each NodeHealthReport Lease.
	HealthReportNodeLabel = "passiontech.dev/node"

	// HealthReportAnnoKey stores the compact JSON-encoded NodeHealthReport on
	// the per-node Lease metadata.annotations.
	HealthReportAnnoKey = "passiontech.dev/node-health-report"

	// HealthReportMaxPayloadBytes caps the serialized NodeHealthReport JSON size
	// so off-node Leases stay compact under Kine/etcd (32 KiB).
	HealthReportMaxPayloadBytes = 32 * 1024

	// HealthReportMaxMessageBytes caps individual condition messages in a
	// NodeHealthReport.
	HealthReportMaxMessageBytes = 256

	// HealthReportMaxDiagnostics caps the number of Diagnostics entries in a
	// NodeHealthReport.
	HealthReportMaxDiagnostics = 64

	// HealthReportMaxDiagnosticValueBytes caps individual diagnostic entry
	// values in a NodeHealthReport so one oversized value cannot crowd out
	// sibling keys on payload overflow.
	HealthReportMaxDiagnosticValueBytes = 4 * 1024
)

// ProjectedCondition is a compact off-node representation of a single
// evaluated node condition.
type ProjectedCondition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason,omitempty"`
	Message            string    `json:"message,omitempty"`
	LastTransitionTime time.Time `json:"lastTransitionTime,omitzero"`
	LastHeartbeatTime  time.Time `json:"lastHeartbeatTime,omitzero"`
}

// NodeHealthReport is the off-node per-node health projection payload stored
// in a coordination.k8s.io/v1 Lease annotation in node-ops.
type NodeHealthReport struct {
	SchemaVersion int                  `json:"schemaVersion"`
	Node          string               `json:"node"`
	UpdatedAt     time.Time            `json:"updatedAt"`
	ConditionMode string               `json:"conditionMode,omitempty"`
	ActiveCount   int                  `json:"activeCount"`
	Conditions    []ProjectedCondition `json:"conditions"`
	Diagnostics   map[string]string    `json:"diagnostics,omitempty"`
}

func isAlnumAnyCase(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isLabelChar(b byte) bool {
	return isAlnumAnyCase(b) || b == '-' || b == '_' || b == '.'
}

// HealthReportLeaseName returns a deterministic, RFC-1123 DNS-subdomain-safe
// Lease metadata.name of the form "node-health-<sanitized>" bounded to <= 253
// bytes (with every label <= 63 bytes). When nodeName requires sanitization or
// truncation, a deterministic SHA-256 hash suffix is appended to prevent
// collisions.
func HealthReportLeaseName(nodeName string) string {
	if k8sname.IsValidDNS1123Subdomain(nodeName) {
		candidate := HealthReportLeasePrefix + nodeName
		if len(candidate) <= k8sname.MaxSubdomainLen {
			firstEnd := strings.IndexByte(candidate, '.')
			if firstEnd < 0 {
				firstEnd = len(candidate)
			}
			if firstEnd <= k8sname.MaxLabelLen {
				return candidate
			}
		}
	}

	hash := k8sname.ShortHash8(nodeName)
	var labels []string
	for raw := range strings.SplitSeq(nodeName, ".") {
		clean := k8sname.SanitizeLabelRaw(raw)
		if clean == "" {
			continue
		}
		if len(clean) > k8sname.MaxLabelLen {
			clean = k8sname.TruncateLabelWithHash(clean, raw, k8sname.MaxLabelLen)
		}
		labels = append(labels, clean)
	}
	if len(labels) == 0 {
		return HealthReportLeasePrefix + hash
	}

	first := HealthReportLeasePrefix + labels[0]
	if len(first) > k8sname.MaxLabelLen {
		avail := k8sname.MaxLabelLen - len(HealthReportLeasePrefix)
		cut := strings.TrimRight(labels[0][:avail], "-")
		if cut == "" {
			first = "node-health"
		} else {
			first = HealthReportLeasePrefix + cut
		}
	}
	labels[0] = first
	joined := strings.Join(labels, ".")

	// Always append ".<8-hex-hash>" whenever sanitization/truncation ran so
	// distinct inputs (e.g. "Worker_1" vs "worker-1", or long truncated names)
	// cannot collide.
	budget := k8sname.MaxSubdomainLen - 1 - len(hash)
	if len(joined) > budget {
		joined = strings.TrimRight(joined[:budget], ".-")
	}
	if joined == "" || !strings.HasPrefix(joined, HealthReportLeasePrefix) {
		return HealthReportLeasePrefix + hash
	}
	return joined + "." + hash
}

// HealthReportNodeLabelValue returns a valid Kubernetes label value (<= 63
// bytes) representing nodeName, using a deterministic hash suffix if nodeName
// exceeds 63 bytes or contains invalid label characters.
func HealthReportNodeLabelValue(nodeName string) string {
	if len(nodeName) > 0 && len(nodeName) <= k8sname.MaxLabelLen &&
		isAlnumAnyCase(nodeName[0]) && isAlnumAnyCase(nodeName[len(nodeName)-1]) {
		valid := true
		for i := 0; i < len(nodeName); i++ {
			if !isLabelChar(nodeName[i]) {
				valid = false
				break
			}
		}
		if valid {
			return nodeName
		}
	}
	clean := k8sname.SanitizeLabelRaw(nodeName)
	if clean == "" {
		return k8sname.ShortHash8(nodeName)
	}
	hash := k8sname.ShortHash8(nodeName)
	budget := k8sname.MaxLabelLen - 1 - len(hash)
	if len(clean) > budget {
		clean = strings.TrimRight(clean[:budget], "-")
	}
	if clean == "" {
		return hash
	}
	return clean + "-" + hash
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	const ellipsis = "..."
	if maxBytes <= len(ellipsis) {
		return logx.TruncateUTF8(s, maxBytes)
	}
	return logx.TruncateUTF8(s, maxBytes-len(ellipsis)) + ellipsis
}

func cloneAndCapDiagnostics(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	if len(in) <= HealthReportMaxDiagnostics {
		out := make(map[string]string, len(in))
		for k, v := range in {
			out[k] = truncateUTF8Bytes(v, HealthReportMaxDiagnosticValueBytes)
		}
		return out
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make(map[string]string, HealthReportMaxDiagnostics)
	for _, k := range keys[:HealthReportMaxDiagnostics] {
		out[k] = truncateUTF8Bytes(in[k], HealthReportMaxDiagnosticValueBytes)
	}
	return out
}

func sortProjectedConditions(conds []ProjectedCondition) {
	slices.SortFunc(conds, func(a, b ProjectedCondition) int {
		if c := cmp.Compare(a.Type, b.Type); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Status, b.Status); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Reason, b.Reason); c != 0 {
			return c
		}
		return cmp.Compare(a.Message, b.Message)
	})
}

// EncodeHealthReport normalizes, sorts, bounds, and encodes r into compact
// JSON within HealthReportMaxPayloadBytes. If the payload exceeds the cap,
// Diagnostics and False tombstones are trimmed deterministically before failing
// with an explicit error.
func EncodeHealthReport(r NodeHealthReport) (string, error) {
	r.Node = strings.TrimSpace(r.Node)
	if r.Node == "" {
		return "", errors.New("nodecond: health report node name is required")
	}
	if r.UpdatedAt.IsZero() {
		return "", errors.New("nodecond: health report updatedAt is required")
	}
	if r.ActiveCount < 0 {
		return "", errors.New("nodecond: health report activeCount must be non-negative")
	}
	r.SchemaVersion = HealthReportSchemaVersion
	r.UpdatedAt = r.UpdatedAt.UTC()
	r.Diagnostics = cloneAndCapDiagnostics(r.Diagnostics)

	conds := make([]ProjectedCondition, len(r.Conditions))
	for i, c := range r.Conditions {
		c.Message = truncateUTF8Bytes(c.Message, HealthReportMaxMessageBytes)
		if !c.LastTransitionTime.IsZero() {
			c.LastTransitionTime = c.LastTransitionTime.UTC()
		}
		if !c.LastHeartbeatTime.IsZero() {
			c.LastHeartbeatTime = c.LastHeartbeatTime.UTC()
		}
		conds[i] = c
	}
	sortProjectedConditions(conds)
	r.Conditions = conds

	raw, err := json.Marshal(r, json.Deterministic(true))
	if err != nil {
		return "", fmt.Errorf("nodecond: marshal health report: %w", err)
	}
	if len(raw) <= HealthReportMaxPayloadBytes {
		return string(raw), nil
	}

	// Progressive trim 1: drop Diagnostics entries deterministically using
	// binary search over sorted keys so overflow takes O(log N) marshals.
	if len(r.Diagnostics) > 0 {
		origDiag := r.Diagnostics
		keys := make([]string, 0, len(origDiag))
		for k := range origDiag {
			keys = append(keys, k)
		}
		slices.Sort(keys)

		r.Diagnostics = nil
		raw, err = json.Marshal(r, json.Deterministic(true))
		if err != nil {
			return "", fmt.Errorf("nodecond: marshal health report: %w", err)
		}
		if len(raw) <= HealthReportMaxPayloadBytes {
			// Find the largest prefix keys[:best] that still fits within the cap.
			lo, hi := 0, len(keys)-1
			bestRaw := raw
			for lo < hi {
				mid := (lo + hi + 1) / 2
				sub := make(map[string]string, mid)
				for _, k := range keys[:mid] {
					sub[k] = origDiag[k]
				}
				r.Diagnostics = sub
				cand, merr := json.Marshal(r, json.Deterministic(true))
				if merr != nil {
					return "", fmt.Errorf("nodecond: marshal health report: %w", merr)
				}
				if len(cand) <= HealthReportMaxPayloadBytes {
					lo = mid
					bestRaw = cand
				} else {
					hi = mid - 1
				}
			}
			return string(bestRaw), nil
		}
	}

	// Progressive trim 2: drop non-True (False tombstone) conditions, oldest
	// first, using binary search over retained newest suffix.
	var trueConds []ProjectedCondition
	var falseConds []ProjectedCondition
	for _, c := range r.Conditions {
		if c.Status == "True" {
			trueConds = append(trueConds, c)
		} else {
			falseConds = append(falseConds, c)
		}
	}
	if len(falseConds) > 0 {
		slices.SortFunc(falseConds, func(a, b ProjectedCondition) int {
			if !a.LastTransitionTime.Equal(b.LastTransitionTime) {
				if a.LastTransitionTime.Before(b.LastTransitionTime) {
					return -1
				}
				return 1
			}
			return cmp.Compare(a.Type, b.Type)
		})
		buildCombined := func(keep int) []ProjectedCondition {
			tail := falseConds[len(falseConds)-keep:]
			combined := make([]ProjectedCondition, 0, len(trueConds)+len(tail))
			combined = append(combined, trueConds...)
			combined = append(combined, tail...)
			sortProjectedConditions(combined)
			return combined
		}

		r.Conditions = buildCombined(0)
		raw, err = json.Marshal(r, json.Deterministic(true))
		if err != nil {
			return "", fmt.Errorf("nodecond: marshal health report: %w", err)
		}
		if len(raw) <= HealthReportMaxPayloadBytes {
			lo, hi := 0, len(falseConds)-1
			bestRaw := raw
			for lo < hi {
				mid := (lo + hi + 1) / 2
				r.Conditions = buildCombined(mid)
				cand, merr := json.Marshal(r, json.Deterministic(true))
				if merr != nil {
					return "", fmt.Errorf("nodecond: marshal health report: %w", merr)
				}
				if len(cand) <= HealthReportMaxPayloadBytes {
					lo = mid
					bestRaw = cand
				} else {
					hi = mid - 1
				}
			}
			return string(bestRaw), nil
		}
	}

	return "", fmt.Errorf("nodecond: encoded health report (%d bytes) exceeds %d byte cap",
		len(raw), HealthReportMaxPayloadBytes)
}

// DecodeHealthReport parses and validates a compact JSON NodeHealthReport
// payload from a Lease annotation.
func DecodeHealthReport(raw string) (NodeHealthReport, error) {
	if raw == "" {
		return NodeHealthReport{}, errors.New("nodecond: empty health report")
	}
	if len(raw) > HealthReportMaxPayloadBytes {
		return NodeHealthReport{}, fmt.Errorf("nodecond: health report (%d bytes) exceeds %d byte cap",
			len(raw), HealthReportMaxPayloadBytes)
	}
	var r NodeHealthReport
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return NodeHealthReport{}, fmt.Errorf("nodecond: unmarshal health report: %w", err)
	}
	if r.SchemaVersion != HealthReportSchemaVersion {
		return NodeHealthReport{}, fmt.Errorf("nodecond: unsupported health report schemaVersion %d (want %d)",
			r.SchemaVersion, HealthReportSchemaVersion)
	}
	r.Node = strings.TrimSpace(r.Node)
	if r.Node == "" {
		return NodeHealthReport{}, errors.New("nodecond: health report missing node")
	}
	if r.UpdatedAt.IsZero() {
		return NodeHealthReport{}, errors.New("nodecond: health report missing updatedAt")
	}
	if r.ActiveCount < 0 {
		return NodeHealthReport{}, errors.New("nodecond: health report activeCount must be non-negative")
	}
	return r, nil
}

// healthReportFutureSkew bounds benign clock skew between writer and reader
// when evaluating HealthReportFresh; timestamps further in the future are
// rejected as stale so corrupt/warped Lease stamps cannot read fresh forever.
const healthReportFutureSkew = time.Minute

// HealthReportFresh reports whether r is a valid v1 report whose UpdatedAt is
// strictly within maxAge of now and not further in the future than
// healthReportFutureSkew.
func HealthReportFresh(r NodeHealthReport, now time.Time, maxAge time.Duration) bool {
	if r.SchemaVersion != HealthReportSchemaVersion ||
		strings.TrimSpace(r.Node) == "" ||
		r.UpdatedAt.IsZero() ||
		maxAge <= 0 {
		return false
	}
	delta := now.Sub(r.UpdatedAt)
	return delta >= -healthReportFutureSkew && delta < maxAge
}

// FindProjectedCondition returns the ProjectedCondition with Type == condType
// in r, if present.
func FindProjectedCondition(r NodeHealthReport, condType string) (ProjectedCondition, bool) {
	for _, c := range r.Conditions {
		if c.Type == condType {
			return c, true
		}
	}
	return ProjectedCondition{}, false
}

// ProjectedConditionTrue reports whether condType is present in r with Status == "True".
func ProjectedConditionTrue(r NodeHealthReport, condType string) bool {
	c, ok := FindProjectedCondition(r, condType)
	return ok && c.Status == "True"
}
