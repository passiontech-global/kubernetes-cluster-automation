// coord.go — Cluster↔Node coordination constants/verdict evaluation
// and heartbeat-managed condition lookup.
package nodecond

import (
	json "encoding/json/v2"
	"slices"
	"strconv"
	"strings"
	"time"
)

// heartbeatSweptSet backs AgentHeartbeatManaged — populated in init()
// alongside HeartbeatSweptNames so the freshness gate stays O(1) per probe.
var heartbeatSweptSet map[string]struct{}

// KuredLockAnno is the reboot-drain lock annotation kured holds on
// the node it is draining (weave.works/kured-node-lock). L1
// (nodecoord) checks it on the NODE object and L3
// (node-automation-controller's maintenance mutex) reads the same
// key off the kured DaemonSet — one spelling, both sides.
const KuredLockAnno = "weave.works/kured-node-lock"

// KuredRebootTaintKey is the taint kured places on a node it is
// rebooting (weave.works/kured-node-reboot).
const KuredRebootTaintKey = "weave.works/kured-node-reboot"

// KuredRebootInProgressAnno is the RFC3339 timestamp annotation kured
// writes on a node when initiating a reboot drain. If kured crashes or
// aborts mid-drain, the annotation can remain stranded indefinitely.
const KuredRebootInProgressAnno = "weave.works/kured-reboot-in-progress"

const (
	// LocalRemediationLease is how long the LocalRemediationInProgress
	// condition stays meaningful before L3 considers the lease stale.
	LocalRemediationLease = 3 * time.Minute

	// KuredHealTTL is the wider kured-lock hold window trusted across
	// transient API errors when holding emergency heals.
	KuredHealTTL = 10 * time.Minute

	// LocalRemediationReason is the NodeCondition Reason stamped with
	// LocalRemediationInProgress.
	LocalRemediationReason = "L1SelfHeal"
)

// ParseKuredLockNodeID extracts the locked node ID from a kured
// weave.works/kured-node-lock annotation value. Documented JSON locks
// ({"nodeID":"<node>"}, matched case-insensitively on nodeID) and
// legacy bare node-name strings return (nodeID, true); empty, malformed
// JSON, JSON without a nodeID, or whitespace/punctuation-bearing strings
// return ("", false).
func ParseKuredLockNodeID(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if strings.HasPrefix(raw, "{") {
		var lock struct {
			NodeID string `json:"nodeID,case:ignore"`
		}
		if err := json.Unmarshal([]byte(raw), &lock); err != nil || lock.NodeID == "" {
			return "", false
		}
		return lock.NodeID, true
	}
	if strings.ContainsAny(raw, " \t\n\r\"'{}[](),:;") {
		return "", false
	}
	return raw, true
}

// CoordVerdict is the decoded Cluster→Node maintenance state both
// apps derive from the same annotation pair (and optional node taints)
// — the L1 nodecoord cache and any L3 re-derivation must agree
// bit-for-bit.
type CoordVerdict struct {
	// Active is the hold signal: a live maintenance stamp
	// (MaintenanceUntil > now) OR the kured drain lock/reboot taint
	// present.
	Active bool
	// MaintenanceUntil is the parsed
	// AnnoClusterMaintenanceUntil — zero when absent/unparseable.
	MaintenanceUntil time.Time
	// KuredLocked reports the kured drain-lock annotation or reboot
	// taint present — it carries NO timestamp, so consumers needing a
	// freshness bound apply their own TTL on top of this verdict.
	KuredLocked bool
}

// ParseAnnoTime parses an annotation timestamp — RFC3339Nano (which
// also accepts RFC3339 without fractional seconds) first, then a bare
// unix-seconds integer (the legacy stamp format several annotations
// still carry and the hand-set escape hatch). ok=false on
// absent/empty/unparseable input: callers treat a stamp they cannot
// read as no stamp at all, never as now.
func ParseAnnoTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, true
	}
	// Bare unix seconds — but only a plausible epoch: a stamp past
	// 2100 is almost certainly misspelled (e.g. milliseconds pasted
	// as seconds, which once locked maintenance until year 57836),
	// and a non-positive value is never a real stamp.
	if ts, err := strconv.ParseInt(raw, 10, 64); err == nil &&
		ts > 0 && ts <= 4102444800 {
		return time.Unix(ts, 0), true
	}
	return time.Time{}, false
}

// EvaluateCoordAnnos folds a node's annotation map into the
// Cluster→Node maintenance verdict — the single decode both the L1
// nodecoord cache and L3-side consumers share. KuredLocked is pure
// presence (the value is a JSON lock document, not a timestamp);
// Active is KuredLocked OR a MaintenanceUntil still in the future
// at now.
func EvaluateCoordAnnos(annos map[string]string, now time.Time) CoordVerdict {
	var v CoordVerdict
	if t, ok := ParseAnnoTime(annos[AnnoClusterMaintenanceUntil]); ok {
		v.MaintenanceUntil = t
	}
	v.KuredLocked = annos[KuredLockAnno] != ""
	v.Active = v.KuredLocked || v.MaintenanceUntil.After(now)
	return v
}

// EvaluateCoord folds a node's annotation map and taint keys into the
// Cluster→Node maintenance verdict. KuredLocked is true when either
// KuredLockAnno is present in annos or KuredRebootTaintKey is present
// in taintKeys.
func EvaluateCoord(annos map[string]string, taintKeys []string, now time.Time) CoordVerdict {
	v := EvaluateCoordAnnos(annos, now)
	if !v.KuredLocked && slices.Contains(taintKeys, KuredRebootTaintKey) {
		v.KuredLocked = true
		v.Active = true
	}
	return v
}

// AgentHeartbeatManaged reports whether cond is a nodereporter-
// owned condition that carries a live LastHeartbeatTime stamp —
// the set the cluster-side freshness gate consults before acting:
// a condition in HeartbeatSweptNames whose heartbeat is frozen is
// a zombie (the reporter that owns it is dead) and must not drive
// taints, evictions or cordons. Kubelet-native conditions
// (MemoryPressure, DiskPressure, …) and the permanent KernelDeadlock
// latch answer false — their LastHeartbeatTime is not the
// reporter's liveness signal. (InodePressure IS managed: since inode-pressure
// the agent latches it and kubelet never emits the type.)
func AgentHeartbeatManaged(cond string) bool {
	_, ok := heartbeatSweptSet[cond]
	return ok
}
