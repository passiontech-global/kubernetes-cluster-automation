// runtime_sa_token_ttl.go — the sa-token-ttl guard
// (wdeps.CheckSATokenTTL, sa-token-ttl). BoundServiceAccountTokenVolume
// projected tokens are rotated by kubelet's volumeManager on an
// ~80%-of-TTL refresh. When the volume plugin stalls (watch
// backlog, remount queue wedge) the token on disk quietly nears
// expiry: the pod keeps Running and every API call starts 401ing —
// the signature is a projected token file with a TTL under the
// floor (default 600s). The check scans
// <PodsDir>/<uid>/volumes/kubernetes.io~projected/<vol>/token,
// decodes each JWT's exp claim WITHOUT logging token contents,
// exports node_agent_sa_token_min_ttl_seconds, and for a Running
// pod under the floor emits SATokenRotationStalled + touches the
// passiontech.dev/token-resync-at pod annotation so the
// kubelet remount/reconcile loop re-syncs the volume.
package runtime

import (
	"context"
	"encoding/base64"
	json "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

// saTokenResyncAnnotation is the nudge the check stamps on the pod —
// kubelet's volumeManager observes pod updates and re-syncs the
// projected volume, remounting a freshly-issued token.
const saTokenResyncAnnotation = "passiontech.dev/token-resync-at"

// saTokenNudgeCooldown is the per-pod re-nudge budget — the
// annotation's own timestamp is the dedupe (a resync that landed
// already carries a fresh stamp), so no last-* file is needed.
const (
	saTokenNudgeCooldown = 15 * time.Minute
	saTokenFutureSkew    = time.Minute
)

// SATokenTTLCheck is the sa-token-ttl projected-token expiry guard as a
// Check — stateless: the nudge dedupe rides the pod annotation.
type SATokenTTLCheck struct{ d *wdeps.Deps }

// Name returns the check label / WD_SIG key.
func (c *SATokenTTLCheck) Name() string { return wdeps.CheckSATokenTTL }

// jwtExpUnix extracts the exp claim from a compact JWT — payload
// segment only, base64url-decoded; ok=false on any malformed input.
// The token CONTENTS are never logged anywhere in this package.
func jwtExpUnix(tok string) (int64, bool) {
	exp, _, _, ok := jwtClaimsUnix(tok)
	return exp, ok
}

// jwtClaimsUnix extracts exp and the issuance timestamp (iat, or nbf if iat is
// unset) from a compact JWT payload.
func jwtClaimsUnix(tok string) (exp, issued int64, hasIssued, ok bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return 0, 0, false, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0, 0, false, false
	}
	var claims struct {
		Exp int64 `json:"exp"`
		Iat int64 `json:"iat"`
		Nbf int64 `json:"nbf"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp == 0 {
		return 0, 0, false, false
	}
	issued = claims.Iat
	if issued == 0 {
		issued = claims.Nbf
	}
	return claims.Exp, issued, issued > 0 && claims.Exp > issued, true
}

func projectedTokenVolumeName(tokenFile string) string {
	dir := filepath.Dir(tokenFile)
	if filepath.Base(dir) == "..data" {
		dir = filepath.Dir(dir)
	}
	return filepath.Base(dir)
}

func projectedTokenFiles(podDir string) []string {
	files, _ := projectedTokenFilesChecked(podDir)
	return files
}

// projectedTokenFilesChecked lists the token paths under one pod's
// kubernetes.io~projected volume dirs and reports nonENOENT=true if
// reading the projected dir failed for a non-ENOENT reason.
func projectedTokenFilesChecked(podDir string) ([]string, bool) {
	projDir := filepath.Join(podDir, "volumes", "kubernetes.io~projected")
	ents, err := os.ReadDir(projDir)
	if err != nil {
		return nil, !os.IsNotExist(err)
	}
	var out []string
	for _, en := range ents {
		if !en.IsDir() {
			continue
		}
		volDir := filepath.Join(projDir, en.Name())
		// Kubelet atomic writer creates ..data (root-owned) -> ..YYYY_MM_DD/
		// and token -> ..data/token (owned by pod fsGroup/runAsUser). Under
		// Linux fs.protected_symlinks=1 in a 1777 dir, opening `token` fails
		// with EACCES even as root; reading `..data/token` avoids the
		// non-root symlink while reading the exact same atomic target.
		dotDataTok := filepath.Join(volDir, "..data", "token")
		if _, err := os.Stat(dotDataTok); err == nil {
			out = append(out, dotDataTok)
			continue
		}
		out = append(out, filepath.Join(volDir, "token"))
	}
	return out, false
}

// Run executes one sa-token-ttl round.
func (c *SATokenTTLCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckSATokenTTL) {
		return
	}
	if e == nil || !e.APIOK {
		c.d.CycleResult(wdeps.CheckSATokenTTL, "abort")
		return
	}
	podDirs, err := os.ReadDir(c.d.Cfg.PodsDir)
	if err != nil {
		c.d.CycleResult(wdeps.CheckSATokenTTL, "abort")
		return
	}
	podByUID := e.PodByUID()
	now := c.d.Cfg.Seams.Host.Clock.Now()
	var minTTL float64
	hasMin := false
	tokenReadErr := false
	for _, ent := range podDirs {
		if !ent.IsDir() {
			continue
		}
		uid := ent.Name()
		pod := podByUID[uid]
		// Only a Running pod's near-expiry token is an
		// incident — a Terminating/Succeeded/orphan pod's stale token
		// is cleanup debt, not a stalled rotation.
		if pod == nil || pod.Status.Phase != corev1.PodRunning ||
			pod.DeletionTimestamp != nil {
			continue
		}
		files, dirErr := projectedTokenFilesChecked(filepath.Join(c.d.Cfg.PodsDir, uid))
		if dirErr {
			tokenReadErr = true
		}
		for _, tf := range files {
			// Open non-blockingly, verify regular file via fstat, and bound
			// read size (64 KiB covers any valid projected SA JWT) to avoid
			// Stat-to-ReadFile TOCTOU, FIFO hangs, or unbounded reads.
			data, err := procfs.ReadRegularBounded(tf, 64*1024)
			if err != nil {
				if !os.IsNotExist(err) && !strings.Contains(err.Error(), "non-regular file") {
					tokenReadErr = true
				}
				continue
			}
			exp, issued, hasIssued, ok := jwtClaimsUnix(strings.TrimSpace(string(data)))
			if !ok {
				continue
			}
			ttl := float64(exp - now.Unix())
			if !hasMin || ttl < minTTL {
				minTTL = ttl
				hasMin = true
			}
			effectiveMin := float64(c.d.Cfg.Runtime.SATokenMinTTLSec)
			if hasIssued {
				effectiveMin = min(effectiveMin, 0.15*float64(exp-issued))
			}
			if ttl >= effectiveMin {
				continue
			}
			c.stall(ctx, pod, tf, int64(ttl), int64(effectiveMin))
		}
	}
	if tokenReadErr {
		c.d.CycleResult(wdeps.CheckSATokenTTL, "abort")
		return
	}
	if !hasMin {
		c.d.SATokenMinTTLSec = -1
		c.d.SATokenTTLMeasured = false
	} else {
		c.d.SATokenMinTTLSec = minTTL
		c.d.SATokenTTLMeasured = true
	}
	c.d.CycleResult(wdeps.CheckSATokenTTL, "ok")
}

// stall emits the SATokenRotationStalled event and stamps the
// resync annotation — the annotation's own timestamp dedupes
// nudges (a landed resync already refreshed it), and the event
// rides the SAME dedupe: event names embed UnixNano, so emitting
// ahead of the gate would spam a new Warning event every cycle.
func (c *SATokenTTLCheck) stall(ctx context.Context, pod *corev1.Pod,
	tokenFile string, ttl, effectiveMin int64) {
	now := c.d.Cfg.Seams.Host.Clock.Now()
	if c.d.Cfg.Client == nil {
		return
	}
	// Dedupe on the LIVE pod's annotation — the CycleEnv pod is a
	// LIST snapshot, so an annotation stamped last cycle is only
	// visible on a fresh read.
	live, err := c.d.Cfg.Client.CoreV1().Pods(pod.Namespace).
		Get(ctx, pod.Name, metav1.GetOptions{})
	if err != nil {
		if !apierrors.IsNotFound(err) {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: sa-token-ttl live pod get %s/%s failed: %v",
				pod.Namespace, pod.Name, err))
		}
		return
	}
	if live == nil || live.UID != pod.UID || live.Status.Phase != corev1.PodRunning || live.DeletionTimestamp != nil {
		return
	}
	pod = live
	if prev := pod.Annotations[saTokenResyncAnnotation]; prev != "" {
		if t, err := strconv.ParseInt(prev, 10, 64); err == nil {
			age := now.Sub(time.Unix(t, 0))
			if age >= -saTokenFutureSkew && age < saTokenNudgeCooldown {
				return // nudged recently — let the in-flight resync land
			}
		}
	}
	// Patch ONLY the annotation — merge-patch keeps every other
	// field untouched; the kubelet volumeManager sees the pod
	// update and re-syncs the projected volume.
	patch := fmt.Sprintf(`{"metadata":{"annotations":{%q:%q}}}`,
		saTokenResyncAnnotation, strconv.FormatInt(now.Unix(), 10))
	if _, err := c.d.Cfg.Client.CoreV1().Pods(pod.Namespace).Patch(
		ctx, pod.Name, types.MergePatchType, []byte(patch),
		metav1.PatchOptions{}); err != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: sa-token-ttl resync nudge %s/%s failed: %v",
			pod.Namespace, pod.Name, err))
		return
	}
	// Report once per nudge window only after Patch succeeded.
	c.emitEvent(ctx, pod, ttl, effectiveMin)
	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: sa-token-ttl nudged %s/%s (token-resync-at) — projected token %s ttl=%ds",
		pod.Namespace, pod.Name, projectedTokenVolumeName(tokenFile), ttl))
	c.d.Actions.WithLabelValues(wdeps.CheckSATokenTTL, "nudge").Inc()
}

// emitEvent creates the SATokenRotationStalled Warning event on the
// pod — events.v1 shape like the SystemOOMVictim emitter.
func (c *SATokenTTLCheck) emitEvent(ctx context.Context, pod *corev1.Pod,
	ttl, effectiveMin int64) {
	_ = c.d.EmitPodEvent(ctx, pod, "", "SATokenRotationStalled",
		fmt.Sprintf(
			"projected service-account token ttl=%ds < %ds floor — kubelet volume rotation appears stalled, resync nudged",
			ttl, effectiveMin))
}
