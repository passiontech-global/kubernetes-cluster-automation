// canary_breaker.go — persistent Lease-backed rollout circuit breaker
// (Layer 2 of hubsync rollout safety).
// Split out of canary.go.
package hubsync

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	coordv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	breakerAnnotationKey          = "hubsync.node-ops.io/rollout-breaker-sha256"
	breakerVarsFPAnnotationKey    = "hubsync.node-ops.io/rollout-breaker-vars-fp"
	breakerReasonAnnotationKey    = "hubsync.node-ops.io/rollout-breaker-reason"
	breakerResetAnnotationKey     = "hubsync.node-ops.io/rollout-breaker-reset"
	breakerEpochAnnotationKey     = "hubsync.node-ops.io/rollout-breaker-epoch"
	breakerHaltedSetAnnotationKey = "hubsync.node-ops.io/rollout-breaker-halted-shas"
	maxHaltedSHAs                 = 16
)

func breakerResetMatches(resetVal, haltedSHA string) bool {
	v := strings.TrimSpace(resetVal)
	return v == "true" || v == "1" || v == "reset" || (haltedSHA != "" && v == haltedSHA)
}

// ParseBuildEpoch parses a build-epoch string supplied via ldflags
// (main.buildEpoch) or NODE_HOST_AGENT_HUBSYNC_BUILD_EPOCH into a positive
// monotonic Unix-nanosecond timestamp comparable with binary ModTime().UnixNano().
// Accepts positive Unix seconds (< 1e12, promoted to nanos), Unix nanoseconds
// (>= 1e12), or RFC3339 / RFC3339Nano timestamps. Empty, invalid, or
// non-positive inputs return 0 so localBuildEpoch falls back to ModTime().
func ParseBuildEpoch(raw string) int64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n <= 0 {
			return 0
		}
		if n < 1_000_000_000_000 {
			return n * int64(time.Second)
		}
		return n
	}
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		if ns := ts.UnixNano(); ns > 0 {
			return ns
		}
	}
	return 0
}

func (s *Syncer) localBuildEpoch() int64 {
	if s.cfg.BuildEpoch > 0 {
		return s.cfg.BuildEpoch
	}
	if s.cfg.LocalBinary != "" {
		if st, err := os.Stat(s.cfg.LocalBinary); err == nil {
			if ns := st.ModTime().UnixNano(); ns > 0 {
				return ns
			}
		}
	}
	return 0
}

func parseHaltedSHASet(raw string) []string {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		sha := strings.TrimSpace(part)
		if sha == "" || slices.Contains(out, sha) {
			continue
		}
		out = append(out, sha)
	}
	if len(out) > maxHaltedSHAs {
		out = out[len(out)-maxHaltedSHAs:]
	}
	return out
}

func appendHaltedSHA(raw, sha string) string {
	shas := parseHaltedSHASet(raw)
	if sha != "" && !slices.Contains(shas, sha) {
		shas = append(shas, sha)
	}
	if len(shas) > maxHaltedSHAs {
		shas = shas[len(shas)-maxHaltedSHAs:]
	}
	return strings.Join(shas, ",")
}

func (s *Syncer) checkRolloutBreaker(ctx context.Context, localSum, varsFP string) (bool, error) {
	s.lease.opMu.Lock()
	defer s.lease.opMu.Unlock()

	cur, err := s.lease.leaseGet(ctx)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	haltedSHA := strings.TrimSpace(cur.Annotations[breakerAnnotationKey])
	haltedVarsFP := strings.TrimSpace(cur.Annotations[breakerVarsFPAnnotationKey])
	haltedSet := parseHaltedSHASet(cur.Annotations[breakerHaltedSetAnnotationKey])
	if haltedSHA == "" && len(haltedSet) == 0 {
		return false, nil
	}
	if breakerResetMatches(cur.Annotations[breakerResetAnnotationKey], haltedSHA) {
		if err := s.clearRolloutBreakerLocked(ctx, haltedSHA, true); err != nil {
			return false, err
		}
		return false, nil
	}
	if localSum != "" && slices.Contains(haltedSet, localSum) {
		s.rolloutHalted.WithLabelValues(localSum).Set(1)
		return true, nil
	}
	if haltedSHA != "" && haltedSHA == localSum {
		if haltedVarsFP != "" && varsFP != "" && varsFP != haltedVarsFP {
			// Vars-only failure cleared automatically when vars/certs changed.
			if err := s.clearRolloutBreakerLocked(ctx, haltedSHA, false); err != nil {
				return false, err
			}
			return false, nil
		}
		s.rolloutHalted.WithLabelValues(localSum).Set(1)
		return true, nil
	}
	if haltedSHA == "" {
		return false, nil
	}
	if !slices.Contains(haltedSet, haltedSHA) && haltedVarsFP != "" && varsFP != "" && varsFP != haltedVarsFP {
		// Vars-only breaker clears automatically when vars/certs changed even if
		// the controller rolled back to an older non-halted binary SHA.
		if err := s.clearRolloutBreakerLocked(ctx, haltedSHA, false); err != nil {
			return false, err
		}
		return false, nil
	}
	haltedEpoch, _ := strconv.ParseInt(strings.TrimSpace(cur.Annotations[breakerEpochAnnotationKey]), 10, 64)
	localEpoch := s.localBuildEpoch()
	if haltedEpoch > 0 && localEpoch > haltedEpoch {
		// Newer release binary than the halted one: clear active breaker while
		// keeping halted-shas history so rolled-back/known-bad pods remain halted.
		if err := s.clearRolloutBreakerLocked(ctx, haltedSHA, false); err != nil {
			return false, err
		}
		return false, nil
	}
	s.cfg.Log.Warn("hubsync: rollout breaker active for another sha — refusing auto-clear without newer build epoch",
		"halted_sha256", haltedSHA, "local_sha256", localSum,
		"halted_epoch", haltedEpoch, "local_epoch", localEpoch)
	s.rolloutHalted.WithLabelValues(localSum).Set(1)
	return true, nil
}

func (s *Syncer) clearRolloutBreakerLocked(ctx context.Context, prevSHA string, clearHistory bool) error {
	const maxRetries = 5
	for range maxRetries {
		cur, err := s.lease.leaseGet(ctx)
		if err != nil {
			if apierrors.IsNotFound(err) {
				s.rolloutHalted.WithLabelValues(prevSHA).Set(0)
				return nil
			}
			return err
		}
		if cur.Annotations == nil {
			s.rolloutHalted.WithLabelValues(prevSHA).Set(0)
			return nil
		}
		delete(cur.Annotations, breakerAnnotationKey)
		delete(cur.Annotations, breakerVarsFPAnnotationKey)
		delete(cur.Annotations, breakerReasonAnnotationKey)
		delete(cur.Annotations, breakerResetAnnotationKey)
		delete(cur.Annotations, breakerEpochAnnotationKey)
		if clearHistory {
			delete(cur.Annotations, breakerHaltedSetAnnotationKey)
		}
		if err := s.lease.leaseUpdate(ctx, cur); err != nil {
			if apierrors.IsConflict(err) {
				continue
			}
			return err
		}
		s.rolloutHalted.WithLabelValues(prevSHA).Set(0)
		s.cfg.Log.Info("hubsync: rollout circuit breaker cleared", "prev_sha256", prevSHA, "clear_history", clearHistory)
		return nil
	}
	return errors.New("clear rollout breaker: conflict retries exhausted")
}

func (s *Syncer) tripRolloutBreaker(ctx context.Context, localSum, varsFP, reason string, binaryInvolved bool) error {
	if ctx.Err() != nil || !s.leaseHeld() {
		return fmt.Errorf("%w: refusing rollout breaker update without active lease", errCanaryAborted)
	}
	s.lease.opMu.Lock()
	defer s.lease.opMu.Unlock()

	if ctx.Err() != nil || !s.leaseHeld() {
		return fmt.Errorf("%w: refusing rollout breaker update without active lease", errCanaryAborted)
	}
	s.rolloutHalted.WithLabelValues(localSum).Set(1)
	localEpoch := s.localBuildEpoch()
	const maxRetries = 5
	for range maxRetries {
		cur, err := s.lease.leaseGet(ctx)
		if apierrors.IsNotFound(err) {
			id := s.cfg.Identity
			nowMT := metav1.NewMicroTime(s.cfg.Clock.Now())
			dur := int32(s.cfg.LeaseDuration.Seconds())
			if dur <= 0 {
				dur = 1
			}
			ann := map[string]string{
				breakerAnnotationKey:       localSum,
				breakerReasonAnnotationKey: reason,
			}
			if varsFP != "" {
				ann[breakerVarsFPAnnotationKey] = varsFP
			}
			if binaryInvolved {
				ann[breakerHaltedSetAnnotationKey] = localSum
			}
			if localEpoch > 0 {
				ann[breakerEpochAnnotationKey] = strconv.FormatInt(localEpoch, 10)
			}
			l := &coordv1.Lease{
				ObjectMeta: metav1.ObjectMeta{
					Name:        s.cfg.LeaseName,
					Annotations: ann,
				},
				Spec: coordv1.LeaseSpec{
					HolderIdentity:       &id,
					LeaseDurationSeconds: &dur,
					AcquireTime:          &nowMT,
					RenewTime:            &nowMT,
				},
			}
			if cerr := s.lease.leaseCreate(ctx, l); cerr != nil {
				if apierrors.IsAlreadyExists(cerr) {
					continue
				}
				return cerr
			}
			return nil
		}
		if err != nil {
			return err
		}
		if cur.Annotations == nil {
			cur.Annotations = map[string]string{}
		}
		cur.Annotations[breakerAnnotationKey] = localSum
		if varsFP != "" {
			cur.Annotations[breakerVarsFPAnnotationKey] = varsFP
		} else {
			delete(cur.Annotations, breakerVarsFPAnnotationKey)
		}
		cur.Annotations[breakerReasonAnnotationKey] = reason
		if binaryInvolved {
			cur.Annotations[breakerHaltedSetAnnotationKey] = appendHaltedSHA(cur.Annotations[breakerHaltedSetAnnotationKey], localSum)
		}
		if localEpoch > 0 {
			cur.Annotations[breakerEpochAnnotationKey] = strconv.FormatInt(localEpoch, 10)
		}
		delete(cur.Annotations, breakerResetAnnotationKey)
		if uerr := s.lease.leaseUpdate(ctx, cur); uerr != nil {
			if apierrors.IsConflict(uerr) {
				continue
			}
			return uerr
		}
		return nil
	}
	return errors.New("trip rollout breaker: conflict retries exhausted")
}
