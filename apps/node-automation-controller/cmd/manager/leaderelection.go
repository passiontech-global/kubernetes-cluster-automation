// leaderelection.go — the leader-election resource lock main()
// hands to ctrl.Options.LeaderElectionResourceLockInterface: the
// stock LeaseLock plus a release guard.
//
// The bug this closes: ReleaseOnCancel=true makes the OLD leader's
// deferred release() run tryRelease → Lock.Update with a
// LeaseDurationSeconds=1, empty-HolderIdentity record. When the
// LeaseLossWatchdog (leaderelect.Preemptor) has already shortened
// the dead leader's Lease and Standby B acquired it, the old
// leader's observed record is still stale-self — IsLeader() returns
// true and the release Update lands ON B's lease, wiping B's
// HolderIdentity. The lease then looks free, a third replica (or
// the same old leader) re-acquires, and the fleet flaps leaders.
// client-go's tryRelease re-Gets on conflict but IsLeader() reads
// the elector's own observedRecord — never refreshed by that Get —
// so the retry loop cannot see the new holder.
//
// The guard intercepts Update: a record with empty HolderIdentity
// is the release signature (renew always carries our identity), so
// before letting it through we re-Get the lease and skip the write
// when the current holder is someone else. The residual Get→Update
// window still exists, but a lost race now surfaces as a conflict
// on the fresh resourceVersion — and the retry's guard Get sees the
// new holder and stops instead of clobbering it.
package main

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/flowcontrol"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// leaderElectionID is the Lease object name — shared by the resource
// lock, the LeaseLossWatchdog's GET, and ctrl.Options'
// LeaderElectionID so the three can never drift apart.
const leaderElectionID = "node-automation-controller.passiontech.dev"

// leaderClientConfig mirrors leaderelection.NewResourceLock's
// election-dedicated config: a copy carrying the "leader-election"
// user agent and a client timeout capped at
// max(effectiveRenewDeadline/2, 1s) so one hung request cannot eat
// the whole renew window. A non-positive deadline is the
// unset/zero case — it normalizes to the 10s default BEFORE the
// timeout math: the pre-fix `if renewDeadline > 0` guard left a
// zero deadline with an UNBOUNDED client timeout, so one hung
// apiserver request could wedge the renew loop instead of losing
// the lease and failing over. Split out so the normalization and
// the max() floor are unit-testable without building clients.
//
// The copy also carries the election traffic's OWN posture, decoupled
// from the shared manager client: a dedicated token bucket (the
// election renews once per RetryPeriod and emits the rare
// LeaderElection event — a fraction of one QPS — so the limiter is
// pure isolation, not a capacity statement; drawing from the fleet's
// 50/100 bucket would let a janitor delete burst queue-delay the
// renew call, the exact call whose latency decides leader loss) and
// protobuf negotiation (Leases/Events are core protobuf-registered
// kinds; patches set their own merge-patch content type regardless).
func leaderClientConfig(cfg *rest.Config,
	renewDeadline time.Duration) *rest.Config {

	elCfg := rest.AddUserAgent(rest.CopyConfig(cfg), "leader-election")
	if renewDeadline <= 0 {
		renewDeadline = 10 * time.Second
	}
	// max(RenewDeadline/2, 1s) bounded ABOVE by 15s: the deployment's
	// 120s renew deadline would otherwise license a 60s client
	// timeout — one hung apiserver request could then sit inside
	// the renew window long enough to matter. 15s still covers
	// legitimate slow writes while keeping the worst-case stall a
	// fraction of the smallest sane renew deadline.
	elCfg.Timeout = min(max(renewDeadline/2, time.Second), 15*time.Second)
	elCfg.ContentType = "application/vnd.kubernetes.protobuf"
	// Same accept-fallback posture as the manager/typed configs:
	// protobuf is sent AND preferred, JSON is the negotiated
	// fallback for anything without a protobuf scheme.
	elCfg.AcceptContentTypes =
		"application/vnd.kubernetes.protobuf,application/json"
	elCfg.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(
		leaderElectionClientQPS, leaderElectionClientBurst)
	return elCfg
}

// The election client's dedicated budget — sized far above the
// ~0.5 QPS the elector actually issues (one renew per RetryPeriod
// plus rare lease events) so the limiter can never throttle a renew.
const (
	leaderElectionClientQPS   = 5
	leaderElectionClientBurst = 20
)

// buildLeaderLock constructs the Lease resource lock controller-
// runtime would have built internally (same leases type, same
// identity convention, same RenewDeadline-derived client timeout),
// wrapped in releaseGuardedLock. Only called when leader election
// is on — the returned interface is ignored by ctrl.Options
// otherwise. stolen is the LeaseLossWatchdog's flag: once it
// observes a foreign holder it sets the flag and the guard refuses
// release writes unconditionally (the live-Get check stays as the
// fallback for the window before the watchdog's first pass).
// done is closed by main AFTER mgr.Start returns — the election
// broadcaster's Shutdown rides it so the sink writer is never
// drained while the manager is still shutting leader-gated work
// down (the watchdog's workCancel fires mid-drain; tying Shutdown
// to that channel would kill the event sink early).
func buildLeaderLock(cfg *rest.Config, scheme *runtime.Scheme,
	namespace string, renewDeadline time.Duration,
	stolen *atomic.Bool, done <-chan struct{}) (resourcelock.Interface, error) {
	return buildLeaderLockWithID(cfg, scheme, namespace, leaderElectionID, renewDeadline, stolen, done)
}

func buildLeaderLockWithID(cfg *rest.Config, scheme *runtime.Scheme,
	namespace, leaseID string, renewDeadline time.Duration,
	stolen *atomic.Bool, done <-chan struct{}) (resourcelock.Interface, error) {
	if leaseID == "" {
		leaseID = leaderElectionID
	}

	elCfg := leaderClientConfig(cfg, renewDeadline)
	// Isolate leader-election + event-sink HTTP/2 + TCP pool from
	// both the fleet and probe clients so fleet congestion or stale
	// pooled sockets cannot stall Lease renewals.
	tr, err := isolatedTransport(elCfg)
	if err != nil {
		return nil, fmt.Errorf("leader-election transport: %w", err)
	}
	if tr != elCfg.Transport {
		elCfg.Transport = tr
		elCfg.TLSClientConfig = rest.TLSClientConfig{}
	}
	// ONE clientset for the whole election — the resource lock's
	// core/coordination faces, the event sink and the guard's live
	// Gets all share it. The per-surface constructors this replaced
	// built three independent clients (three limiters once the
	// election config stopped inheriting the shared bucket) off the
	// identical config; deriving the typed faces from the single
	// Clientset collapses them to one transport, one limiter, one
	// construction failure mode.
	cs, err := kubernetes.NewForConfig(elCfg)
	if err != nil {
		return nil, fmt.Errorf("leader-election clientset: %w", err)
	}

	// The identity's pod-name half prefers POD_NAME (the
	// downward-API env) over os.Hostname(): spec.hostname can
	// differ from metadata.name, and the Preemptor's holderDead
	// parses the pod name back out of HolderIdentity — a hostname
	// that is not the pod name makes every holder check 404 and a
	// LIVE leader reads as pod_missing → false preemption →
	// split-brain flap.
	identityBase := envx.String("POD_NAME", "")
	if identityBase == "" {
		hostname, err := os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("leader-election identity: %w", err)
		}
		identityBase = hostname
	}
	identity := identityBase + "_" + string(uuid.NewUUID())

	// LeaderElection events on the Lease object stay live: the
	// broadcaster sink writes through the same clientset, bound per
	// event namespace (the Lease's).
	broadcaster := record.NewBroadcaster()
	broadcaster.StartRecordingToSink(leaseEventSink{cs: cs})
	// The broadcaster's writer goroutine outlives the lock otherwise —
	// Shutdown drains it when the work context cancels (manager stop /
	// leader loss), so a stopped manager never leaks the sink writer.
	go func() {
		<-done
		broadcaster.Shutdown()
	}()

	lock, err := resourcelock.New(resourcelock.LeasesResourceLock,
		namespace, leaseID,
		cs.CoreV1(), cs.CoordinationV1(),
		resourcelock.ResourceLockConfig{
			Identity:      identity,
			EventRecorder: broadcaster.NewRecorder(scheme, corev1.EventSource{Component: "leader-election"}),
		})
	if err != nil {
		return nil, fmt.Errorf("leader-election resource lock: %w", err)
	}
	return &releaseGuardedLock{Interface: lock, stolen: stolen}, nil
}

// releaseGuardedLock wraps resourcelock.Interface with the
// release-write guard described in the file header.
type releaseGuardedLock struct {
	resourcelock.Interface
	// stolen mirrors the LeaseLossWatchdog's observation — when set,
	// a foreign holder is already proven and the release write is
	// refused without paying the guard Get.
	stolen *atomic.Bool
}

// Update intercepts release-shaped records (empty HolderIdentity —
// renew writes always carry ours) and refuses to write when the
// lease's current holder is a different identity.
func (l *releaseGuardedLock) Update(ctx context.Context,
	rec resourcelock.LeaderElectionRecord) error {
	if rec.HolderIdentity == "" {
		if l.stolen != nil && l.stolen.Load() {
			return nil // watchdog proved a foreign holder — never release-write
		}
		cur, _, err := l.Interface.Get(ctx)
		switch {
		case apierrors.IsNotFound(err):
			return nil // lease already gone — nothing to release
		case err != nil:
			return err
		case cur.HolderIdentity != "" && cur.HolderIdentity != l.Interface.Identity():
			return nil // someone else leads now — do NOT clobber their record
		}
	}
	return l.Interface.Update(ctx, rec)
}

// leaseEventSink adapts a clientset to record.EventSink — events
// land in the namespace the event object itself carries (the
// Lease's), so no namespace is bound at construction. Update and
// Patch delegate to Create semantics: leader-election events are
// fire-and-forget hints, and client-go's broadcaster only Calls
// them for aggregation edge cases the LeaseLock never triggers.
// Every write carries a 5s timeout: the sink is invoked on the
// broadcaster's goroutine with no caller ctx, and an unbounded
// apiserver stall here would leak a goroutine per event — the same
// hung-request class the lease client's max(RenewDeadline/2, 1s)
// timeout exists to bound.
type leaseEventSink struct {
	cs kubernetes.Interface
}

// leaseEventSinkTimeout bounds every sink write — a var (not a
// const) so tests can shrink it instead of sleeping 5s.
var leaseEventSinkTimeout = 5 * time.Second

func (s leaseEventSink) Create(e *corev1.Event) (*corev1.Event, error) {
	ctx, cancel := context.WithTimeout(context.Background(), leaseEventSinkTimeout)
	defer cancel()
	return s.cs.CoreV1().Events(e.Namespace).Create(
		ctx, e, metav1.CreateOptions{})
}

func (s leaseEventSink) Update(e *corev1.Event) (*corev1.Event, error) {
	ctx, cancel := context.WithTimeout(context.Background(), leaseEventSinkTimeout)
	defer cancel()
	return s.cs.CoreV1().Events(e.Namespace).Update(
		ctx, e, metav1.UpdateOptions{})
}

func (s leaseEventSink) Patch(oldEvent *corev1.Event, data []byte) (*corev1.Event, error) {
	ctx, cancel := context.WithTimeout(context.Background(), leaseEventSinkTimeout)
	defer cancel()
	return s.cs.CoreV1().Events(oldEvent.Namespace).Patch(
		ctx, oldEvent.Name, types.MergePatchType, data,
		metav1.PatchOptions{})
}

// wrapShutdownLeaderLogger downgrades controller-runtime's benign post-SIGTERM
// "error received after stop sequence was engaged" ("leader election lost")
// log to Info when sigCtx is already cancelled, so rolling updates do not look
// like an unexpected leader-loss incident while real mid-run leader losses
// remain Error logs.
func wrapShutdownLeaderLogger(base logr.Logger, sigCtx context.Context) logr.Logger {
	sink := base.GetSink()
	if sink == nil || sigCtx == nil {
		return base
	}
	return logr.New(&shutdownLeaderLogSink{inner: sink, sigCtx: sigCtx})
}

type shutdownLeaderLogSink struct {
	inner  logr.LogSink
	sigCtx context.Context
}

func (s *shutdownLeaderLogSink) Init(info logr.RuntimeInfo) {
	info.CallDepth++
	s.inner.Init(info)
}

func (s *shutdownLeaderLogSink) Enabled(level int) bool {
	return s.inner.Enabled(level)
}

func (s *shutdownLeaderLogSink) Info(level int, msg string, keysAndValues ...any) {
	s.inner.Info(level, msg, keysAndValues...)
}

func (s *shutdownLeaderLogSink) Error(err error, msg string, keysAndValues ...any) {
	if err != nil &&
		msg == "error received after stop sequence was engaged" &&
		err.Error() == "leader election lost" &&
		s.sigCtx.Err() != nil {
		s.inner.Info(0, "leader election released during graceful shutdown", keysAndValues...)
		return
	}
	s.inner.Error(err, msg, keysAndValues...)
}

func (s *shutdownLeaderLogSink) WithValues(keysAndValues ...any) logr.LogSink {
	return &shutdownLeaderLogSink{inner: s.inner.WithValues(keysAndValues...), sigCtx: s.sigCtx}
}

func (s *shutdownLeaderLogSink) WithName(name string) logr.LogSink {
	return &shutdownLeaderLogSink{inner: s.inner.WithName(name), sigCtx: s.sigCtx}
}

func (s *shutdownLeaderLogSink) WithCallDepth(depth int) logr.LogSink {
	if cd, ok := s.inner.(logr.CallDepthLogSink); ok {
		return &shutdownLeaderLogSink{inner: cd.WithCallDepth(depth), sigCtx: s.sigCtx}
	}
	return s
}
