package hubsync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	coordv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/sshclient"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

// holdLease marks the lease held through the deadline — direct
// s.Cycle callers need it: Cycle re-checks leaseHeld() before every
// target, and a bare Syncer holds nothing.
func holdLease(s *Syncer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.held = true
	s.leaseExpiresAt = s.cfg.Clock.Now().Add(time.Hour)
}

// testConfig returns a Config pointed at the fixture dirs plus a
// scratch local binary, an existing SSH key path (ensureKey gate),
// fake dialer and fake clientset carrying the guard secret.
func testConfig(t *testing.T, cs *fake.Clientset, dialer *fakeDialer,
	binary []byte) Config {
	t.Helper()
	dir := t.TempDir()
	bin := path.Join(dir, "node-host-agent")
	if err := os.WriteFile(bin, binary, 0o755); err != nil {
		t.Fatal(err)
	}
	// The file only needs to exist — Enabled()/ensureKey stat it and
	// the fake dialer never parses it.
	key := path.Join(dir, "id_ed25519")
	if err := os.WriteFile(key, []byte("test-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	return Config{
		Client:         cs,
		Identity:       "pod-a",
		VarsDir:        "testdata/vars",
		NebulaCertsDir: "testdata/nebula-certs",
		SSHKeyPath:     key,
		LocalBinary:    bin,
		Dialer:         dialer,
		// Legacy fanout tests assert 1 dial per target without canary re-dial.
		CanaryMode: envx.ModeOff,
	}
}

func newClientsetWithSecret() *fake.Clientset {
	return testutil.FakeKube(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system", Name: "api-backend-guard-token",
		},
		Data: map[string][]byte{
			"token":  []byte("guard-token-value"),
			"ca.crt": []byte("guard-ca-pem"),
		},
	})
}

// TestSyncTargetFreshHost: a bare host gets the binary, all vars,
// nebula certs (interdc only), unit file and `enable --now`.
func TestSyncTargetFreshHost(t *testing.T) {
	dialer := newFakeDialer()
	s, err := New(testConfig(t, newClientsetWithSecret(), dialer,
		[]byte("fake-agent-binary-v1")), nil)
	if err != nil {
		t.Fatal(err)
	}
	tg := Target{Name: "hub-controller-01", IP: "10.0.0.25",
		SSHUser: "root", InterDC: true, Hub: true}

	if err := s.syncTarget(context.Background(), tg, nil, nil, ""); err != nil {
		t.Fatalf("syncTarget: %v", err)
	}
	c := dialer.conn(tg)

	// Binary staged + renamed into place with executable mode.
	bin, ok := c.fileContent("/usr/local/bin/node-host-agent")
	if !ok || string(bin) != "fake-agent-binary-v1" {
		t.Fatalf("remote binary missing: %v", c.files)
	}
	assertOpOrder(t, c.opsLog(),
		"write:/usr/local/bin/.node-host-agent.tmp",
		"run:chmod 0755 '/usr/local/bin/.node-host-agent.tmp'",
		"run:mv '/usr/local/bin/.node-host-agent.tmp' '/usr/local/bin/node-host-agent'")

	// Vars dir fully mirrored.
	for _, name := range []string{"defaults.yaml", "cluster.yaml", "interdc_nodes.yaml"} {
		if _, ok := c.fileContent("/etc/node-host-agent/vars/" + name); !ok {
			t.Fatalf("vars file %s not synced", name)
		}
	}
	// InterDC target gets nebula certs.
	if _, ok := c.fileContent("/etc/node-host-agent/nebula-certs/nebula-ca.crt"); !ok {
		t.Fatal("nebula certs not synced to interdc target")
	}
	// Unit installed; fresh host installs the binary → enable +
	// restart (binaryUpdated path — restart on a stopped unit starts
	// it, and `enable` covers the boot-time path enable --now would).
	if _, ok := c.fileContent("/etc/systemd/system/node-host-agent.service"); !ok {
		t.Fatal("unit not installed")
	}
	ops := strings.Join(c.opsLog(), "\n")
	assertOpOrder(t, c.opsLog(),
		"run:systemctl enable 'node-host-agent.service'",
		"run:systemctl restart 'node-host-agent.service'")
	if strings.Contains(ops, "enable --now") {
		t.Fatalf("binary install path must restart, not enable --now:\n%s", ops)
	}
}

// TestSyncTargetNonInterDC: a non-registry target (db-vm style)
// skips the nebula-certs dir entirely.
func TestSyncTargetNonInterDC(t *testing.T) {
	dialer := newFakeDialer()
	s, err := New(testConfig(t, newClientsetWithSecret(), dialer, []byte("bin")), nil)
	if err != nil {
		t.Fatal(err)
	}
	tg := Target{Name: "db-vm", IP: "10.0.0.15", SSHUser: "root", KineDB: true}
	if err := s.syncTarget(context.Background(), tg, nil, nil, ""); err != nil {
		t.Fatalf("syncTarget: %v", err)
	}
	ops := strings.Join(dialer.conn(tg).opsLog(), "\n")
	if strings.Contains(ops, "nebula-certs") {
		t.Fatalf("non-interdc target must skip certs:\n%s", ops)
	}
}

// TestSyncTargetBinaryUpToDate: matching sha256 → no upload, and the
// service only gets enable --now (no restart).
func TestSyncTargetBinaryUpToDate(t *testing.T) {
	dialer := newFakeDialer()
	local := []byte("same-binary")
	tg := Target{Name: "hub-controller-01", IP: "10.0.0.25",
		SSHUser: "root", InterDC: true}
	s, err := New(testConfig(t, newClientsetWithSecret(), dialer, local), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Pre-seed: binary + unit already converged.
	c := newFakeConn()
	c.seedFile("/usr/local/bin/node-host-agent", local)
	unitBytes, err := systemdUnit(tg, s.cfg.RemoteBinary, s.cfg.RemoteVarsDir, s.cfg.RemoteCertsDir)
	if err != nil {
		t.Fatal(err)
	}
	c.seedFile("/etc/systemd/system/node-host-agent.service", []byte(unitBytes))
	dialer.conns[tg.IP] = c

	if err := s.syncTarget(context.Background(), tg, nil, nil, ""); err != nil {
		t.Fatalf("syncTarget: %v", err)
	}
	ops := strings.Join(c.opsLog(), "\n")
	if strings.Contains(ops, "write:/usr/local/bin/") {
		t.Fatalf("up-to-date binary must not upload:\n%s", ops)
	}
	if strings.Contains(ops, "systemctl restart") || strings.Contains(ops, "daemon-reload") {
		t.Fatalf("no drift → no restart/daemon-reload:\n%s", ops)
	}
	if !strings.Contains(ops, "systemctl enable --now") {
		t.Fatalf("expected enable --now:\n%s", ops)
	}
}

// TestSyncTargetBinaryUpdatedRestarts: binary drift → upload then
// restart (not enable --now).
func TestSyncTargetBinaryUpdatedRestarts(t *testing.T) {
	dialer := newFakeDialer()
	s, err := New(testConfig(t, newClientsetWithSecret(), dialer,
		[]byte("new-binary")), nil)
	if err != nil {
		t.Fatal(err)
	}
	tg := Target{Name: "hub-controller-01", IP: "10.0.0.25",
		SSHUser: "root", InterDC: true}
	c := newFakeConn()
	c.seedFile("/usr/local/bin/node-host-agent", []byte("old-binary"))
	dialer.conns[tg.IP] = c

	if err := s.syncTarget(context.Background(), tg, nil, nil, ""); err != nil {
		t.Fatalf("syncTarget: %v", err)
	}
	ops := c.opsLog()
	assertOpOrder(t, ops,
		"run:mv '/usr/local/bin/.node-host-agent.tmp' '/usr/local/bin/node-host-agent'",
		"run:systemctl restart 'node-host-agent.service'")
	joined := strings.Join(ops, "\n")
	if strings.Contains(joined, "enable --now") {
		t.Fatalf("binary update path must restart, not enable --now:\n%s", joined)
	}
}

// TestSyncTargetAPILBCreds: APILB targets receive token 0600 +
// ca.crt 0600 atomically under /etc/api-backend-guard.
func TestSyncTargetAPILBCreds(t *testing.T) {
	dialer := newFakeDialer()
	s, err := New(testConfig(t, newClientsetWithSecret(), dialer, []byte("bin")), nil)
	if err != nil {
		t.Fatal(err)
	}
	tg := Target{Name: "api-lb-vm", IP: "10.0.0.14", SSHUser: "root", APILB: true}
	if err := s.syncTarget(context.Background(), tg,
		[]byte("guard-token-value"), []byte("guard-ca-pem"), ""); err != nil {
		t.Fatalf("syncTarget: %v", err)
	}
	c := dialer.conn(tg)
	tok, ok := c.fileContent("/etc/api-backend-guard/token")
	if !ok || string(tok) != "guard-token-value" {
		t.Fatal("token not written")
	}
	ca, ok := c.fileContent("/etc/api-backend-guard/ca.crt")
	if !ok || string(ca) != "guard-ca-pem" {
		t.Fatal("ca.crt not written")
	}
	assertOpOrder(t, c.opsLog(),
		"run:chmod 0600 '/etc/api-backend-guard/.token.tmp'",
		"run:mv '/etc/api-backend-guard/.token.tmp' '/etc/api-backend-guard/token'")
	assertOpOrder(t, c.opsLog(),
		"run:chmod 0600 '/etc/api-backend-guard/.ca.crt.tmp'",
		"run:mv '/etc/api-backend-guard/.ca.crt.tmp' '/etc/api-backend-guard/ca.crt'")

	// Non-APILB target never touches the guard dir.
	plain := Target{Name: "db-vm", IP: "10.0.0.15", SSHUser: "root"}
	if err := s.syncTarget(context.Background(), plain,
		[]byte("t"), []byte("c"), ""); err != nil {
		t.Fatalf("syncTarget plain: %v", err)
	}
	ops := strings.Join(dialer.conn(plain).opsLog(), "\n")
	if strings.Contains(ops, "api-backend-guard") {
		t.Fatalf("non-apilb target touched guard dir:\n%s", ops)
	}
}

// TestCycleEndToEnd: Cycle aggregates the fixture targets, converges
// each via the fake dialer and emits the metrics contract.
func TestCycleEndToEnd(t *testing.T) {
	dialer := newFakeDialer()
	reg := prometheus.NewRegistry()
	s, err := New(testConfig(t, newClientsetWithSecret(), dialer, []byte("bin")), reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())

	if got := len(dialer.dials()); got != 5 {
		t.Fatalf("dialed %d targets, want 5", got)
	}
	// api-lb-vm (deduped) must have gotten the guard creds.
	alb := dialer.conn(Target{IP: "10.0.0.14"})
	if _, ok := alb.fileContent("/etc/api-backend-guard/token"); !ok {
		t.Fatal("api-lb creds missing after cycle")
	}
	// Metric contract: cycles ok per target + last_success set.
	cycles := gatherVec(t, reg, "node_host_agent_hubsync_cycles_total")
	for _, name := range []string{"hub-controller-01", "lanit-hub-01",
		"lanit-hub-02", "api-lb-vm", "db-vm"} {
		if cycles[labelKey("target", name, "result", "ok")] != 1 {
			t.Fatalf("cycles_total{%s,ok} = %v", name,
				cycles[labelKey("target", name, "result", "ok")])
		}
	}
	last := gatherVec(t, reg, "node_host_agent_hubsync_last_success_seconds")
	if last[labelKey("target", "db-vm")] <= 0 {
		t.Fatal("last_success not set")
	}
}

// TestCycleTargetErrorIsolation: a dial failure marks only that
// target's metric and doesn't abort the rest.
func TestCycleTargetErrorIsolation(t *testing.T) {
	dialer := newFakeDialer()
	dialer.err = map[string]error{"10.0.0.15": exitErr{255}}
	reg := prometheus.NewRegistry()
	s, err := New(testConfig(t, newClientsetWithSecret(), dialer, []byte("bin")), reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())
	cycles := gatherVec(t, reg, "node_host_agent_hubsync_cycles_total")
	if cycles[labelKey("target", "db-vm", "result", "error")] != 1 {
		t.Fatal("db-vm error not counted")
	}
	if cycles[labelKey("target", "api-lb-vm", "result", "ok")] != 1 {
		t.Fatal("api-lb-vm should still converge")
	}
}

// TestRunLeaseGatesSync: while another pod holds a fresh lease the
// Run loop performs no SSH dials; once that lease expires a cycle
// runs. Uses real tickers at 5ms.
func TestRunLeaseGatesSync(t *testing.T) {
	now := time.Now()
	dur := int32(1) // 1s lease duration so waitDials (2s) captures monotonic takeover cleanly
	other := "pod-b"
	rt := metav1.NewMicroTime(now)
	cs := testutil.FakeKube(&coordv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "node-ops", Name: "node-host-agent-hubsync",
		},
		Spec: coordv1.LeaseSpec{
			HolderIdentity:       &other,
			LeaseDurationSeconds: &dur,
			RenewTime:            &rt,
		},
	}, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system", Name: "api-backend-guard-token",
		},
		Data: map[string][]byte{
			"token":  []byte("guard-token-value"),
			"ca.crt": []byte("guard-ca-pem"),
		},
	})
	dialer := newFakeDialer()
	cfg := testConfig(t, cs, dialer, []byte("bin"))
	cfg.RenewInterval = 10 * time.Millisecond
	cfg.WatchInterval = time.Hour // keep watcher out of this test
	cfg.SyncInterval = time.Hour
	s, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Foreign lease is fresh → no converge dials. Every renew tick
	// leaseGets the object, so the reactor's signals are the
	// renewer's observable heartbeat: 20 ticks with zero dials bound
	// the absence by tick count, not by a 300ms wall-clock glance.
	touches := leaseTouchCh(cs, "get")
	ctx := t.Context()
	go s.Run(ctx)
	for range 20 {
		select {
		case <-touches:
		case <-time.After(2 * time.Second):
			t.Fatal("renewer stopped polling the lease")
		}
	}
	if got := dialer.dials(); len(got) > 0 {
		t.Fatal("dialed while foreign lease held")
	}
	// Age the foreign lease past expiry → takeover + converge.
	rt = metav1.NewMicroTime(time.Now().Add(-time.Hour))
	l, _ := cs.CoordinationV1().Leases("node-ops").
		Get(ctx, "node-host-agent-hubsync", metav1.GetOptions{})
	l.Spec.RenewTime = &rt
	if _, err := cs.CoordinationV1().Leases("node-ops").
		Update(ctx, l, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitDials(t, dialer)
}

// panicWatcher panics on the Changed() call numbers in panicOn —
// each panic unwinds Run while the supervisor ctx stays live
// (agent.go's recover + re-invoke parity), letting the test walk one
// Syncer through several Run entries on a single ctx. sig, when set,
// mirrors every call number (buffered, non-blocking) so tests can
// WAIT for a given call instead of sleeping through one.
type panicWatcher struct {
	calls   atomic.Int32
	panicOn map[int32]bool
	sig     chan int32
}

func (w *panicWatcher) Changed() bool {
	n := w.calls.Add(1)
	if w.sig != nil {
		select {
		case w.sig <- n:
		default:
		}
	}
	if w.panicOn[n] {
		panic("watcher panic")
	}
	return false
}

// TestRunLeaseLoopSingleFlight: panic-restarts of Run must not stack
// a second lease heartbeater — agent.go re-invokes Run on the SAME
// ctx, and without leaseOnce every entry added another renewer
// double-writing the same Lease (hostconfig TestRunStartsWatcherOnce
// / controllerhygiene feederOnce parity). The SpawnFn seam counts
// spawns; an "update leases" reactor proves the single renewer kept
// heartbeating while NO Run was executing — Spawn's stop is never
// called so the 60s Lease survives the supervisor's restart backoff.
func TestRunLeaseLoopSingleFlight(t *testing.T) {
	var spawns atomic.Int32
	cs := testutil.FakeKube()
	cfg := testConfig(t, cs, newFakeDialer(), []byte("bin"))
	cfg.RenewInterval = 5 * time.Millisecond
	cfg.SyncInterval = time.Hour
	cfg.WatchInterval = 5 * time.Millisecond // tick Run can die on
	// Call 1 = entry #1's baseline seed, call 3 = entry #2's first
	// watch tick (call 2 is its seed) — entry #3 runs clean. The sig
	// channel mirrors the call numbers so the test can WAIT for
	// entry #3's progress instead of sleeping through it.
	watcher := &panicWatcher{
		panicOn: map[int32]bool{1: true, 3: true},
		sig:     make(chan int32, 64),
	}
	cfg.Watcher = watcher
	cfg.SpawnFn = func(ctx context.Context, name string,
		fn func(context.Context)) func() {
		spawns.Add(1)
		return cycle.Spawn(ctx, name, fn)
	}
	s, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// The update reactor arms BEFORE any Run entry — PrependReactor
	// is unsynchronized against concurrent fake-clientset calls, so
	// it must never race the already-running renewer.
	touches := leaseTouchCh(cs, "update")

	// Supervisor parity: agent.go recovers the panic and re-invokes
	// Run on the same ctx; done closes when Run exits.
	runEntry := func() (done chan struct{}) {
		done = make(chan struct{})
		go func() {
			defer close(done)
			defer func() { _ = recover() }()
			s.Run(ctx)
		}()
		return done
	}

	// Entry #1 dies on the baseline seed — before the spawn is even
	// reached (the spawn must not have happened "early" anywhere).
	<-runEntry()
	if got := spawns.Load(); got != 0 {
		t.Fatalf("entry #1 spawned %d heartbeaters before panicking, want 0", got)
	}

	// Entry #2 seeds clean, spawns the renewer, then unwinds on its
	// first watch tick.
	<-runEntry()
	if got := spawns.Load(); got != 1 {
		t.Fatalf("entry #2 spawned %d heartbeaters, want 1", got)
	}

	// The backoff window: NO Run is executing, yet the renewer bound
	// to ctx keeps heartbeating — the lease-continuity half of the
	// fix (a defer-stop() would lapse the Lease right here). Drain
	// the signals buffered while entries ran, so the next signal
	// provably comes from the window itself.
	for drained := false; !drained; {
		select {
		case <-touches:
		default:
			drained = true
		}
	}
	select {
	case <-touches:
	case <-time.After(2 * time.Second):
		t.Fatal("renewer died with Run — the Lease would lapse mid-backoff")
	}

	// Entry #3 — the restart proper: Run blocks in its select again
	// but the once must suppress a second renewer. Run's seed (call
	// #4) precedes the leaseOnce CAS, and its first watch tick (call
	// #5) follows it — so once call #5 lands, a wrongly-stacked
	// renewer would already be counted. No wall-clock absence probe.
	done := runEntry()
	awaitCall(t, watcher.sig, 5)
	if got := spawns.Load(); got != 1 {
		t.Fatalf("three Run entries spawned %d heartbeaters, want 1", got)
	}
	cancel()
	<-done
}

// --- helpers ---

// leaseTouchCh wires a reactor on cs that signals every Lease API
// call of the given verb ("get"/"update"/"create") — the fake
// clientset's observable heartbeat. Tests bound absence windows by
// tick COUNT (the renewer touches the Lease once per RenewInterval)
// instead of wall time.
func leaseTouchCh(cs *fake.Clientset, verb string) <-chan struct{} {
	ch := make(chan struct{}, 64)
	cs.PrependReactor(verb, "leases",
		func(k8stesting.Action) (bool, runtime.Object, error) {
			select {
			case ch <- struct{}{}:
			default:
			}
			return false, nil, nil // fall through to the default tracker
		})
	return ch
}

// awaitCall drains the watcher's mirrored call channel until a call
// numbered ≥ want lands — earlier calls are still queued in the
// buffer, so they are consumed on the way.
func awaitCall(t *testing.T, calls <-chan int32, want int32) {
	t.Helper()
	for {
		select {
		case n := <-calls:
			if n >= want {
				return
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("watcher call #%d never happened", want)
		}
	}
}

// assertOpOrder checks each want appears in ops in order.
func assertOpOrder(t *testing.T, ops []string, want ...string) {
	t.Helper()
	idx := 0
	for _, op := range ops {
		if idx < len(want) && op == want[idx] {
			idx++
		}
	}
	if idx < len(want) {
		t.Fatalf("op order mismatch — found %d/%d in order:\nwant %v\ngot\n%s",
			idx, len(want), want, strings.Join(ops, "\n"))
	}
}

func labelKey(kvs ...string) string {
	var parts []string
	for i := 0; i+1 < len(kvs); i += 2 {
		parts = append(parts, kvs[i]+"="+kvs[i+1])
	}
	slices.Sort(parts)
	return strings.Join(parts, ",")
}

// gatherVec flattens a metric family into "k=v,k=v" → value.
func gatherVec(t *testing.T, reg *prometheus.Registry, name string) map[string]float64 {
	t.Helper()
	fams, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range fams {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			var parts []string
			for _, l := range m.GetLabel() {
				parts = append(parts, l.GetName()+"="+l.GetValue())
			}
			slices.Sort(parts) // dto labels arrive name-sorted; keep the key canonical
			key := strings.Join(parts, ",")
			switch {
			case m.Counter != nil:
				out[key] = m.GetCounter().GetValue()
			case m.Gauge != nil:
				out[key] = m.GetGauge().GetValue()
			}
		}
	}
	return out
}

// TestSyncTargetNonRootSudo: a non-root resolved SSH user (registry
// ssh_user / site map — ansible become:true parity) wraps every
// remote op in `sudo -n`, gated by a fail-fast probe; a root target
// stays unwrapped.
func TestSyncTargetNonRootSudo(t *testing.T) {
	dialer := newFakeDialer()
	s, err := New(testConfig(t, newClientsetWithSecret(), dialer, []byte("bin")), nil)
	if err != nil {
		t.Fatal(err)
	}
	tg := Target{Name: "lanit-hub-01", IP: "10.1.0.7",
		SSHUser: "ubuntu", InterDC: true}
	if err := s.syncTarget(context.Background(), tg, nil, nil, ""); err != nil {
		t.Fatalf("syncTarget: %v", err)
	}
	c := dialer.conn(tg)
	ops := c.opsLog()
	if len(ops) == 0 || ops[0] != "run:sudo -n true" {
		t.Fatalf("first op must be the sudo -n probe:\n%s", strings.Join(ops, "\n"))
	}
	for _, op := range ops {
		if strings.HasPrefix(op, "run:") && !strings.HasPrefix(op, "run:sudo -n ") {
			t.Fatalf("non-root run op without sudo -n:\n%s", strings.Join(ops, "\n"))
		}
	}
	// Converge actually completed under sudo (binary landed).
	if _, ok := c.fileContent("/usr/local/bin/node-host-agent"); !ok {
		t.Fatal("non-root converge did not install the binary")
	}

	// Root target keeps raw commands.
	root := Target{Name: "db-vm", IP: "10.0.0.15", SSHUser: "root"}
	if err := s.syncTarget(context.Background(), root, nil, nil, ""); err != nil {
		t.Fatalf("syncTarget root: %v", err)
	}
	for _, op := range dialer.conn(root).opsLog() {
		if strings.Contains(op, "sudo") {
			t.Fatalf("root target op unexpectedly sudo'd: %s", op)
		}
	}
}

// TestSyncTargetSudoUnavailable: when `sudo -n` fails remotely the
// probe surfaces a clear error naming the user — not a cryptic
// mkdir/write failure.
func TestSyncTargetSudoUnavailable(t *testing.T) {
	dialer := newFakeDialer()
	s, err := New(testConfig(t, newClientsetWithSecret(), dialer, []byte("bin")), nil)
	if err != nil {
		t.Fatal(err)
	}
	tg := Target{Name: "lanit-hub-02", IP: "10.1.0.8", SSHUser: "converge"}
	c := newFakeConn()
	c.sudo = true
	c.runHook = func(cmd string) (string, error) {
		if cmd == "sudo -n true" {
			return "sudo: a password is required", exitErr{1}
		}
		return "", nil
	}
	dialer.conns[tg.IP] = c

	err = s.syncTarget(context.Background(), tg, nil, nil, "")
	if err == nil {
		t.Fatal("syncTarget succeeded without passwordless sudo")
	}
	if !strings.Contains(err.Error(), "converge") ||
		!strings.Contains(err.Error(), "sudo -n") {
		t.Fatalf("error must name the user and sudo -n: %v", err)
	}
	// The probe aborted the converge — no writes happened.
	for _, op := range c.opsLog() {
		if strings.HasPrefix(op, "write:") {
			t.Fatalf("write attempted after failed sudo probe:\n%s",
				strings.Join(c.opsLog(), "\n"))
		}
	}
}

// TestCycleSecretFailureScopesAPILB: a failed guard-secret fetch
// marks only api-lb targets secret_error — interdc/infra targets
// still converge (the fetch is the ONLY thing they share).
func TestCycleSecretFailureScopesAPILB(t *testing.T) {
	dialer := newFakeDialer()
	reg := prometheus.NewRegistry()
	// Clientset WITHOUT the api-backend-guard-token secret.
	s, err := New(testConfig(t, testutil.FakeKube(), dialer,
		[]byte("bin")), reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())

	cycles := gatherVec(t, reg, "node_host_agent_hubsync_cycles_total")
	if cycles[labelKey("target", "api-lb-vm", "result", "secret_error")] != 1 {
		t.Fatalf("api-lb-vm secret_error = %v",
			cycles[labelKey("target", "api-lb-vm", "result", "secret_error")])
	}
	for _, name := range []string{"hub-controller-01", "lanit-hub-01",
		"lanit-hub-02", "db-vm"} {
		if cycles[labelKey("target", name, "result", "ok")] != 1 {
			t.Fatalf("%s must still converge: %v", name, cycles)
		}
	}
	// api-lb-vm is skipped before the SSH dial.
	for _, ip := range dialer.dials() {
		if ip == "10.0.0.14" {
			t.Fatal("api-lb-vm dialed despite missing guard secret")
		}
	}
}

// TestCycleTargetUpGauge: target_up is 1 on a successful converge and
// 0 on failure or a missing guard secret (2.6 — HubsyncTargetDown
// alert source).
func TestCycleTargetUpGauge(t *testing.T) {
	dialer := newFakeDialer()
	dialer.err = map[string]error{"10.0.0.15": exitErr{255}}
	reg := prometheus.NewRegistry()
	s, err := New(testConfig(t, newClientsetWithSecret(), dialer, []byte("bin")), reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())

	up := gatherVec(t, reg, "node_host_agent_hubsync_target_up")
	if up[labelKey("target", "db-vm")] != 0 {
		t.Fatalf("target_up{db-vm} = %v want 0 (dial failed)", up[labelKey("target", "db-vm")])
	}
	for _, name := range []string{"hub-controller-01", "lanit-hub-01",
		"lanit-hub-02", "api-lb-vm"} {
		if up[labelKey("target", name)] != 1 {
			t.Fatalf("target_up{%s} = %v want 1", name, up[labelKey("target", name)])
		}
	}

	// Missing guard secret → the api-lb target reads 0 while the
	// converged targets stay 1.
	dialer2 := newFakeDialer()
	reg2 := prometheus.NewRegistry()
	s2, err := New(testConfig(t, testutil.FakeKube(), dialer2, []byte("bin")), reg2)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s2)
	s2.Cycle(context.Background())
	up2 := gatherVec(t, reg2, "node_host_agent_hubsync_target_up")
	if up2[labelKey("target", "api-lb-vm")] != 0 {
		t.Fatalf("target_up{api-lb-vm} = %v want 0 (secret missing)",
			up2[labelKey("target", "api-lb-vm")])
	}
	if up2[labelKey("target", "db-vm")] != 1 {
		t.Fatalf("target_up{db-vm} = %v want 1", up2[labelKey("target", "db-vm")])
	}
}

// TestCycleParseErrorClearsTargetUp: a loadTargets parse failure
// must drive every last-known target_up series to 0 — a stale 1
// would report "up" forever while nothing converges.
func TestCycleParseErrorClearsTargetUp(t *testing.T) {
	// Copy the fixture vars into a scratch dir so the parse can be
	// broken between cycles.
	vars := t.TempDir()
	for _, name := range []string{"defaults.yaml", "cluster.yaml", "interdc_nodes.yaml"} {
		b, err := os.ReadFile(path.Join("testdata/vars", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path.Join(vars, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dialer := newFakeDialer()
	reg := prometheus.NewRegistry()
	cfg := testConfig(t, newClientsetWithSecret(), dialer, []byte("bin"))
	cfg.VarsDir = vars
	s, err := New(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())
	up := gatherVec(t, reg, "node_host_agent_hubsync_target_up")
	for _, name := range []string{"hub-controller-01", "lanit-hub-01",
		"lanit-hub-02", "api-lb-vm", "db-vm"} {
		if up[labelKey("target", name)] != 1 {
			t.Fatalf("target_up{%s} = %v want 1 before the parse break", name,
				up[labelKey("target", name)])
		}
	}

	// Break the parse — Load fails on a missing interdc_nodes.yaml —
	// then re-cycle: no dials, every known target reads down.
	if err := os.Remove(path.Join(vars, "interdc_nodes.yaml")); err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())
	if got := len(dialer.dials()); got != 5 {
		t.Fatalf("dialed during parse-error cycle: %d dials", got-5)
	}
	cycles := gatherVec(t, reg, "node_host_agent_hubsync_cycles_total")
	if cycles[labelKey("target", "all", "result", "parse_error")] != 1 {
		t.Fatalf("cycles{all,parse_error} = %v want 1",
			cycles[labelKey("target", "all", "result", "parse_error")])
	}
	up = gatherVec(t, reg, "node_host_agent_hubsync_target_up")
	for _, name := range []string{"hub-controller-01", "lanit-hub-01",
		"lanit-hub-02", "api-lb-vm", "db-vm"} {
		if up[labelKey("target", name)] != 0 {
			t.Fatalf("target_up{%s} = %v stayed stale after parse error", name,
				up[labelKey("target", name)])
		}
	}
}

// TestNebulaCertsFilter: the certs mirror carries only cert/key
// material — the pod's certs and vars dirs are the same projected
// volume, so cluster.yaml/defaults.yaml must not be duplicated into
// the remote nebula-certs dir.
func TestNebulaCertsFilter(t *testing.T) {
	certs := t.TempDir()
	for name, data := range map[string]string{
		"nebula-ca.crt":  "ca",
		"nebula-hub.crt": "host-cert",
		"host.pub":       "pub",
		"host.key":       "key",
		"cluster.yaml":   "pollution",
		"defaults.yaml":  "pollution",
	} {
		if err := os.WriteFile(path.Join(certs, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dialer := newFakeDialer()
	cfg := testConfig(t, newClientsetWithSecret(), dialer, []byte("bin"))
	cfg.NebulaCertsDir = certs
	s, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	tg := Target{Name: "hub-controller-01", IP: "10.0.0.25",
		SSHUser: "root", InterDC: true}
	if err := s.syncTarget(context.Background(), tg, nil, nil, ""); err != nil {
		t.Fatalf("syncTarget: %v", err)
	}
	c := dialer.conn(tg)
	for _, want := range []string{"nebula-ca.crt", "nebula-hub.crt", "host.pub", "host.key"} {
		if _, ok := c.fileContent("/etc/node-host-agent/nebula-certs/" + want); !ok {
			t.Fatalf("cert artifact %s not synced", want)
		}
	}
	for _, unwanted := range []string{"cluster.yaml", "defaults.yaml"} {
		if _, ok := c.fileContent("/etc/node-host-agent/nebula-certs/" + unwanted); ok {
			t.Fatalf("%s must not land in nebula-certs", unwanted)
		}
	}
}

// TestRunWaitsForKey: with the converge key absent (secret not yet
// synced — the DS mounts it optional:true) the loop performs no
// dials; once the key materializes the next renew tick converges.
func TestRunWaitsForKey(t *testing.T) {
	dialer := newFakeDialer()
	cfg := testConfig(t, newClientsetWithSecret(), dialer, []byte("bin"))
	cfg.SSHKeyPath = path.Join(t.TempDir(), "key") // absent
	cfg.RenewInterval = 10 * time.Millisecond
	cfg.WatchInterval = time.Hour // keep watcher out of this test
	cfg.SyncInterval = time.Hour
	s, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Key absent → no converge dials. Nothing in the loop touches
	// the Lease while ensureKey gates (no per-tick signal exists),
	// so the absence window stays wall-bounded — but waiting on the
	// fake dialer's notification channel fails fast instead of
	// polling blind: a wrong dial surfaces the instant it happens.
	ctx := t.Context()
	go s.Run(ctx)
	select {
	case ip := <-dialer.dialCh:
		t.Fatalf("dialed %s while converge key absent", ip)
	case <-time.After(200 * time.Millisecond):
	}
	// The secret lands — next renew tick must pick it up.
	if err := os.WriteFile(cfg.SSHKeyPath, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitDials(t, dialer)
}

// TestSplitUserHostPort: proxyjump "user@host:port" keeps its port —
// same spec as cli.go's splitJump, via the shared sshclient.SplitUserHost.
func TestSplitUserHostPort(t *testing.T) {
	user, host, port := sshclient.SplitUserHost("admin@10.0.0.1:2222")
	if user != "admin" || host != "10.0.0.1" || port != "2222" {
		t.Fatalf("SplitUserHost(admin@10.0.0.1:2222)=%q,%q,%q", user, host, port)
	}
	user, host, port = sshclient.SplitUserHost("10.0.0.1")
	if user != "root" || host != "10.0.0.1" || port != "" {
		t.Fatalf("SplitUserHost(10.0.0.1)=%q,%q,%q", user, host, port)
	}
	user, host, port = sshclient.SplitUserHost("ops@bastion")
	if user != "ops" || host != "bastion" || port != "" {
		t.Fatalf("SplitUserHost(ops@bastion)=%q,%q,%q", user, host, port)
	}
}

// TestSystemdUnitContent: the rendered unit carries the standalone
// ExecStart and the env wiring the DaemonSet env block provides
// in-cluster.
func TestSystemdUnitContent(t *testing.T) {
	u, err := systemdUnit(Target{Name: "db-vm"},
		"/usr/local/bin/node-host-agent",
		"/etc/node-host-agent/vars", "/etc/node-host-agent/nebula-certs")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`ExecStart="/usr/local/bin/node-host-agent" --standalone --node-name="db-vm" --health-probe-bind-address=127.0.0.1:9117`,
		`Environment="NODE_HOST_AGENT_HOST_ROOT=/"`,
		`Environment="NODE_HOST_AGENT_HOSTCONFIG_VARS_DIR=/etc/node-host-agent/vars"`,
		`Environment="NODE_HOST_AGENT_NEBULA_CERTS_DIR=/etc/node-host-agent/nebula-certs"`,
		"Type=simple",
		"Restart=always",
		"RestartSec=5s",
		"WatchdogSec=120s",
		"MemoryMax=512M",
		`Environment="GOMEMLIMIT=400MiB"`,
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(u, want) {
			t.Fatalf("unit missing %q:\n%s", want, u)
		}
	}
}

func TestSystemdUnitRejectsNewlines(t *testing.T) {
	for _, tc := range []struct {
		name string
		tg   Target
		bin  string
		vars string
		cert string
	}{
		{"name-lf", Target{Name: "db\nExecStart=/bin/sh"}, "/bin/a", "/v", "/c"},
		{"name-cr", Target{Name: "db\rfoo"}, "/bin/a", "/v", "/c"},
		{"bin-lf", Target{Name: "db"}, "/bin/a\nExecStartPost=/bin/sh", "/v", "/c"},
		{"vars-cr", Target{Name: "db"}, "/bin/a", "/v\r\nEnvironment=X=1", "/c"},
		{"certs-lf", Target{Name: "db"}, "/bin/a", "/v", "/c\nUser=nobody"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := systemdUnit(tc.tg, tc.bin, tc.vars, tc.cert); err == nil {
				t.Fatalf("expected error for control characters in %s", tc.name)
			}
		})
	}
}

// TestCycleUnresolvedTargetMarkedDown: an inventory entry that
// resolves to an empty ip is not dialable — but it must not
// silently disappear either: target_up reads 0, the cycle counts
// as unresolved and the series survives the stale-target prune
// (evidence). Removing the entry from vars entirely prunes for
// real.
func TestCycleUnresolvedTargetMarkedDown(t *testing.T) {
	vars := t.TempDir()
	for name, data := range map[string]string{
		"interdc_nodes.yaml": "node-x:\n  agent: false\n  name: nx\n  ip: \"10.0.0.99\"\n  site: s\n",
		"cluster.yaml": "node_exporter_extra_hosts:\n" +
			"  - { name: real-vm, ip: \"10.0.0.15\" }\n" +
			"  - { name: ghost-vm }\n",
		"defaults.yaml": "interdc_ssh_default_user: root\n",
	} {
		if err := os.WriteFile(path.Join(vars, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dialer := newFakeDialer()
	reg := prometheus.NewRegistry()
	cfg := testConfig(t, newClientsetWithSecret(), dialer, []byte("bin"))
	cfg.VarsDir = vars
	s, err := New(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())

	up := gatherVec(t, reg, "node_host_agent_hubsync_target_up")
	if v, ok := up[labelKey("target", "ghost-vm")]; !ok || v != 0 {
		t.Fatalf("target_up{ghost-vm}=%v present=%v — empty-ip target must read 0", v, ok)
	}
	cycles := gatherVec(t, reg, "node_host_agent_hubsync_cycles_total")
	if cycles[labelKey("target", "ghost-vm", "result", "unresolved")] != 1 {
		t.Fatalf("ghost-vm unresolved cycle not counted: %v", cycles)
	}
	for _, ip := range dialer.dials() {
		if ip == "" {
			t.Fatal("dialed an empty ip")
		}
	}

	// Second cycle — still unresolved → series kept (prune skip).
	holdLease(s)
	s.Cycle(context.Background())
	up = gatherVec(t, reg, "node_host_agent_hubsync_target_up")
	if _, ok := up[labelKey("target", "ghost-vm")]; !ok {
		t.Fatal("ghost-vm series pruned while still in inventory")
	}

	// Removing the entry entirely prunes for real on the next cycle.
	if err := os.WriteFile(path.Join(vars, "cluster.yaml"),
		[]byte("node_exporter_extra_hosts:\n  - { name: real-vm, ip: \"10.0.0.15\" }\n"),
		0o644); err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())
	up = gatherVec(t, reg, "node_host_agent_hubsync_target_up")
	if _, ok := up[labelKey("target", "ghost-vm")]; ok {
		t.Fatal("ghost-vm series survived removal from inventory")
	}
}

// TestSyncDirEmptyKeepsetRefusesPrune: a mirror dir that enumerates
// EMPTY must not rm the remote copy — an empty kept-set means the
// source is broken (empty ConfigMap / failed mount), not that the
// target should be wiped.
func TestSyncDirEmptyKeepsetRefusesPrune(t *testing.T) {
	s, err := New(testConfig(t, newClientsetWithSecret(), newFakeDialer(),
		[]byte("bin")), nil)
	if err != nil {
		t.Fatal(err)
	}
	c := newFakeConn()
	c.seedFile("/etc/node-host-agent/vars/cluster.yaml", []byte("x"))

	err = s.syncDir(context.Background(), c, t.TempDir(),
		"/etc/node-host-agent/vars", "0644", nil)
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("empty kept-set must refuse, got %v", err)
	}
	// The refusal happens before any remote enumeration/deletion.
	for _, op := range c.opsLog() {
		if strings.Contains(op, "ls -1p") || strings.Contains(op, "rm -f") {
			t.Fatalf("prune touched remote on empty kept-set:\n%s",
				strings.Join(c.opsLog(), "\n"))
		}
	}
	if _, ok := c.fileContent("/etc/node-host-agent/vars/cluster.yaml"); !ok {
		t.Fatal("remote file wiped on empty kept-set")
	}
}

// TestPruneRemoteDirStaleTmp: mirror pruning removes orphaned
// `.<name>.tmp` staging leftovers ONLY past the 15m in-flight
// window — the fake's find reports staleTmp members, so the orphan
// is marked old while the kept-name tmp stays young. Foreign
// dotfiles and subdirs are never touched.
func TestPruneRemoteDirStaleTmp(t *testing.T) {
	s, err := New(testConfig(t, newClientsetWithSecret(), newFakeDialer(),
		[]byte("bin")), nil)
	if err != nil {
		t.Fatal(err)
	}
	c := newFakeConn()
	c.seedFile("/d/kept.yaml", []byte("x"))
	c.seedFile("/d/stale.yaml", []byte("x"))
	c.seedFile("/d/.orphan.yaml.tmp", []byte("x"))
	c.staleTmp["/d/.orphan.yaml.tmp"] = true     // >15m — orphaned
	c.seedFile("/d/.kept.yaml.tmp", []byte("x")) // young — in-flight
	c.seedFile("/d/.foreign", []byte("x"))
	c.seedDir("/d/subdir")

	if err := s.pruneRemoteDir(context.Background(), c, "/d",
		[]string{"kept.yaml"}); err != nil {
		t.Fatalf("pruneRemoteDir: %v", err)
	}
	ops := strings.Join(c.opsLog(), "\n")
	for _, gone := range []string{"/d/stale.yaml", "/d/.orphan.yaml.tmp"} {
		if !strings.Contains(ops, "rm -f '"+gone+"'") {
			t.Fatalf("%s not pruned:\n%s", gone, ops)
		}
	}
	for _, kept := range []string{"/d/kept.yaml", "/d/.kept.yaml.tmp",
		"/d/.foreign", "/d/subdir"} {
		if strings.Contains(ops, "rm -f '"+kept+"'") {
			t.Fatalf("%s must not be pruned:\n%s", kept, ops)
		}
	}
}

// TestRemoteSHA256Directory: a DIRECTORY at remotePath must error —
// sha256sum exits 1 for a dir exactly like a missing file, and the
// follow-up `mv tmp dir` would silently nest the staging file.
func TestRemoteSHA256Directory(t *testing.T) {
	c := newFakeConn()
	c.seedDir("/etc/node-host-agent/vars")
	if _, err := remoteSHA256(context.Background(), c,
		"/etc/node-host-agent/vars"); err == nil ||
		!strings.Contains(err.Error(), "directory") {
		t.Fatalf("remoteSHA256 on a dir = %v, want is-a-directory error", err)
	}
	// Plain file hashes; absent path still reads as drift.
	c.seedFile("/etc/f", []byte("data"))
	if got, err := remoteSHA256(context.Background(), c, "/etc/f"); err != nil || got == "" {
		t.Fatalf("file sha=%q err=%v", got, err)
	}
	if got, err := remoteSHA256(context.Background(), c, "/etc/missing"); err != nil || got != "" {
		t.Fatalf("missing path=%q err=%v, want absent", got, err)
	}
}

// TestRemoteSHA256AllBatch: ONE sha256sum session over all paths —
// absent files map to "" (drift), a DIRECTORY surfaces as an error
// naming the path, and a mixed batch still yields the siblings'
// hashes. Count the hash sessions to pin the batching itself.
func TestRemoteSHA256AllBatch(t *testing.T) {
	c := newFakeConn()
	c.seedFile("/a/bin", []byte("bin-data"))
	c.seedFile("/etc/f", []byte("f-data"))
	sums, err := remoteSHA256All(context.Background(), c,
		[]string{"/a/bin", "/etc/missing", "/etc/f"})
	if err != nil {
		t.Fatalf("remoteSHA256All: %v", err)
	}
	if got := sums["/a/bin"]; got == "" {
		t.Fatalf("/a/bin sum=%q, want hashed", got)
	}
	if got := sums["/etc/f"]; got == "" {
		t.Fatalf("/etc/f sum=%q, want hashed", got)
	}
	if got, ok := sums["/etc/missing"]; ok && got != "" {
		t.Fatalf("/etc/missing = %q, want absent", got)
	}
	hashRuns := 0
	for _, op := range c.opsLog() {
		if strings.HasPrefix(op, "run:sha256sum ") &&
			!strings.Contains(op, "test -d") {
			hashRuns++
		}
	}
	if hashRuns != 1 {
		t.Fatalf("%d sha256sum sessions, want 1 batched session:\n%v",
			hashRuns, c.opsLog())
	}

	// A directory in the batch hard-errors naming the path.
	c.seedDir("/etc/dir")
	if _, err := remoteSHA256All(context.Background(), c,
		[]string{"/a/bin", "/etc/dir"}); err == nil ||
		!strings.Contains(err.Error(), "/etc/dir is a directory") {
		t.Fatalf("dir in batch err=%v, want is-a-directory error", err)
	}
}

// TestRemoteSHA256AllTransportFailure: a session/transport failure is
// the DISTINCT error path — it propagates and yields no hashes, never
// silently-empty drift. The runHook simulates a dead transport with a
// plain error (not an ExitError, so it can't be mistaken for
// sha256sum's per-file exit 1), and a non-1 exit (127: missing tool)
// must propagate too — treating either as "absent" would re-upload
// on every cycle.
func TestRemoteSHA256AllTransportFailure(t *testing.T) {
	c := newFakeConn()
	c.seedFile("/a/bin", []byte("bin-data"))
	c.runHook = func(string) (string, error) {
		return "", errors.New("boom:transport")
	}
	sums, err := remoteSHA256All(context.Background(), c, []string{"/a/bin"})
	if err == nil || !strings.Contains(err.Error(), "boom:transport") {
		t.Fatalf("err=%v, want transport error propagated", err)
	}
	if sums != nil {
		t.Fatalf("sums=%v, want nil on transport failure", sums)
	}

	// Exit 127 (sha256sum missing / exec denied) is NOT the
	// absent-file status — same propagation, not drift.
	c2 := newFakeConn()
	c2.runHook = func(string) (string, error) {
		return "bash: sha256sum: command not found", exitErr{127}
	}
	if _, err := remoteSHA256All(context.Background(), c2,
		[]string{"/a/bin"}); err == nil ||
		!strings.Contains(err.Error(), "exit status 127") {
		t.Fatalf("err=%v, want exit-127 propagated", err)
	}
}

// TestSHA256sumChunks: the quoted-path command tail never exceeds
// sha256sumCmdChunk per invocation — an over-budget batch splits into
// several sha256sum sessions (still far fewer than one per file) and
// every path is hashed exactly once; a single oversized path gets its
// own chunk rather than being dropped.
func TestSHA256sumChunks(t *testing.T) {
	var paths []string
	for i := range 40 {
		paths = append(paths, fmt.Sprintf("/d/file-%03d-%s", i, strings.Repeat("x", 1000)))
	}
	chunks := sha256sumChunks(paths)
	if len(chunks) < 2 {
		t.Fatalf("%d chunks, want the ~40KiB batch split", len(chunks))
	}
	seen := map[string]int{}
	for i, ch := range chunks {
		if len(ch) > sha256sumCmdChunk {
			t.Fatalf("chunk %d is %d bytes, budget %d", i, len(ch), sha256sumCmdChunk)
		}
		for q := range strings.SplitSeq(ch, " ") {
			seen[unshq(q)]++
		}
	}
	if len(seen) != len(paths) {
		t.Fatalf("%d unique paths across chunks, want %d", len(seen), len(paths))
	}
	for p, n := range seen {
		if n != 1 {
			t.Fatalf("path %s hashed %d times, want exactly 1", p, n)
		}
	}

	// The batch API runs one session per chunk — and no more.
	c := newFakeConn()
	for _, p := range paths {
		c.seedFile(p, []byte("x"))
	}
	sums, err := remoteSHA256All(context.Background(), c, paths)
	if err != nil {
		t.Fatalf("remoteSHA256All: %v", err)
	}
	if len(sums) != len(paths) {
		t.Fatalf("%d sums, want %d", len(sums), len(paths))
	}
	hashRuns := 0
	for _, op := range c.opsLog() {
		if strings.HasPrefix(op, "run:sha256sum ") {
			hashRuns++
		}
	}
	if hashRuns != len(chunks) {
		t.Fatalf("%d sha256sum sessions, want %d (one per chunk):\n%v",
			hashRuns, len(chunks), c.opsLog())
	}

	// One oversized path is never dropped — its own chunk.
	big := "/d/" + strings.Repeat("b", sha256sumCmdChunk)
	got := sha256sumChunks([]string{big})
	if len(got) != 1 || got[0] != fsx.ShellQuote(big) {
		t.Fatalf("oversized path chunks=%q, want the single quoted path", got)
	}
}

// TestPutAtomicKeyMaterialChmodEarly: secret material must never
// sit world-readable on the target — the staging tmp is pre-created
// at 0600 via `install -m 600 /dev/null` BEFORE the upload (`cat >`
// under the remote umask would otherwise leave a 0644 window), then
// ONE chmod to the final mode and the mv.
func TestPutAtomicKeyMaterialChmodEarly(t *testing.T) {
	c := newFakeConn()
	if err := putAtomic(context.Background(), c, "/etc/x/host.key",
		strings.NewReader("key-material"), "0644"); err != nil {
		t.Fatalf("putAtomic: %v", err)
	}
	assertOpOrder(t, c.opsLog(),
		"run:install -m 600 /dev/null '/etc/x/.host.key.tmp'",
		"write:/etc/x/.host.key.tmp",
		"run:chmod 0644 '/etc/x/.host.key.tmp'",
		"run:mv '/etc/x/.host.key.tmp' '/etc/x/host.key'")
	// Exactly one chmod — the 0600-then-final-mode double chmod is
	// collapsed.
	var chmods int
	for _, o := range c.opsLog() {
		if strings.Contains(o, "chmod") {
			chmods++
		}
	}
	if chmods != 1 {
		t.Fatalf("chmod ops = %d want 1: %v", chmods, c.opsLog())
	}

	// A non-secret file gets no install pre-create.
	c2 := newFakeConn()
	if err := putAtomic(context.Background(), c2, "/etc/x/plain.yaml",
		strings.NewReader("y"), "0644"); err != nil {
		t.Fatalf("putAtomic: %v", err)
	}
	assertOpOrder(t, c2.opsLog(),
		"write:/etc/x/.plain.yaml.tmp",
		"run:chmod 0644 '/etc/x/.plain.yaml.tmp'",
		"run:mv '/etc/x/.plain.yaml.tmp' '/etc/x/plain.yaml'")
	if strings.Contains(strings.Join(c2.opsLog(), "\n"), "install") {
		t.Fatalf("non-secret upload ran install: %v", c2.opsLog())
	}
}

func TestLocalBinarySumCacheHitAndInvalidation(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "node-host-agent")
	if err := os.WriteFile(bin, []byte("binary-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	s, err := New(testConfig(t, newClientsetWithSecret(), newFakeDialer(), []byte("binary-v1")), nil)
	if err != nil {
		t.Fatal(err)
	}
	sum1, err := s.localBinarySum(bin)
	if err != nil {
		t.Fatalf("first localBinarySum: %v", err)
	}
	// Poison s.binSum artificially to prove the second call hits the FileStatKey cache
	// instead of re-reading/re-hashing from disk.
	s.binMu.Lock()
	s.binSum = "cached-sentinel"
	s.binMu.Unlock()
	sumCached, err := s.localBinarySum(bin)
	if err != nil || sumCached != "cached-sentinel" {
		t.Fatalf("expected FileStatKey cache hit returning sentinel, got (%q, %v)", sumCached, err)
	}

	// Atomic replacement changes inode/size -> invalidates cache and computes real v2 hash.
	tmp := filepath.Join(dir, ".node-host-agent.tmp")
	if err := os.WriteFile(tmp, []byte("binary-v2-longer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, bin); err != nil {
		t.Fatal(err)
	}
	sum2, err := s.localBinarySum(bin)
	if err != nil {
		t.Fatalf("second localBinarySum: %v", err)
	}
	if sum2 == "cached-sentinel" || sum2 == sum1 {
		t.Fatalf("expected fresh v2 hash after atomic replace, got %q", sum2)
	}

	// Missing file clears cache and returns error.
	if err := os.Remove(bin); err != nil {
		t.Fatal(err)
	}
	if _, err := s.localBinarySum(bin); err == nil {
		t.Fatal("expected error for missing binary")
	}
	s.binMu.Lock()
	cachedAfterErr := s.binSum
	s.binMu.Unlock()
	if cachedAfterErr != "" {
		t.Fatalf("cache not cleared on read error: %q", cachedAfterErr)
	}
}

type batchedFakeConn struct {
	*fakeConn
	sessions      int
	readOnlyProbe int
	prepareCalls  int
	probeCalls    int
	staleProcess  bool
}

func (b *batchedFakeConn) Run(ctx context.Context, cmd string) (string, error) {
	b.sessions++
	if strings.HasPrefix(cmd, "sha256sum ") || (b.sudo && strings.HasPrefix(cmd, "sudo -n sha256sum ")) {
		b.readOnlyProbe++
	}
	return b.fakeConn.Run(ctx, cmd)
}

func (b *batchedFakeConn) PrepareHost(_ context.Context, dirs []remoteDir) error {
	b.sessions++
	b.prepareCalls++
	for _, d := range dirs {
		b.seedDir(d.path)
	}
	return nil
}

func (b *batchedFakeConn) PutAtomic(ctx context.Context, remotePath string, r io.Reader, _ string) error {
	b.sessions++
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	b.seedFile(remotePath, data)
	return nil
}

func (b *batchedFakeConn) ProbeDirs(_ context.Context, lsDirs, orphanDirs []string) (ls, orphans map[string][]string, err error) {
	b.sessions++
	b.readOnlyProbe++
	b.probeCalls++
	ls = make(map[string][]string, len(lsDirs))
	orphans = make(map[string][]string, len(orphanDirs))
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, d := range lsDirs {
		for fpath := range b.files {
			if path.Dir(fpath) == d {
				ls[d] = append(ls[d], path.Base(fpath))
			}
		}
		slices.Sort(ls[d])
	}
	for _, d := range orphanDirs {
		for fpath := range b.files {
			if path.Dir(fpath) == d && b.staleTmp[fpath] {
				orphans[d] = append(orphans[d], path.Base(fpath))
			}
		}
	}
	return ls, orphans, nil
}

func (b *batchedFakeConn) ProbeHost(ctx context.Context, lsDirs, orphanDirs []string, _, _, _ string) (ls, orphans map[string][]string, stale bool, err error) {
	ls, orphans, err = b.ProbeDirs(ctx, lsDirs, orphanDirs)
	return ls, orphans, b.staleProcess, err
}

type batchedDialer struct{ conn Conn }

func (d batchedDialer) Dial(context.Context, Target) (Conn, error) { return d.conn, nil }

// TestSyncTargetSteadyStateBatching verifies E17: steady-state syncTarget on a
// full-role (InterDC + APILB) target opens <= 4 SSH sessions total and <= 2
// read-only probe sessions.
func TestSyncTargetSteadyStateBatching(t *testing.T) {
	bc := &batchedFakeConn{fakeConn: newFakeConn()}
	bc.sudo = true
	cfg := testConfig(t, newClientsetWithSecret(), newFakeDialer(), []byte("bin-v1"))
	cfg.Dialer = batchedDialer{conn: bc}
	cfg.NebulaCertsDir = t.TempDir()
	// Ensure cert file exists in NebulaCertsDir for InterDC mirror.
	if err := os.WriteFile(filepath.Join(cfg.NebulaCertsDir, "nebula-ca.crt"), []byte("ca"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	target := Target{Name: "hub-api-1", IP: "10.0.0.10", SSHUser: "ubuntu", InterDC: true, APILB: true}
	if err := s.syncTarget(context.Background(), target, []byte("guard-token-value"), []byte("guard-ca-pem"), ""); err != nil {
		t.Fatalf("seed syncTarget: %v", err)
	}
	bc.sessions = 0
	bc.readOnlyProbe = 0
	bc.prepareCalls = 0
	bc.probeCalls = 0
	if err := s.syncTarget(context.Background(), target, []byte("guard-token-value"), []byte("guard-ca-pem"), ""); err != nil {
		t.Fatalf("steady-state syncTarget: %v", err)
	}
	if bc.sessions > 4 {
		t.Fatalf("steady-state sessions = %d, want <= 4", bc.sessions)
	}
	if bc.readOnlyProbe > 2 {
		t.Fatalf("steady-state read-only probe sessions = %d, want <= 2", bc.readOnlyProbe)
	}
	if bc.prepareCalls != 1 || bc.probeCalls != 1 {
		t.Fatalf("prepareCalls=%d probeCalls=%d want 1,1", bc.prepareCalls, bc.probeCalls)
	}
}

// TestSyncTargetStaleRunningProcessRestarts verifies partial-upgrade
// recovery: when remote binary + unit sha256 already match local
// (remoteSum == localSum && !unitChanged), an active service still
// running an unlinked binary (" (deleted)") or started before the
// remote binary/unit mtime still triggers `systemctl restart`.
func TestSyncTargetStaleRunningProcessRestarts(t *testing.T) {
	local := []byte("same-binary")
	tg := Target{Name: "hub-controller-01", IP: "10.0.0.25",
		SSHUser: "root", InterDC: true}

	cases := []struct {
		name        string
		probeOut    string
		wantRestart bool
	}{
		{
			name:        "deleted_exe_triggers_restart",
			probeOut:    "state=active\npid=1234\nexe=/usr/local/bin/node-host-agent (deleted)\nstart=1000\nbin_mtime=1000\nunit_mtime=1000\n",
			wantRestart: true,
		},
		{
			name:        "bin_mtime_newer_than_start_triggers_restart",
			probeOut:    "state=active\npid=1234\nexe=/usr/local/bin/node-host-agent\nstart=1000\nbin_mtime=1050\nunit_mtime=900\n",
			wantRestart: true,
		},
		{
			name:        "unit_mtime_newer_than_start_triggers_restart",
			probeOut:    "state=active\npid=1234\nexe=/usr/local/bin/node-host-agent\nstart=1000\nbin_mtime=900\nunit_mtime=1050\n",
			wantRestart: true,
		},
		{
			name:        "fresh_running_process_uses_enable_now",
			probeOut:    "state=active\npid=1234\nexe=/usr/local/bin/node-host-agent\nstart=1100\nbin_mtime=1000\nunit_mtime=1000\n",
			wantRestart: false,
		},
		{
			name:        "inactive_service_uses_enable_now",
			probeOut:    "state=inactive\npid=0\nexe=/usr/local/bin/node-host-agent (deleted)\nstart=0\nbin_mtime=1050\nunit_mtime=1050\n",
			wantRestart: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dialer := newFakeDialer()
			s, err := New(testConfig(t, newClientsetWithSecret(), dialer, local), nil)
			if err != nil {
				t.Fatal(err)
			}
			c := newFakeConn()
			c.seedFile("/usr/local/bin/node-host-agent", local)
			unitBytes, err := systemdUnit(tg, s.cfg.RemoteBinary, s.cfg.RemoteVarsDir, s.cfg.RemoteCertsDir)
			if err != nil {
				t.Fatal(err)
			}
			c.seedFile("/etc/systemd/system/node-host-agent.service", []byte(unitBytes))
			c.runHook = func(cmd string) (string, error) {
				if strings.Contains(cmd, "ExecMainStartTimestamp") {
					return tc.probeOut, nil
				}
				c.runHook = nil // shouldn't recurse, but fakeConn calls runHook before switch
				return "", nil
			}
			// Use failConn passOn so normal fakeConn emulation runs for sha256sum/ls/mv.
			fc := &failConn{
				fakeConn: c,
				passOn:   map[string]string{"ExecMainStartTimestamp": tc.probeOut},
			}
			c.runHook = nil
			s.dialer = fnDialer{fn: func(Target) (Conn, error) { return fc, nil }}

			if err := s.syncTarget(context.Background(), tg, nil, nil, ""); err != nil {
				t.Fatalf("syncTarget: %v", err)
			}
			ops := strings.Join(fc.opsLog(), "\n")
			if tc.wantRestart {
				if !strings.Contains(ops, "systemctl restart 'node-host-agent.service'") {
					t.Fatalf("expected systemctl restart, got:\n%s", ops)
				}
				if strings.Contains(ops, "enable --now") {
					t.Fatalf("expected enable + restart, not enable --now:\n%s", ops)
				}
			} else {
				if strings.Contains(ops, "systemctl restart") {
					t.Fatalf("unexpected systemctl restart:\n%s", ops)
				}
				if !strings.Contains(ops, "systemctl enable --now 'node-host-agent.service'") {
					t.Fatalf("expected enable --now:\n%s", ops)
				}
			}
		})
	}
}

func TestStaleProcessProbeIgnoresFutureMtimeAndCooldown(t *testing.T) {
	// Future mtimes (> remote now) caused by clock skew must NOT trigger stale restart.
	if parseStaleProcessProbe("state=active\npid=1234\nexe=/usr/local/bin/node-host-agent\nstart=1000\nnow=1100\nbin_mtime=9999\nunit_mtime=1000\n") {
		t.Fatal("future bin_mtime (> now) triggered staleRunning")
	}
	if parseStaleProcessProbe("state=active\npid=1234\nexe=/usr/local/bin/node-host-agent\nstart=1000\nnow=1100\nbin_mtime=1000\nunit_mtime=9999\n") {
		t.Fatal("future unit_mtime (> now) triggered staleRunning")
	}
	// Normal newer mtime (<= now) still triggers stale.
	if !parseStaleProcessProbe("state=active\npid=1234\nexe=/usr/local/bin/node-host-agent\nstart=1000\nnow=1100\nbin_mtime=1050\nunit_mtime=1000\n") {
		t.Fatal("valid newer bin_mtime (<= now) did not trigger staleRunning")
	}

	// Per-target cooldown prevents repeated systemctl restart loops across cycles.
	local := []byte("same-binary")
	tg := Target{Name: "hub-controller-01", IP: "10.0.0.25", SSHUser: "root", InterDC: true}
	now := time.Unix(1700000000, 0)
	cfg := testConfig(t, newClientsetWithSecret(), newFakeDialer(), local)
	s, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.Clock.Set(func() time.Time { return now })
	c := newFakeConn()
	c.seedFile("/usr/local/bin/node-host-agent", local)
	unitBytes, err := systemdUnit(tg, s.cfg.RemoteBinary, s.cfg.RemoteVarsDir, s.cfg.RemoteCertsDir)
	if err != nil {
		t.Fatal(err)
	}
	c.seedFile("/etc/systemd/system/node-host-agent.service", []byte(unitBytes))
	fc := &failConn{
		fakeConn: c,
		passOn: map[string]string{
			"ExecMainStartTimestamp": "state=active\npid=1234\nexe=/usr/local/bin/node-host-agent\nstart=1000\nnow=1100\nbin_mtime=1050\nunit_mtime=1000\n",
		},
	}
	s.dialer = fnDialer{fn: func(Target) (Conn, error) { return fc, nil }}

	if err := s.syncTarget(context.Background(), tg, nil, nil, ""); err != nil {
		t.Fatalf("cycle 1: %v", err)
	}
	// Cycle 2 within cooldown: must NOT call systemctl restart again.
	now = now.Add(10 * time.Minute)
	c.mu.Lock()
	c.ops = nil
	c.mu.Unlock()
	if err := s.syncTarget(context.Background(), tg, nil, nil, ""); err != nil {
		t.Fatalf("cycle 2: %v", err)
	}
	ops := strings.Join(fc.opsLog(), "\n")
	if strings.Contains(ops, "systemctl restart") {
		t.Fatalf("systemctl restart looped inside cooldown:\n%s", ops)
	}
}

func TestBatchRmStaleAndOrphanEntries(t *testing.T) {
	s, err := New(testConfig(t, newClientsetWithSecret(), newFakeDialer(), []byte("bin")), nil)
	if err != nil {
		t.Fatal(err)
	}
	c := newFakeConn()
	c.seedFile("/d/keep.yaml", []byte("k"))
	c.seedFile("/d/stale1.yaml", []byte("1"))
	c.seedFile("/d/stale2.yaml", []byte("2"))
	c.seedFile("/d/.orphan1.tmp", []byte("o1"))
	c.seedFile("/d/.orphan2.tmp", []byte("o2"))
	c.staleTmp["/d/.orphan1.tmp"] = true
	c.staleTmp["/d/.orphan2.tmp"] = true

	if err := s.pruneRemoteDir(context.Background(), c, "/d", []string{"keep.yaml"}); err != nil {
		t.Fatalf("pruneRemoteDir: %v", err)
	}
	rmCalls := 0
	for _, op := range c.opsLog() {
		if strings.HasPrefix(op, "run:rm -f ") {
			rmCalls++
		}
	}
	// 1 batched rm for stale files + 1 batched rm for orphan tmps = 2 total, not 4.
	if rmCalls != 2 {
		t.Fatalf("rmCalls=%d want 2 batched calls, ops=%v", rmCalls, c.opsLog())
	}
	for _, gone := range []string{"/d/stale1.yaml", "/d/stale2.yaml", "/d/.orphan1.tmp", "/d/.orphan2.tmp"} {
		if _, ok := c.fileContent(gone); ok {
			t.Fatalf("%s was not removed", gone)
		}
	}
}
