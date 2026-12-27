// Package wdepstest holds the shared workerhygiene test fixture —
// the tempdir host trees, canned probe answers and controllable
// clock that used to be the parent package's private env/fixture.
// It is a NON-test package on purpose: the domain check packages'
// external test files (package X_test beside the check) import it.
//
// It deliberately does NOT import workerhygiene — the parent's own
// test package imports THIS package, so importing back would cycle.
// Fixture therefore builds the wdeps.Config + environment and
// Bind()s a caller-built *wdeps.Deps; each consuming test package
// wraps it with its own env{H *workerhygiene.Hygiene} (one-line
// fixture() helper) — see workerhygiene_test.go for the shape.
//
// The proc/task/pod builders live in builders.go; the free helpers
// in helpers.go.
package wdepstest

import (
	"context"
	"crypto/x509"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/systemd"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	nhatestutil "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil/hostfixture"
)

// KillRecord is the shared stubbed-signal record — see
// internal/testutil/hostfixture (was the unexported killRecord in
// workerhygiene_test.go).
type KillRecord = hostfixture.KillRecord

// Fixture is the shared test environment: tempdir host trees + a
// stubbed kill function + a controllable clock. Tests run rootless —
// "live" processes are just entries in Live plus a stat file under
// ProcDir, systemd is a fake argv recorder, and HTTP/unix/journal
// probes are canned. Cfg is a workerhygiene-ready Config; the
// consumer builds the Hygiene (workerhygiene.New(f.Cfg, reg)) and
// calls Bind(h.Deps) so every seam answers from this fixture.
type Fixture struct {
	Cfg wdeps.Config
	CS  *fake.Clientset

	// Host-tree paths under the per-test tempdir.
	StateDir      string // WatchdogStateDir — state-* latches + last-* budgets
	ProcDir       string // ProcRoot — fake /proc
	CtrDir        string // CtrTaskRoot — containerd task dirs
	SbDir         string // SandboxCtlRoot
	ResolvConf    string // HostResolvConf
	UnitFile      string // K0sWorkerUnitFile — the worker gate
	KubepodsDir   string // PodsDir
	IngestDir     string // Ctr.IngestDir
	SysNet        string // SysClassNet
	CiliumRt      string // Cilium.RuntimeConfig
	JDir          string // Journal.Dirs[0]
	KubeletPKIDir string // Kubelet.PKIDir

	Live   map[int]bool // pids KillFn(0) reports alive
	Kills  []KillRecord
	Now    time.Time  // Cfg.Seams.Host.Clock reads this — advance to age budgets
	SDCmds [][]string // systemd fake argv log
	// SDHook, when set, runs inside sdRun before the reply lookup —
	// tests advance the fake clock here to simulate a slow host call
	// (e.g. a D-Bus round trip taking seconds).
	SDHook  func(joined string)
	SDReply nhatestutil.RuleMatcher[string] // argv-substring → canned stdout

	// LinkDels records every interface name LinkDelFn was asked to
	// delete (the calico orphan-veth GC); LinkDelErrs injects a
	// per-name failure — nil map entry means the delete succeeds.
	LinkDels    []string
	LinkDelErrs map[string]error

	// Calico netlink seams for wireguard.cali peer telemetry & main-table routes.
	CalicoWGPeers       []netlinkx.WGPeer
	CalicoWGErr         error
	CalicoMainRoutes    []netlinkx.MainRoute
	CalicoMainRoutesErr error

	Probes             map[string]error  // url → error (nil = healthy)
	Status             map[string]int    // url → canned HTTP status for probeHTTPStatus
	Bearer             map[string]string // url → bearer token the probe carried
	SockErrs           map[string]error  // unix socket path → dial error
	DiskUsed           float64           // /var/lib/k0s fill ratio for statfsFn
	BodyOK             map[string]bool   // :10248 healthz body=="ok" canned answers
	UnixBody           []byte
	UnixErr            error
	EndpointsBody      []byte           // canned GET /v1/endpoint body when non-nil
	EndpointsErr       error            // canned GET /v1/endpoint error when non-nil
	DeletedEndpoints   []string         // paths passed to Cilium.UnixDelete
	EndpointDeleteErrs map[string]error // path → error for Cilium.UnixDelete

	Journal     string // k0sworker journal snapshot body
	JournalErr  error
	JournalExec func(ctx context.Context, args ...string) (string, error)

	MountStatErrs map[string]error
	HostExec      func(ctx context.Context, budget time.Duration, name string, args ...string) (string, error)

	DNSTCP bool // cilium-lrp :53 TCP probe canned answer
	// SvcBackends is the canned cilium-lrp BPF service map —
	// "<ns>/<name>" → backend count, rendered into the /v1/service
	// wire shape by the UnixGet stub (SvcErr wins: an unreadable
	// map probe).
	SvcBackends   map[string]int
	SvcBackendIPs map[string][]string
	SvcErr        error
	MetricsBody   string // kubelet /metrics canned body (PLEG)
	MetricsErr    error  // kubelet /metrics canned error

	TLSPeerCert     *x509.Certificate
	TLSPeerCertErr  error
	TLSPeerCerts    map[string]*x509.Certificate
	TLSPeerCertErrs map[string]error

	FQDNCacheBody []byte
	FQDNCacheErr  error
	HTTPBodies    map[string][]byte
	HTTPErrs      map[string]error

	mu sync.Mutex // guards SDCmds (feeder goroutine + Cycle both record)
}

// sdRun is the systemd fake: records argv, answers is-active/show for
// k0sworker (active, settled >180s), errors on anything unconfigured.
func (f *Fixture) sdRun(_ context.Context, argv []string) (string, error) {
	f.mu.Lock()
	f.SDCmds = append(f.SDCmds, argv)
	f.mu.Unlock()
	joined := strings.Join(argv, " ")
	if f.SDHook != nil {
		f.SDHook(joined)
	}
	f.mu.Lock()
	reply, ok := f.SDReply.Lookup(joined)
	f.mu.Unlock()
	if ok {
		return reply, nil
	}
	return "", syscall.ENOENT
}

// LinkDelRan reports whether LinkDelFn was asked to delete name.
func (f *Fixture) LinkDelRan(name string) bool {
	for _, n := range f.LinkDels {
		if n == name {
			return true
		}
	}
	return false
}

// SDRan reports whether any recorded systemd argv contains sub.
func (f *Fixture) SDRan(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.SDCmds {
		if strings.Contains(strings.Join(c, " "), sub) {
			return true
		}
	}
	return false
}

// New builds the fixture environment: tempdir host trees, a
// k0sworker unit with --node-ip (the worker gate plus the
// konnectivity expected IP — tests that need the gate OFF remove
// UnitFile), a fake clientset seeded with objs, and Cfg carrying the
// wired systemd fake. The caller then builds the Hygiene and Binds
// it — see the package doc.
func New(t *testing.T, objs ...runtime.Object) *Fixture {
	t.Helper()
	root := t.TempDir()
	f := &Fixture{
		Live:            map[int]bool{},
		Now:             time.Now(),
		Probes:          map[string]error{},
		Status:          map[string]int{},
		Bearer:          map[string]string{},
		SockErrs:        map[string]error{},
		BodyOK:          map[string]bool{},
		TLSPeerCerts:    map[string]*x509.Certificate{},
		TLSPeerCertErrs: map[string]error{},
		HTTPBodies:      map[string][]byte{},
		HTTPErrs:        map[string]error{},
		MountStatErrs:   map[string]error{},
	}
	f.StateDir = filepath.Join(root, "watchdog")
	f.ProcDir = filepath.Join(root, "proc")
	f.CtrDir = filepath.Join(root, "ctrtask")
	f.SbDir = filepath.Join(root, "sbctl")
	f.ResolvConf = filepath.Join(root, "resolv.conf")
	f.UnitFile = filepath.Join(root, "k0sworker.service")
	f.KubepodsDir = filepath.Join(root, "kubeletpods")
	f.IngestDir = filepath.Join(root, "ingest")
	f.SysNet = filepath.Join(root, "sysnet")
	f.CiliumRt = filepath.Join(root, "agent-runtime-config.json")
	f.JDir = filepath.Join(root, "journal")
	f.KubeletPKIDir = filepath.Join(root, "kubeletpki")
	for _, d := range []string{f.StateDir, f.ProcDir, f.CtrDir, f.SbDir,
		f.KubepodsDir, f.IngestDir, f.SysNet, f.JDir, f.KubeletPKIDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	WriteFile(t, f.UnitFile, "[Service]\nExecStart=/usr/bin/k0s worker --node-ip=10.1.2.3\n")

	f.CS = nhatestutil.FakeKube(objs...)
	// Host up 2h — the uptime file feeds BOTH the Cycle G1 uptime
	// gate (procfs.UptimeSeconds) and systemd.ActiveAge's monotonic
	// compare, so one file is one host clock.
	// ActiveEnterTimestampMonotonic is µs since boot: uptimeµs - 1h →
	// a 1h-old (settled) unit.
	WriteFile(t, filepath.Join(f.ProcDir, "uptime"), "7200.5 0\n")
	// RunCmd AND RunCmdCombined share the same fake — the journald
	// probes (Journal/journalAnyFn via ExecCombined) must observe the
	// canned replies too, and a nil combined seam would exec REAL
	// journalctl on the test host.
	sd := systemd.New(systemd.Config{HostRoot: "/", RunCmd: f.sdRun,
		RunCmdCombined: f.sdRun},
		systemd.WithProcUptimeFile(filepath.Join(f.ProcDir, "uptime")))
	hx := hostexec.New(hostexec.Config{HostRoot: "/", RunCmd: f.sdRun,
		RunCmdCombined: f.sdRun})
	// k0sworker is active and settled — the restart checks need both.
	f.SDReply.Set("systemctl is-active k0sworker.service", "active\n")
	f.SDReply.Set("ActiveEnterTimestampMonotonic --value k0sworker.service",
		fmt.Sprintf("%d\n", 7200500000-int64(time.Hour/time.Microsecond)))
	// systemd-oomd is inactive by default so existing tests skip cleanly
	// without stubbing journalctl -o json.
	f.SDReply.Set("systemctl is-active systemd-oomd.service", "inactive\n")
	// Empty containerd lease list by default so fail-closed CycleLeases
	// consumers stay hermetic unless a test stubs leases or an error.
	f.SDReply.Set("k0s ctr -n k8s.io leases ls", "")
	f.Cfg = wdeps.Config{
		NodeName:          "node-a",
		Interval:          time.Hour,
		WatchdogStateDir:  f.StateDir,
		WatchdogLogFile:   filepath.Join(root, "watchdog.log"),
		ProcRoot:          f.ProcDir,
		CtrTaskRoot:       f.CtrDir,
		SandboxCtlRoot:    f.SbDir,
		K0sWorkerUnitFile: f.UnitFile,
		// Promoted wiring paths get the same tempdir treatment —
		// CtrSocket/NebulaIface keep their package defaults.
		K0sDataDir:         filepath.Join(root, "k0sdata"),
		PodsDir:            f.KubepodsDir,
		SysClassNet:        f.SysNet,
		HostResolvConf:     f.ResolvConf,
		Client:             f.CS,
		Systemd:            sd,
		HostExec:           hx,
		ConsecNeeded:       2,
		MinRestartInterval: 30 * time.Minute,
		Kubelet: wdeps.KubeletConfig{
			WatchMinAge: 15 * time.Minute,
			PKIDir:      f.KubeletPKIDir,
		},
		Teardown: wdeps.TeardownConfig{
			StuckDeleteAge: 20 * time.Minute,
			StuckWedgeAge:  30 * time.Minute,
			MaxForceDelete: 5,
		},
		// Base knobs: paths under the fixture root, never the real
		// /sys or /var/lib/k0s.
		Ctr: wdeps.CtrConfig{
			IngestDir:        f.IngestDir,
			MaxTaskClean:     5,
			MaxShimKill:      10,
			SysRBDDevicesDir: filepath.Join(root, "sys", "bus", "rbd", "devices"),
		},
		Cilium: wdeps.CiliumConfig{
			RuntimeConfig:   f.CiliumRt,
			IPAMReapEnabled: true,
		},
		Pressure: wdeps.PressureConfig{
			ZombieStormThreshold: 500,
		},
		Disk: wdeps.DiskConfig{
			HostRunDir: filepath.Join(root, "run"),
		},
		// Cgroup-v2 root under the fixture — pod memory.current
		// fixtures plant here; the real /sys/fs/cgroup is never
		// touched by a unit test.
		Runtime: wdeps.RuntimeConfig{
			CgroupRoot: filepath.Join(root, "cgroup"),
		},
		Journal: wdeps.JournalConfig{
			Dirs: []string{f.JDir},
		},
		Wave3: wdeps.Wave3Config{
			UDPStaleDestroyEnabled: true,
			LoopGCEnabled:          true,
			HostDevDir:             filepath.Join(root, "dev"),
			SysBlockDir:            filepath.Join(root, "sys", "block"),
		},
	}
	return f
}

// Bind stubs every test seam on the caller-built Deps: signals never
// touch real processes, probes are canned, the journal snapshot is a
// string. Call it after workerhygiene.New — the seams live on
// d.Cfg, which the checks read through the same *Deps.
func (f *Fixture) Bind(d *wdeps.Deps) {
	d.Cfg.Seams.Host.KillFn = func(pid int, sig syscall.Signal) error {
		if sig == 0 {
			if f.Live[pid] {
				return nil
			}
			return syscall.ESRCH
		}
		f.Kills = append(f.Kills, KillRecord{PID: pid, Sig: sig})
		return nil
	}
	// The calico orphan-veth delete rides the netlink seam now —
	// record names, answer from LinkDelErrs (absent = success).
	d.Cfg.Seams.Host.LinkDelFn = func(name string) error {
		f.LinkDels = append(f.LinkDels, name)
		return f.LinkDelErrs[name]
	}
	d.Cfg.Seams.Host.DumpConnectedUDPFn = func(int) ([]netlinkx.ConnectedUDPSocket, error) {
		return nil, nil
	}
	// No bound UDP ports by default — tests that exercise the server
	// reply-socket guard stub this explicitly.
	d.Cfg.Seams.Host.UDPBoundPortsFn = func(int) (map[uint16]bool, error) {
		return map[uint16]bool{}, nil
	}
	d.Cfg.Seams.Host.DestroyUDPSocketFn = func(int, uint8, [48]byte) (bool, error) {
		return true, nil
	}
	d.Cfg.Seams.Host.DetachLoopFn = func(context.Context, string) error {
		return nil
	}
	d.Cfg.Seams.Host.TCPTablesFn = func(int) (netlinkx.TCPCensus, error) {
		return netlinkx.TCPCensus{}, nil
	}
	d.Cfg.Seams.Host.CalicoWGPeersFn = func(int, string) ([]netlinkx.WGPeer, error) {
		return f.CalicoWGPeers, f.CalicoWGErr
	}
	d.Cfg.Seams.Host.CalicoMainRoutesFn = func(int) ([]netlinkx.MainRoute, error) {
		return f.CalicoMainRoutes, f.CalicoMainRoutesErr
	}
	d.Cfg.Seams.Host.Clock.Set(func() time.Time { return f.Now })
	// Zombie-peer seams: the netlink seam stays nil unless a test injects it
	// (so existing WGDump/WGAllowedIPsOn test stubs continue to exercise
	// their fallback paths), and the wg dump exec is canned as an error.
	d.Cfg.Seams.Cilium.WGPeersFn = nil
	d.Cfg.Seams.Cilium.WGDump = func(_ context.Context, _ *hostexec.Runner) (string, error) {
		return "", errors.New("wdepstest: wg dump not stubbed")
	}
	d.Cfg.Seams.Cilium.MonotonicNow = func() time.Time { return f.Now }
	d.Cfg.ProbeGap = 0             // tests run real-time — no 2s sleep between probes
	d.Cfg.Kubelet.WdReprobeGap = 0 // same: no 3s sleep between Gate-0 re-probes
	d.Cfg.Seams.Probe.ProbeHTTP = func(_ context.Context, url string, _ time.Duration) error {
		return f.Probes[url]
	}
	// Feeder seam: BodyOK[url] answers "does :10248 return body 'ok'".
	// Unset entry → false (unhealthy) — gate tests want fails anyway.
	d.Cfg.Seams.Probe.ProbeBodyOK = func(_ context.Context, url string, _ time.Duration) bool {
		return f.BodyOK[url]
	}
	// The agent socket stub is path-aware: /v1/service is rendered
	// from SvcBackends so the cilium-lrp desync check's canned map
	// goes through the real ParseCiliumServiceBackends wire shape;
	// every other path answers the flat UnixBody/UnixErr.
	d.Cfg.Seams.Cilium.UnixGet = func(_ context.Context, _, path string) ([]byte, error) {
		if path == "/v1/service" {
			return f.serviceBody()
		}
		if path == "/v1/endpoint" && (f.EndpointsBody != nil || f.EndpointsErr != nil) {
			return f.EndpointsBody, f.EndpointsErr
		}
		if path == "/v1/fqdn/cache" && (f.FQDNCacheBody != nil || f.FQDNCacheErr != nil) {
			return f.FQDNCacheBody, f.FQDNCacheErr
		}
		return f.UnixBody, f.UnixErr
	}
	d.Cfg.Seams.Cilium.UnixDelete = func(_ context.Context, _, path string) error {
		f.DeletedEndpoints = append(f.DeletedEndpoints, path)
		if f.EndpointDeleteErrs != nil {
			return f.EndpointDeleteErrs[path]
		}
		return nil
	}
	d.Cfg.Seams.Host.JournalFn = func(_ context.Context) (string, error) {
		return f.Journal, f.JournalErr
	}
	d.Cfg.Seams.Host.JournalExecFn = func(ctx context.Context, args ...string) (string, error) {
		if f.JournalExec != nil {
			return f.JournalExec(ctx, args...)
		}
		if d.Cfg.HostExec == nil {
			return "", errors.New("wdepstest: no hostexec runner wired")
		}
		return d.Cfg.HostExec.Exec(ctx, hostexec.NSAll, "journalctl", args...)
	}
	d.Cfg.Seams.Host.HostExecFn = func(ctx context.Context, budget time.Duration, name string, args ...string) (string, error) {
		if f.HostExec != nil {
			return f.HostExec(ctx, budget, name, args...)
		}
		if name == "stat" {
			if len(args) > 0 {
				mp := args[len(args)-1]
				return "", f.MountStatErrs[mp]
			}
			return "", nil
		}
		if d.Cfg.HostExec == nil {
			return "", errors.New("wdepstest: no hostexec runner wired")
		}
		return d.Cfg.HostExec.ExecCombinedBounded(ctx, hostexec.NSAll, budget, name, args...)
	}
	// Base seams: status-code probes default 200 (healthy) unless
	// Probes[url] errors or Status[url] overrides; the unix socket
	// probe answers from SockErrs (nil = connects); statfs reports
	// f.DiskUsed of 100 blocks.
	d.Cfg.Seams.Probe.ProbeHTTPStatus = func(_ context.Context, url, bearer string, _ time.Duration) (int, error) {
		f.Bearer[url] = bearer
		if err := f.Probes[url]; err != nil {
			return 0, err
		}
		if s, ok := f.Status[url]; ok {
			return s, nil
		}
		return 200, nil
	}
	d.Cfg.Seams.Probe.ProbeUnixSock = func(_ context.Context, socket string, _ time.Duration) error {
		return f.SockErrs[socket]
	}
	d.Cfg.Seams.Probe.SnapshotterProbeFn = func(_ context.Context, socket, _ string, _ time.Duration) error {
		return f.SockErrs[socket]
	}
	// Newer probe seams — canned defaults keep tests hermetic (the
	// production defaults would dial/exec on the test host).
	d.Cfg.Seams.Probe.DNSProbeTCP = func(context.Context, string, string, time.Duration) bool {
		return f.DNSTCP
	}
	d.Cfg.Seams.Probe.KubeletMetricsFn = func(_ context.Context, _, _ string, _ time.Duration) (string, error) {
		return f.MetricsBody, f.MetricsErr
	}
	// Clear the default streaming CiliumMetricsFn so tests stubbing
	// HTTPBodies/HTTPErrs route through HTTPGetBody unless they opt in.
	d.Cfg.Seams.Probe.CiliumMetricsFn = nil
	d.Cfg.Seams.Probe.HTTPGetBody = func(_ context.Context, url string, _ time.Duration) ([]byte, error) {
		if err := f.HTTPErrs[url]; err != nil {
			return nil, err
		}
		if body, ok := f.HTTPBodies[url]; ok {
			return body, nil
		}
		return nil, errors.New("wdepstest: HTTPGetBody not stubbed")
	}
	d.Cfg.Seams.Probe.TLSPeerCertFn = func(_ context.Context, addr string) (*x509.Certificate, error) {
		if err := f.TLSPeerCertErrs[addr]; err != nil {
			return nil, err
		}
		if cert, ok := f.TLSPeerCerts[addr]; ok {
			return cert, nil
		}
		if f.TLSPeerCertErr != nil {
			return nil, f.TLSPeerCertErr
		}
		if f.TLSPeerCert != nil {
			return f.TLSPeerCert, nil
		}
		return nil, errors.New("wdepstest: tls peer cert not stubbed")
	}
	d.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 100
		st.Bavail = uint64(100 - int(f.DiskUsed*100))
		return nil
	}
	// The single Ctr exec seam — record the argv like the systemd
	// fake does (SDRan substring assertions keep working on the
	// joined command line) and succeed quietly. For gRPC-only content
	// operations (Content.Abort, Content.ListStatuses, synchronous GC),
	// record synthetic gRPC markers into SDCmds so tests inspect them
	// without invoking nonexistent `ctr` CLI subcommands.
	d.Cfg.Seams.Ctr.Exec = func(_ context.Context, argv ...string) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.SDCmds = append(f.SDCmds, append([]string(nil), argv...))
		return nil
	}
	d.Cfg.Seams.Ctr.RmIngestFn = func(_ context.Context, ref string) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.SDCmds = append(f.SDCmds, []string{"ctr-grpc", "content.Abort", ref})
		return nil
	}
	d.Cfg.Seams.Ctr.ListActiveIngestsFn = func(context.Context) (map[string]bool, error) {
		return map[string]bool{}, nil
	}
	d.Cfg.Seams.Ctr.PruneContentFn = func(context.Context) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.SDCmds = append(f.SDCmds, []string{"ctr-grpc", "leases.Delete(sync)"})
		return nil
	}
}

// serviceBody renders f.SvcBackends ("<ns>/<name>" → backend count)
// in the GET /v1/service wire shape ParseCiliumServiceBackends
// consumes — the canned body the UnixGet stub serves for that one
// path. f.SvcErr wins when set: an unreadable-map probe.
func (f *Fixture) serviceBody() ([]byte, error) {
	if f.SvcErr != nil {
		return nil, f.SvcErr
	}
	type backendAddr struct {
		IP string `json:"ip,omitempty"`
	}
	type svcEntry struct {
		Spec struct {
			Name             string        `json:"name"`
			Namespace        string        `json:"namespace"`
			BackendAddresses []backendAddr `json:"backend-addresses"`
		} `json:"spec"`
	}
	list := []svcEntry{}
	for key, n := range f.SvcBackends {
		if _, hasExplicitIPs := f.SvcBackendIPs[key]; hasExplicitIPs {
			continue
		}
		ns, name, _ := strings.Cut(key, "/")
		var e svcEntry
		e.Spec.Name, e.Spec.Namespace = name, ns
		e.Spec.BackendAddresses = make([]backendAddr, n)
		list = append(list, e)
	}
	for key, ips := range f.SvcBackendIPs {
		ns, name, _ := strings.Cut(key, "/")
		var e svcEntry
		e.Spec.Name, e.Spec.Namespace = name, ns
		e.Spec.BackendAddresses = make([]backendAddr, 0, len(ips))
		for _, ip := range ips {
			e.Spec.BackendAddresses = append(e.Spec.BackendAddresses, backendAddr{IP: ip})
		}
		list = append(list, e)
	}
	return json.Marshal(list)
}

// LogLines returns the watchdog log so far (empty when unwritten).
// It takes the Config rather than a Hygiene — wdepstest never
// imports workerhygiene.
func (f *Fixture) LogLines(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(f.Cfg.WatchdogLogFile)
	if err != nil {
		return ""
	}
	return string(data)
}
