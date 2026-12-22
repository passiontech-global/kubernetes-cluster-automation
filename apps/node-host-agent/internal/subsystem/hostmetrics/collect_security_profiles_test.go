// collect_security_profiles_test.go — W20-13 unit tests for Localhost seccomp
// and AppArmor profile drift detection (observe-only, zero false positives on
// minimal nodes, zero NodeConditions).
package hostmetrics

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func gatherProfileMissing(t *testing.T, c *Collector) map[[2]string]float64 {
	t.Helper()
	ch := make(chan prometheus.Metric, 32)
	go func() {
		c.collectSecurityProfiles(ch)
		close(ch)
	}()
	got := map[[2]string]float64{}
	for m := range ch {
		var dm dto.Metric
		if err := m.Write(&dm); err != nil {
			t.Fatalf("metric Write failed: %v", err)
		}
		var kind, profile string
		for _, lp := range dm.GetLabel() {
			switch lp.GetName() {
			case "kind":
				kind = lp.GetValue()
			case "profile":
				profile = lp.GetValue()
			}
		}
		got[[2]string{kind, profile}] = dm.GetGauge().GetValue()
	}
	return got
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityProfilesMinimalNodeZeroFalsePositives(t *testing.T) {
	root := t.TempDir()
	c := New(Config{
		NodeName:         "minimal-node",
		HostRoot:         root,
		ProcRoot:         filepath.Join(root, "proc"),
		WatchdogStateDir: filepath.Join(root, "state"),
		collectCacheTTL:  -1,
	})
	got := gatherProfileMissing(t, c)
	if len(got) != 0 {
		t.Fatalf("minimal node emitted unexpected profile drift series: %v", got)
	}
}

func TestSecurityProfilesSeccompDiscoveryCorruptAndDeletion(t *testing.T) {
	root := t.TempDir()
	profDir := filepath.Join(root, "var", "lib", "kubelet", "seccomp", "profiles")
	ioUringPath := filepath.Join(profDir, "io_uring.json")
	bwrapPath := filepath.Join(profDir, "nativelink-bwrap.json")

	writeTestFile(t, ioUringPath, `{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"names":["io_uring_setup"],"action":"SCMP_ACT_ALLOW"}]}`)
	writeTestFile(t, bwrapPath, `{"defaultAction":"SCMP_ACT_ALLOW"}`)

	c := New(Config{
		NodeName:         "worker-1",
		HostRoot:         root,
		ProcRoot:         filepath.Join(root, "proc"),
		WatchdogStateDir: filepath.Join(root, "state"),
		collectCacheTTL:  -1,
	})

	// 1. Both discovered profiles are valid JSON -> both report 0.
	got := gatherProfileMissing(t, c)
	if len(got) != 2 ||
		got[[2]string{"seccomp", "profiles/io_uring.json"}] != 0 ||
		got[[2]string{"seccomp", "profiles/nativelink-bwrap.json"}] != 0 {
		t.Fatalf("healthy seccomp profiles got=%v want both 0", got)
	}

	// 2. Corrupt nativelink-bwrap.json -> flips to 1 while io_uring.json stays 0.
	writeTestFile(t, bwrapPath, `{"defaultAction":`)
	got = gatherProfileMissing(t, c)
	if got[[2]string{"seccomp", "profiles/io_uring.json"}] != 0 ||
		got[[2]string{"seccomp", "profiles/nativelink-bwrap.json"}] != 1 {
		t.Fatalf("corrupt seccomp profile got=%v want io_uring=0 bwrap=1", got)
	}

	// 3. Delete previously discovered io_uring.json -> remembered and reported as 1.
	if err := os.Remove(ioUringPath); err != nil {
		t.Fatal(err)
	}
	got = gatherProfileMissing(t, c)
	if got[[2]string{"seccomp", "profiles/io_uring.json"}] != 1 ||
		got[[2]string{"seccomp", "profiles/nativelink-bwrap.json"}] != 1 {
		t.Fatalf("deleted+corrupt seccomp profiles got=%v want both 1", got)
	}

	// Zero NodeCondition latch files created.
	if matches, _ := filepath.Glob(filepath.Join(root, "state", "state-*")); len(matches) != 0 {
		t.Fatalf("security profile collector must not write state-* latches: %v", matches)
	}
}

func TestSecurityProfilesSeccompExplicitExpectedAndK0sPath(t *testing.T) {
	root := t.TempDir()
	k0sSeccompDir := filepath.Join(root, "var", "lib", "k0s", "kubelet", "seccomp", "profiles")
	writeTestFile(t, filepath.Join(k0sSeccompDir, "io_uring.json"), `{"defaultAction":"SCMP_ACT_ERRNO"}`)
	writeTestFile(t, filepath.Join(k0sSeccompDir, "empty.json"), `{}`)

	c := New(Config{
		NodeName:         "k0s-worker",
		HostRoot:         root,
		ProcRoot:         filepath.Join(root, "proc"),
		WatchdogStateDir: filepath.Join(root, "state"),
		ExpectedSeccompProfiles: []string{
			"profiles/io_uring.json",
			"profiles/nativelink-bwrap.json",
			"profiles/empty.json",
			"../escape.json", // rejected by sanitizer
		},
		collectCacheTTL: -1,
	})

	got := gatherProfileMissing(t, c)
	if len(got) != 3 {
		t.Fatalf("got %d series (%v), want 3 (traversal entry rejected)", len(got), got)
	}
	if got[[2]string{"seccomp", "profiles/io_uring.json"}] != 0 {
		t.Fatalf("io_uring.json=%v want 0", got[[2]string{"seccomp", "profiles/io_uring.json"}])
	}
	if got[[2]string{"seccomp", "profiles/nativelink-bwrap.json"}] != 1 {
		t.Fatalf("missing nativelink-bwrap.json=%v want 1", got[[2]string{"seccomp", "profiles/nativelink-bwrap.json"}])
	}
	if got[[2]string{"seccomp", "profiles/empty.json"}] != 1 {
		t.Fatalf("empty {} JSON=%v want 1", got[[2]string{"seccomp", "profiles/empty.json"}])
	}
}

func TestSecurityProfilesAppArmorDropInAndKernelTable(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "etc", "apparmor.d", "buildkit-rootless"), "profile buildkit-rootless {}\n")
	writeTestFile(t, filepath.Join(root, "etc", "apparmor.d", "nativelink-sandbox"), "profile nativelink-sandbox {}\n")

	c := New(Config{
		NodeName:         "worker-aa",
		HostRoot:         root,
		ProcRoot:         filepath.Join(root, "proc"),
		WatchdogStateDir: filepath.Join(root, "state"),
		collectCacheTTL:  -1,
	})

	// 1. Without /sys/kernel/security/apparmor/profiles (non-AppArmor kernel), drop-ins alone do not false-positive.
	if got := gatherProfileMissing(t, c); len(got) != 0 {
		t.Fatalf("non-AppArmor kernel emitted false positives: %v", got)
	}

	// 2. With AppArmorFS mounted: buildkit-rootless loaded, nativelink-sandbox missing.
	aaProfiles := filepath.Join(root, "sys", "kernel", "security", "apparmor", "profiles")
	writeTestFile(t, aaProfiles, "cri-containerd.apparmor.d (enforce)\nbuildkit-rootless (enforce)\n")
	got := gatherProfileMissing(t, c)
	if len(got) != 2 ||
		got[[2]string{"apparmor", "buildkit-rootless"}] != 0 ||
		got[[2]string{"apparmor", "nativelink-sandbox"}] != 1 {
		t.Fatalf("AppArmor drift got=%v want buildkit-rootless=0 nativelink-sandbox=1", got)
	}

	// 3. Once nativelink-sandbox is loaded, both report 0.
	writeTestFile(t, aaProfiles, "buildkit-rootless (enforce)\nnativelink-sandbox (complain)\n")
	got = gatherProfileMissing(t, c)
	if got[[2]string{"apparmor", "buildkit-rootless"}] != 0 ||
		got[[2]string{"apparmor", "nativelink-sandbox"}] != 0 {
		t.Fatalf("AppArmor healthy got=%v want both 0", got)
	}
}

func TestSecurityProfilesAppArmorVarsDir(t *testing.T) {
	root := t.TempDir()
	varsDir := filepath.Join(root, "vars")
	procRoot := filepath.Join(root, "proc")
	writeTestFile(t, filepath.Join(varsDir, "defaults.yaml"),
		"buildkit_rootless_apparmor_enabled: true\nnativelink_sandbox_apparmor_enabled: false\n")
	aaProfiles := filepath.Join(root, "sys", "kernel", "security", "apparmor", "profiles")
	writeTestFile(t, aaProfiles, "cri-containerd.apparmor.d (enforce)\n")

	c := New(Config{
		NodeName:         "worker-vars",
		HostRoot:         root,
		ProcRoot:         procRoot,
		VarsDir:          varsDir,
		WatchdogStateDir: filepath.Join(root, "state"),
		collectCacheTTL:  -1,
	})

	// 1. Without apparmor_restrict_unprivileged_userns sysctl, group_apparmor skips -> no false positive.
	if got := gatherProfileMissing(t, c); len(got) != 0 {
		t.Fatalf("without userns restrict sysctl got=%v want empty", got)
	}

	// 2. With userns restrict sysctl present, buildkit-rootless is expected and missing -> 1; nativelink-sandbox disabled -> omitted.
	writeTestFile(t, filepath.Join(procRoot, "sys", "kernel", "apparmor_restrict_unprivileged_userns"), "1\n")
	got := gatherProfileMissing(t, c)
	if len(got) != 1 || got[[2]string{"apparmor", "buildkit-rootless"}] != 1 {
		t.Fatalf("VarsDir expected missing got=%v want buildkit-rootless=1", got)
	}

	// 3. Loading buildkit-rootless flips metric to 0 and textfile export includes the family.
	writeTestFile(t, aaProfiles, "buildkit-rootless (enforce)\n")
	outDir := t.TempDir()
	if err := c.WriteTextfile(outDir); err != nil {
		t.Fatalf("WriteTextfile failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(outDir, TextfileName))
	if err != nil {
		t.Fatal(err)
	}
	want := `node_host_agent_localhost_profile_missing{kind="apparmor",node="worker-vars",profile="buildkit-rootless"} 0`
	if !strings.Contains(string(raw), want) {
		t.Fatalf("textfile missing %q:\n%s", want, string(raw))
	}
}

func TestSecurityProfilesSeccompDefaultActionValidation(t *testing.T) {
	root := t.TempDir()
	profDir := filepath.Join(root, "var", "lib", "kubelet", "seccomp", "profiles")

	invalid := map[string]string{
		"missing-default.json": `{"syscalls":[]}`,
		"invalid-action.json":  `{"defaultAction":"invalid"}`,
		"empty-action.json":    `{"defaultAction":""}`,
		"null-action.json":     `{"defaultAction":null}`,
		"numeric-action.json":  `{"defaultAction":1}`,
		"padded-action.json":   `{"defaultAction":" SCMP_ACT_ALLOW "}`,
	}
	for name, body := range invalid {
		writeTestFile(t, filepath.Join(profDir, name), body)
	}

	validActions := []string{
		"SCMP_ACT_KILL",
		"SCMP_ACT_KILL_PROCESS",
		"SCMP_ACT_KILL_THREAD",
		"SCMP_ACT_TRAP",
		"SCMP_ACT_ERRNO",
		"SCMP_ACT_TRACE",
		"SCMP_ACT_ALLOW",
		"SCMP_ACT_LOG",
		"SCMP_ACT_NOTIFY",
	}
	for _, action := range validActions {
		name := strings.ToLower(action) + ".json"
		writeTestFile(t, filepath.Join(profDir, name), `{"defaultAction":"`+action+`","syscalls":[]}`)
	}

	c := New(Config{
		NodeName:         "worker-seccomp-oci",
		HostRoot:         root,
		ProcRoot:         filepath.Join(root, "proc"),
		WatchdogStateDir: filepath.Join(root, "state"),
		collectCacheTTL:  -1,
	})
	got := gatherProfileMissing(t, c)
	for name := range invalid {
		key := [2]string{"seccomp", "profiles/" + name}
		if v, ok := got[key]; !ok || v != 1 {
			t.Fatalf("invalid profile %s got=%v (present=%v), want 1", name, v, ok)
		}
	}
	for _, action := range validActions {
		name := strings.ToLower(action) + ".json"
		key := [2]string{"seccomp", "profiles/" + name}
		if v, ok := got[key]; !ok || v != 0 {
			t.Fatalf("valid action profile %s got=%v (present=%v), want 0", name, v, ok)
		}
	}
}

func TestSecurityProfilesAppArmorMalformedDefaultsPreservesLastGood(t *testing.T) {
	t.Run("malformed defaults.yaml in full topology layout keeps prior missing series", func(t *testing.T) {
		root := t.TempDir()
		varsDir := filepath.Join(root, "vars")
		procRoot := filepath.Join(root, "proc")
		writeTestFile(t, filepath.Join(varsDir, "interdc_nodes.yaml"), "{}\n")
		writeTestFile(t, filepath.Join(varsDir, "cluster.yaml"), "{}\n")
		defaultsPath := filepath.Join(varsDir, "defaults.yaml")
		writeTestFile(t, defaultsPath, "buildkit_rootless_apparmor_enabled: true\n")
		writeTestFile(t, filepath.Join(procRoot, "sys", "kernel", "apparmor_restrict_unprivileged_userns"), "1\n")
		writeTestFile(t, filepath.Join(root, "sys", "kernel", "security", "apparmor", "profiles"), "cri-containerd.apparmor.d (enforce)\n")

		c := New(Config{
			NodeName:         "worker-full-vars",
			HostRoot:         root,
			ProcRoot:         procRoot,
			VarsDir:          varsDir,
			WatchdogStateDir: filepath.Join(root, "state"),
			collectCacheTTL:  -1,
		})

		got := gatherProfileMissing(t, c)
		if len(got) != 1 || got[[2]string{"apparmor", "buildkit-rootless"}] != 1 {
			t.Fatalf("initial full vars got=%v want buildkit-rootless=1", got)
		}

		// Corrupt defaults.yaml: topology.Load records this in Topology.Errors
		// while returning nil error; last-good expectations must stay intact.
		writeTestFile(t, defaultsPath, "buildkit_rootless_apparmor_enabled: [unclosed\n")
		got = gatherProfileMissing(t, c)
		if len(got) != 1 || got[[2]string{"apparmor", "buildkit-rootless"}] != 1 {
			t.Fatalf("malformed defaults.yaml dropped last-good expectation: got=%v want buildkit-rootless=1", got)
		}

		// Restoring valid defaults.yaml with enabled=false clears the series.
		writeTestFile(t, defaultsPath, "buildkit_rootless_apparmor_enabled: false\n")
		got = gatherProfileMissing(t, c)
		if len(got) != 0 {
			t.Fatalf("recovered defaults.yaml got=%v want empty", got)
		}
	})

	t.Run("partial layout without defaults.yaml still reads cluster.yaml", func(t *testing.T) {
		root := t.TempDir()
		varsDir := filepath.Join(root, "vars")
		procRoot := filepath.Join(root, "proc")
		writeTestFile(t, filepath.Join(varsDir, "interdc_nodes.yaml"), "{}\n")
		writeTestFile(t, filepath.Join(varsDir, "cluster.yaml"), "nativelink_sandbox_apparmor_enabled: true\n")
		writeTestFile(t, filepath.Join(procRoot, "sys", "kernel", "apparmor_restrict_unprivileged_userns"), "1\n")
		writeTestFile(t, filepath.Join(root, "sys", "kernel", "security", "apparmor", "profiles"), "cri-containerd.apparmor.d (enforce)\n")

		c := New(Config{
			NodeName:         "worker-partial-vars",
			HostRoot:         root,
			ProcRoot:         procRoot,
			VarsDir:          varsDir,
			WatchdogStateDir: filepath.Join(root, "state"),
			collectCacheTTL:  -1,
		})

		got := gatherProfileMissing(t, c)
		if len(got) != 1 || got[[2]string{"apparmor", "nativelink-sandbox"}] != 1 {
			t.Fatalf("partial layout without defaults.yaml got=%v want nativelink-sandbox=1", got)
		}
	})
}

func TestSecurityProfilesSeccompTrackingLimitAppliesBeforeEmit(t *testing.T) {
	root := t.TempDir()
	profDir := filepath.Join(root, "var", "lib", "kubelet", "seccomp", "profiles")
	validJSON := `{"defaultAction":"SCMP_ACT_ERRNO"}`
	for i := range maxTrackedSeccompProfiles {
		writeTestFile(t, filepath.Join(profDir, fmt.Sprintf("a-%03d.json", i)), validJSON)
	}

	c := New(Config{
		NodeName:         "worker-seccomp-cap",
		HostRoot:         root,
		ProcRoot:         filepath.Join(root, "proc"),
		VarsDir:          filepath.Join(root, "vars"),
		WatchdogStateDir: filepath.Join(root, "state"),
		collectCacheTTL:  -1,
	})

	got := gatherProfileMissing(t, c)
	if len(got) != maxTrackedSeccompProfiles {
		t.Fatalf("initial seccomp profiles count=%d want %d", len(got), maxTrackedSeccompProfiles)
	}

	// Replace all 64 profiles with 64 new names: none may be emitted beyond the
	// bounded admitted set, keeping series cardinality strictly capped at 64.
	if err := os.RemoveAll(profDir); err != nil {
		t.Fatal(err)
	}
	for i := range maxTrackedSeccompProfiles {
		writeTestFile(t, filepath.Join(profDir, fmt.Sprintf("b-%03d.json", i)), validJSON)
	}

	got = gatherProfileMissing(t, c)
	if len(got) != maxTrackedSeccompProfiles {
		t.Fatalf("after replacing profiles count=%d want %d (must not emit unadmitted profiles)", len(got), maxTrackedSeccompProfiles)
	}
	for k, v := range got {
		if !strings.Contains(k[1], "/a-") || v != 1 {
			t.Fatalf("unexpected profile entry %v=%v; want only admitted a-* profiles marked missing=1", k, v)
		}
	}
}
