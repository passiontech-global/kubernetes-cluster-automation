package concourse

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func testStatfsPct(diskPct, inodePct uint64) func(string, *unix.Statfs_t) error {
	return func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 10000
		st.Bfree = 10000 - diskPct*100
		st.Bavail = 10000 - diskPct*100
		st.Files = 10000
		st.Ffree = 10000 - inodePct*100
		return nil
	}
}

// testConfig returns a Config rooted in t.TempDir() with every seam
// stubbed: no btrfs, a recording chown, chown skipped by default
// (tests run unprivileged — same convention as sweeper's -1,-1).
// mutate can flip knobs per-test.
func testConfig(t *testing.T, mutate func(*Config)) Config {
	t.Helper()
	root := t.TempDir()
	runcSrc := filepath.Join(root, "runc-image")
	if err := os.WriteFile(runcSrc, []byte("real-runc-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	wrapperSrc := filepath.Join(root, "agent-binary")
	if err := os.WriteFile(wrapperSrc, []byte("agent-self"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		WorkDir:       filepath.Join(root, "concourse-work-dir"),
		RuncDir:       filepath.Join(root, "concourse-runc"),
		RuncSource:    runcSrc,
		WrapperSource: wrapperSrc,
		OwnerUID:      -1,
		OwnerGID:      -1,
		listSubvols: func(context.Context, string) ([]string, error) {
			return nil, nil
		},
		deleteSubvol: func(context.Context, string) error { return nil },
		statfs:       testStatfsPct(40, 20),
	}
	if err := os.MkdirAll(cfg.RuncDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(&cfg)
	}
	return cfg
}

func mustDir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func assertMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("%s still present (err=%v)", path, err)
	}
}

func assertPresent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("%s missing: %v", path, err)
	}
}

// seedWorkDir builds a realistic work dir: baggageclaim/containerd
// state at the top level, all 23 scaffold dirs (each carrying a
// marker file so preserved-vs-recreated is observable), junk entries
// inside shared-cache, and dotfiles everywhere.
func seedWorkDir(t *testing.T, workDir string) (sc string) {
	t.Helper()
	sc = filepath.Join(workDir, SharedCacheName)

	// Top-level state that must go; a dotfile + shared-cache survive.
	for _, d := range []string{"volumes", "overlays", "dead-containers"} {
		mustFile(t, filepath.Join(workDir, d, "state"), "x")
	}
	mustFile(t, filepath.Join(workDir, "lost+found"), "x")
	mustFile(t, filepath.Join(workDir, ".work-dotfile"), "x")

	// Every scaffold dir gets a marker — kept dirs keep it, wiped
	// dirs lose it and are recreated empty.
	for _, d := range ScaffoldCacheDirs {
		mustFile(t, filepath.Join(sc, d, "marker"), "x")
	}
	// Junk inside shared-cache: dirs not on the keep-list, a loose
	// file, a symlink, and a dotfile that must survive.
	mustFile(t, filepath.Join(sc, "stale-cache", "marker"), "x")
	mustFile(t, filepath.Join(sc, "tmp-partial"), "x")
	mustFile(t, filepath.Join(sc, "loose.txt"), "x")
	mustFile(t, filepath.Join(sc, ".hidden"), "x")
	if err := os.Symlink("/nonexistent-target",
		filepath.Join(sc, "bad-link")); err != nil {
		t.Fatal(err)
	}
	return sc
}

// Selective cleanup: shared-cache + the 16 persistent dirs (contents
// intact) survive; everything else — top-level state, junk inside
// shared-cache, the 7 non-persistent scaffold dirs' contents — is
// removed. Dotfiles survive both wipes (bash `*` never matches them).
func TestWorkerInitSelectiveWipe(t *testing.T) {
	cfg := testConfig(t, nil)
	sc := seedWorkDir(t, cfg.WorkDir)

	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}

	// Top level: volumes, dead-containers, lost+found are gone;
	// overlays/ was wiped (stale state removed) and overlays/work was
	// recreated empty; shared-cache + the dotfile remain.
	for _, d := range []string{"volumes", "dead-containers", "lost+found"} {
		assertMissing(t, filepath.Join(cfg.WorkDir, d))
	}
	assertMissing(t, filepath.Join(cfg.WorkDir, "overlays", "state"))
	assertPresent(t, filepath.Join(cfg.WorkDir, "overlays", "work"))
	assertPresent(t, filepath.Join(cfg.WorkDir, ".work-dotfile"))
	assertPresent(t, sc)

	// Inside shared-cache: the 16 keep-list dirs kept their marker.
	for _, d := range PersistentCacheDirs {
		assertPresent(t, filepath.Join(sc, d, "marker"))
	}
	// The 7 scaffold dirs NOT on the keep-list were wiped and
	// recreated empty.
	for _, d := range ScaffoldCacheDirs {
		if slices.Contains(PersistentCacheDirs, d) {
			continue
		}
		assertPresent(t, filepath.Join(sc, d))
		assertMissing(t, filepath.Join(sc, d, "marker"))
	}
	// Junk is gone — including the symlink (rm -rf removes the link
	// itself, never the target).
	for _, d := range []string{"stale-cache", "tmp-partial", "loose.txt", "bad-link"} {
		if _, err := os.Lstat(filepath.Join(sc, d)); !os.IsNotExist(err) {
			t.Fatalf("%s still present (err=%v)", d, err)
		}
	}
	assertPresent(t, filepath.Join(sc, ".hidden"))
}

// Scaffold invariant: all 27 dirs exist at root and 26 under pr/,
// mode 0777 on shared-cache and general buckets, mode 0755 on nx and
// pr/nx; the recording chown sees shared-cache + its 27 dirs + pr's
// 26 dirs at uid/gid 4294967294 (dotfiles and symlinks are skipped).
func TestWorkerInitScaffoldPermOwnership(t *testing.T) {
	var chowned []string
	cfg := testConfig(t, func(c *Config) {
		c.OwnerUID, c.OwnerGID = CacheOwner, CacheOwner
		c.chown = func(name string, _ int, uid, gid int) error {
			if uid != CacheOwner || gid != CacheOwner {
				t.Fatalf("chown %s to %d:%d, want %d", name, uid, gid, CacheOwner)
			}
			chowned = append(chowned, name)
			return nil
		}
	})
	sc := seedWorkDir(t, cfg.WorkDir)

	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}

	want := []string{sc}
	for _, d := range ScaffoldCacheDirs {
		p := filepath.Join(sc, d)
		want = append(want, p)
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		wantMode := os.FileMode(0o777)
		if d == "nx" {
			wantMode = 0o755
		}
		if fi.Mode().Perm() != wantMode {
			t.Fatalf("%s mode %o, want %o", d, fi.Mode().Perm(), wantMode)
		}
		if d == "pr" {
			if fi.Mode()&os.ModeSticky == 0 {
				t.Fatalf("pr mode %v missing sticky bit", fi.Mode())
			}
			continue
		}
		if fi.Mode()&os.ModeSticky != 0 {
			t.Fatalf("%s mode %v should not be sticky", d, fi.Mode())
		}
		prSub := filepath.Join(sc, "pr", d)
		want = append(want, prSub)
		pfi, err := os.Stat(prSub)
		if err != nil {
			t.Fatal(err)
		}
		if pfi.Mode().Perm() != wantMode {
			t.Fatalf("pr/%s mode %o, want %o", d, pfi.Mode().Perm(), wantMode)
		}
	}
	for _, sub := range AndroidCacheSubdirs {
		for _, base := range []string{sc, filepath.Join(sc, "pr")} {
			p := filepath.Join(base, sub)
			want = append(want, p)
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o777 {
				t.Fatalf("%s mode %o, want 0777", p, fi.Mode().Perm())
			}
		}
	}
	if fi, err := os.Stat(sc); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm() != 0o777 || fi.Mode()&os.ModeSticky == 0 {
		t.Fatalf("shared-cache mode %v, want sticky 01777", fi.Mode())
	}
	slices.Sort(chowned)
	slices.Sort(want)
	if !slices.Equal(chowned, want) {
		t.Fatalf("chowned %v, want %v", chowned, want)
	}
}

// runc install: the image's runc lands at <runcDir>/runc.real and the
// agent binary at <runcDir>/runc — both mode 0755, no tmp litter.
func TestWorkerInitInstallsRunc(t *testing.T) {
	cfg := testConfig(t, nil)
	seedWorkDir(t, cfg.WorkDir)

	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}

	for name, wantBody := range map[string]string{
		"runc.real": "real-runc-binary",
		"runc":      "agent-self",
	} {
		p := filepath.Join(cfg.RuncDir, name)
		body, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != wantBody {
			t.Fatalf("%s body %q, want %q", name, body, wantBody)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o755 {
			t.Fatalf("%s mode %o, want 0755", name, fi.Mode().Perm())
		}
	}
	entries, err := os.ReadDir(cfg.RuncDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("runcDir holds %v, want exactly runc + runc.real",
			entryNames(entries))
	}
}

// btrfs cleanup: every listed subvolume gets a best-effort delete
// under the work dir, list errors are ignored entirely.
func TestWorkerInitBtrfsCleanup(t *testing.T) {
	var deleted []string
	cfg := testConfig(t, func(c *Config) {
		c.isBtrfs = func(string) bool { return true }
		c.listSubvols = func(context.Context, string) ([]string, error) {
			return []string{"volumes/sub-a", "sub-b"}, nil
		}
		c.deleteSubvol = func(_ context.Context, path string) error {
			deleted = append(deleted, path)
			return nil
		}
	})
	seedWorkDir(t, cfg.WorkDir)

	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	want := []string{
		filepath.Join(cfg.WorkDir, "volumes/sub-a"),
		filepath.Join(cfg.WorkDir, "sub-b"),
	}
	if !slices.Equal(deleted, want) {
		t.Fatalf("deleted %v, want %v", deleted, want)
	}
}

// Non-btrfs work dir (e.g. ext4 / openebs-hostpath): WorkerInit gates
// btrfs cleanup behind statfs(BTRFS_SUPER_MAGIC) and never invokes
// listSubvols.
func TestWorkerInitSkipsBtrfsOnNonBtrfsFS(t *testing.T) {
	listCalled := false
	cfg := testConfig(t, func(c *Config) {
		c.listSubvols = func(context.Context, string) ([]string, error) {
			listCalled = true
			return []string{"volumes/should-not-run"}, nil
		}
	})
	seedWorkDir(t, cfg.WorkDir)
	if isBtrfsFS(cfg.WorkDir) {
		t.Skip("tempdir resides on btrfs; skipping non-btrfs statfs assertion")
	}

	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if listCalled {
		t.Fatal("listSubvols was invoked on a non-btrfs filesystem")
	}
}

// A symlink AT <WorkDir>/shared-cache is refused outright: the
// per-entry Lstat guard only protects its children — a link at the
// shared-cache slot itself would make wipeExcept rm -rf the LINK
// TARGET's contents and the chown/chmod pass land on the target.
func TestWorkerInitSymlinkedSharedCacheFails(t *testing.T) {
	cfg := testConfig(t, nil)
	target := filepath.Join(t.TempDir(), "elsewhere")
	mustFile(t, filepath.Join(target, "precious"), "x")
	mustDir(t, cfg.WorkDir)
	if err := os.Symlink(target,
		filepath.Join(cfg.WorkDir, SharedCacheName)); err != nil {
		t.Fatal(err)
	}

	if err := WorkerInit(context.Background(), cfg); err == nil {
		t.Fatal("expected error for symlinked shared-cache")
	}
	// The wipe never followed the link — the target keeps its
	// contents.
	assertPresent(t, filepath.Join(target, "precious"))
}

// WorkDir itself may ride on a symlink (whatever the chart mounted):
// the guard compares RESOLVED paths, so a linked work dir still
// inits — the scaffold lands in the real dir.
func TestWorkerInitWorkDirSymlinkResolves(t *testing.T) {
	cfg := testConfig(t, nil)
	realDir := filepath.Join(t.TempDir(), "real-work-dir")
	seedWorkDir(t, realDir)
	link := filepath.Join(t.TempDir(), "work-dir-link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	cfg.WorkDir = link

	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatalf("WorkerInit with symlinked work dir: %v", err)
	}
	sc := filepath.Join(realDir, SharedCacheName)
	for _, d := range ScaffoldCacheDirs {
		assertPresent(t, filepath.Join(sc, d))
	}
}

// A missing work dir is NOT fatal — the bash glob on a nonexistent
// dir expands to nothing and mkdir -p then creates the whole tree.
func TestWorkerInitMissingWorkDir(t *testing.T) {
	cfg := testConfig(t, nil) // no seedWorkDir

	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	for _, d := range ScaffoldCacheDirs {
		assertPresent(t, filepath.Join(cfg.WorkDir, SharedCacheName, d))
	}
	assertPresent(t, filepath.Join(cfg.WorkDir, "overlays", "work"))
}

// overlays/work is pre-created (0755) after wiping stale overlays/ state so
// Concourse baggageclaim's overlay orphan sweeper does not log ENOENT before
// the first CoW volume is created; re-running WorkerInit is idempotent.
func TestWorkerInitOverlaysWorkDir(t *testing.T) {
	cfg := testConfig(t, nil)
	seedWorkDir(t, cfg.WorkDir)
	mustFile(t, filepath.Join(cfg.WorkDir, "overlays", "work", "stale-layer", "x"), "1")

	for range 2 {
		if err := WorkerInit(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
		overlaysWork := filepath.Join(cfg.WorkDir, "overlays", "work")
		fi, err := os.Stat(overlaysWork)
		if err != nil {
			t.Fatal(err)
		}
		if !fi.IsDir() {
			t.Fatalf("%s is not a directory", overlaysWork)
		}
		if fi.Mode().Perm() != 0o755 {
			t.Fatalf("%s mode %o, want 0755", overlaysWork, fi.Mode().Perm())
		}
		entries, err := os.ReadDir(overlaysWork)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("%s not empty after wipe: %v", overlaysWork, entryNames(entries))
		}
	}
}

// Fail-closed after the btrfs phase: a missing runc source must abort
// the init (set -e on `cp`), not log-and-continue.
func TestWorkerInitRuncSourceMissingFails(t *testing.T) {
	cfg := testConfig(t, func(c *Config) {
		c.RuncSource = filepath.Join(t.TempDir(), "gone")
	})
	seedWorkDir(t, cfg.WorkDir)

	if err := WorkerInit(context.Background(), cfg); err == nil {
		t.Fatal("expected error for missing runc source")
	}
}

// A work-dir path that is a FILE fails the wipe (ReadDir ENOTDIR is
// not the missing-dir no-op).
func TestWorkerInitWorkDirIsFile(t *testing.T) {
	cfg := testConfig(t, nil)
	mustFile(t, cfg.WorkDir, "not a dir")

	if err := WorkerInit(context.Background(), cfg); err == nil {
		t.Fatal("expected error for file-as-workdir")
	}
}

// A chown failure aborts — `set -e` on the script's chown line.
func TestWorkerInitChownErrorFails(t *testing.T) {
	cfg := testConfig(t, func(c *Config) {
		c.OwnerUID, c.OwnerGID = CacheOwner, CacheOwner
		c.chown = func(string, int, int, int) error { return os.ErrPermission }
	})
	seedWorkDir(t, cfg.WorkDir)

	if err := WorkerInit(context.Background(), cfg); err == nil {
		t.Fatal("expected error from failing chown")
	}
}

// ctx cancellation aborts mid-wipe.
func TestWorkerInitCtxCancel(t *testing.T) {
	cfg := testConfig(t, nil)
	seedWorkDir(t, cfg.WorkDir)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := WorkerInit(ctx, cfg); err == nil {
		t.Fatal("expected ctx error")
	}
}

// The production list impl execs the real btrfs binary — with no
// btrfs filesystem it must return an empty list, never an error
// (`|| true`).
func TestBtrfsListSubvolsFailOpen(t *testing.T) {
	vols, err := btrfsListSubvols(context.Background(),
		filepath.Join(t.TempDir(), "not-btrfs"))
	if err != nil || vols != nil {
		t.Fatalf("vols=%v err=%v, want nil nil", vols, err)
	}
}

// awk '{print $9}': only lines with ≥9 fields contribute field 9 —
// drive a fake btrfs binary via PATH and check the parse verbatim.
func TestBtrfsListSubvolsParsesField9(t *testing.T) {
	bin := t.TempDir()
	fake := filepath.Join(bin, "btrfs")
	script := "#!/bin/sh\n" +
		"printf 'ID 256 gen 30 top level 5 path volumes/sub-a\\n'\n" +
		"printf 'ID 257 gen 31 top level 5 path sub-b\\n'\n" +
		"printf 'short line\\n'\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	vols, err := btrfsListSubvols(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(vols, []string{"volumes/sub-a", "sub-b"}) {
		t.Fatalf("vols=%v", vols)
	}
}

func entryNames(entries []os.DirEntry) []string {
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// applyDefaults on a bare Config fills every knob with the script
// defaults — the zero value IS the production config — and the owner
// knobs default INDEPENDENTLY (uid -1 alone must not leave gid 0).
func TestApplyDefaults(t *testing.T) {
	c := Config{}
	c.applyDefaults()
	if c.WorkDir != DefaultWorkDir || c.RuncDir != DefaultRuncDir ||
		c.RuncSource != DefaultRuncSource {
		t.Fatalf("path defaults = %q %q %q", c.WorkDir, c.RuncDir, c.RuncSource)
	}
	if c.OwnerUID != CacheOwner || c.OwnerGID != CacheOwner {
		t.Fatalf("owner defaults = %d:%d want %d", c.OwnerUID, c.OwnerGID, CacheOwner)
	}
	if c.Mode != CachePerm {
		t.Fatalf("mode default = %o want %o", c.Mode, CachePerm)
	}
	if c.isBtrfs == nil || c.listSubvols == nil || c.deleteSubvol == nil || c.chown == nil || c.statfs == nil {
		t.Fatal("seams not defaulted")
	}
	c = Config{OwnerUID: -1}
	c.applyDefaults()
	if c.OwnerUID != -1 || c.OwnerGID != CacheOwner {
		t.Fatalf("partial owner = %d:%d want -1:%d", c.OwnerUID, c.OwnerGID, CacheOwner)
	}
}

// The wipe refuses "/" and relative work dirs outright — a
// misconfigured WorkDir is catastrophic, not a no-op.
func TestWorkerInitUnsafeWorkDir(t *testing.T) {
	for _, wd := range []string{"/", "relative/dir"} {
		cfg := testConfig(t, func(c *Config) { c.WorkDir = wd })
		if err := WorkerInit(context.Background(), cfg); err == nil {
			t.Fatalf("WorkDir %q accepted", wd)
		}
	}
}

// A cancelled ctx aborts the subvolume-delete loop itself — before
// any wipe or scaffold work runs.
func TestWorkerInitBtrfsLoopCtxCancel(t *testing.T) {
	cfg := testConfig(t, func(c *Config) {
		c.isBtrfs = func(string) bool { return true }
		c.listSubvols = func(context.Context, string) ([]string, error) {
			return []string{"v1", "v2"}, nil
		}
	})
	seedWorkDir(t, cfg.WorkDir)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := WorkerInit(ctx, cfg); err == nil {
		t.Fatal("expected ctx error from the subvolume loop")
	}
}

// A shared-cache that exists as a FILE is not the missing-dir no-op:
// ReadDir fails ENOTDIR and the init reports it (fail-closed).
func TestWorkerInitSharedCacheIsFile(t *testing.T) {
	cfg := testConfig(t, nil)
	mustDir(t, cfg.WorkDir)
	mustFile(t, filepath.Join(cfg.WorkDir, SharedCacheName), "x")
	if err := WorkerInit(context.Background(), cfg); err == nil {
		t.Fatal("expected error for shared-cache-as-file")
	}
}

// A scaffold dir name squatting as a regular FILE inside shared-cache is
// unlinked and replaced by a real scaffold directory so concourse-worker-init
// does not get wedged in ENOTDIR CrashLoopBackOff (M-10).
func TestWorkerInitReplacesFileSquattingScaffoldTarget(t *testing.T) {
	cfg := testConfig(t, func(c *Config) {
		c.OwnerUID, c.OwnerGID = CacheOwner, CacheOwner
		c.chown = func(string, int, int, int) error { return nil }
	})
	sc := filepath.Join(cfg.WorkDir, SharedCacheName)
	target := filepath.Join(sc, PersistentCacheDirs[0])
	mustFile(t, target, "not a dir")
	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatalf("WorkerInit failed with file-squatting scaffold dir: %v", err)
	}
	fi, err := os.Lstat(target)
	if err != nil {
		t.Fatalf("lstat %s: %v", target, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		t.Fatalf("%s = %v, want real directory replacing regular file", target, fi.Mode())
	}
}

// A symlink named like a keep-list dir is removed and replaced by a
// real scaffold dir — the old Lstat-skip left the link in place,
// where the perm pass could be swapped onto it (TOCTOU) and any
// later MkdirAll would ride it onto the target.
func TestWorkerInitSkipsPersistentSymlink(t *testing.T) {
	var chowned []string
	cfg := testConfig(t, func(c *Config) {
		c.OwnerUID, c.OwnerGID = CacheOwner, CacheOwner
		c.chown = func(name string, _, _, _ int) error {
			chowned = append(chowned, name)
			return nil
		}
	})
	sc := filepath.Join(cfg.WorkDir, SharedCacheName)
	outside := t.TempDir()
	mustDir(t, sc)
	if err := os.Symlink(outside, filepath.Join(sc, "go-mod")); err != nil {
		t.Fatal(err)
	}
	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	// The link is gone; a real scaffold dir stands in its place.
	fi, err := os.Lstat(filepath.Join(sc, "go-mod"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		t.Fatalf("go-mod = %v — want a real directory, not the link", fi.Mode())
	}
	// The chown saw only the recreated dir (by path, on an fd).
	if !slices.Contains(chowned, filepath.Join(sc, "go-mod")) {
		t.Fatal("recreated scaffold dir was not chowned")
	}
	// The link target is untouched.
	to, err := os.Stat(outside)
	if err != nil {
		t.Fatal(err)
	}
	if to.Mode().Perm() == 0o777 {
		t.Fatal("chmod dereferenced the symlink onto the target")
	}
}

// A missing wrapper source fails the SECOND install — the runc.real
// copy already landed (set -e order).
func TestWorkerInitWrapperInstallFails(t *testing.T) {
	cfg := testConfig(t, func(c *Config) {
		c.WrapperSource = filepath.Join(t.TempDir(), "gone")
	})
	seedWorkDir(t, cfg.WorkDir)
	err := WorkerInit(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "install runc wrapper") {
		t.Fatalf("err=%v want the wrapper install failure", err)
	}
	assertPresent(t, filepath.Join(cfg.RuncDir, "runc.real"))
	assertMissing(t, filepath.Join(cfg.RuncDir, "runc"))
}

// WrapperSource "" resolves the running binary via os.Executable —
// the self-copy default.
func TestWorkerInitWrapperSourceExecutable(t *testing.T) {
	cfg := testConfig(t, func(c *Config) { c.WrapperSource = "" })
	seedWorkDir(t, cfg.WorkDir)
	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	assertPresent(t, filepath.Join(cfg.RuncDir, "runc"))
}

// btrfs subvolume show && delete --recursive: the show guard gates
// the delete — a failed show means delete never runs (the list entry
// is already gone); a passing show execs the delete.
func TestBtrfsDeleteSubvolExecsDelete(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(bin, "calls")
	fake := filepath.Join(bin, "btrfs")
	script := "#!/bin/sh\n" +
		"echo \"$@\" >> " + log + "\n" +
		"if [ \"$2\" = \"show\" ] && [ \"$3\" = \"/dead\" ]; then exit 1; fi\n" +
		"exit 0\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	if err := btrfsDeleteSubvol(context.Background(), "/dead"); err == nil {
		t.Fatal("show failure must propagate — delete skipped")
	}
	if err := btrfsDeleteSubvol(context.Background(), "/live"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	if !strings.Contains(got, "subvolume show /dead") {
		t.Fatalf("missing show call:\n%s", got)
	}
	if strings.Contains(got, "delete --recursive /dead") {
		t.Fatalf("delete ran after a failed show:\n%s", got)
	}
	if !strings.Contains(got, "subvolume delete --recursive /live") {
		t.Fatalf("missing delete call:\n%s", got)
	}
}

// copyFileAtomic's failure paths: every one sweeps the .tmp stage.
func TestCopyFileAtomicFailures(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("blob"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("missing source", func(t *testing.T) {
		dst := filepath.Join(dir, "d0")
		if err := copyFileAtomic(filepath.Join(dir, "gone"), dst, 0o755); err == nil {
			t.Fatal("expected open error")
		}
		assertMissing(t, dst+".tmp")
	})
	t.Run("tmp create fails", func(t *testing.T) {
		dst := filepath.Join(dir, "no-dir", "d1")
		if err := copyFileAtomic(src, dst, 0o755); err == nil {
			t.Fatal("expected tmp-create error")
		}
	})
	t.Run("copy failure sweeps tmp", func(t *testing.T) {
		// A directory source: Open succeeds, the io.Copy read fails.
		dst := filepath.Join(dir, "d2")
		if err := copyFileAtomic(dir, dst, 0o755); err == nil {
			t.Fatal("expected copy error for a directory source")
		}
		assertMissing(t, dst+".tmp")
	})
	t.Run("rename over dir fails", func(t *testing.T) {
		dst := filepath.Join(dir, "d3")
		mustDir(t, dst)
		if err := copyFileAtomic(src, dst, 0o755); err == nil {
			t.Fatal("expected rename error onto a directory")
		}
		assertMissing(t, dst+".tmp")
	})
}

// Normal path (usedPct < 80%): creates <WorkDir>/.trash-<unix-nano>,
// atomically renames non-persistent top-level workdir entries into it,
// skips pre-existing .trash-* dirs, and pre-creates overlays/work.
func TestWorkerInitNormalAtomicRenameWipe(t *testing.T) {
	cfg := testConfig(t, func(c *Config) {
		c.statfs = testStatfsPct(55, 20)
	})
	sc := seedWorkDir(t, cfg.WorkDir)
	mustFile(t, filepath.Join(cfg.WorkDir, "containerd", "layer1"), "c")
	mustFile(t, filepath.Join(cfg.WorkDir, ".trash-999", "old"), "keep-until-host-gc")

	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}

	for _, d := range []string{"volumes", "dead-containers", "lost+found", "containerd"} {
		assertMissing(t, filepath.Join(cfg.WorkDir, d))
	}
	assertPresent(t, filepath.Join(cfg.WorkDir, "overlays", "work"))
	assertPresent(t, filepath.Join(cfg.WorkDir, ".trash-999", "old"))
	assertPresent(t, sc)

	// Exactly one new .trash-* directory holds the renamed entries.
	entries, err := os.ReadDir(cfg.WorkDir)
	if err != nil {
		t.Fatal(err)
	}
	var newTrash string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".trash-") && e.Name() != ".trash-999" {
			newTrash = filepath.Join(cfg.WorkDir, e.Name())
		}
	}
	if newTrash == "" {
		t.Fatalf("expected new .trash-* dir in %v", entryNames(entries))
	}
	for _, d := range []string{"volumes/state", "overlays/state", "containerd/layer1", "dead-containers/state"} {
		assertPresent(t, filepath.Join(newTrash, d))
	}
}

// Emergency path (usedPct >= 80%): deletes non-persistent top-level
// entries synchronously with bounded parallel workers (volumes/live/*,
// overlays/*) without creating a .trash-* directory.
func TestWorkerInitEmergencyParallelWipe(t *testing.T) {
	cfg := testConfig(t, func(c *Config) {
		c.statfs = testStatfsPct(82, 20)
	})
	sc := seedWorkDir(t, cfg.WorkDir)
	for i := range 12 {
		mustFile(t, filepath.Join(cfg.WorkDir, "volumes", "live", string(rune('a'+i)), "data"), "v")
		mustFile(t, filepath.Join(cfg.WorkDir, "overlays", string(rune('a'+i)), "upper"), "o")
	}

	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}

	assertMissing(t, filepath.Join(cfg.WorkDir, "volumes"))
	assertMissing(t, filepath.Join(cfg.WorkDir, "overlays", "a"))
	assertPresent(t, filepath.Join(cfg.WorkDir, "overlays", "work"))
	assertPresent(t, sc)

	entries, err := os.ReadDir(cfg.WorkDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".trash-") {
			t.Fatalf("emergency wipe must not create .trash-* dir: found %s", e.Name())
		}
	}
}

// shared-cache/pr applies the same PersistentCacheDirs keep-list
// (including go-build) instead of wiping pr/ wholesale, enforces 0755
// on pr/nx, and writes shared-cache/.host-pruned (0644).
func TestWorkerInitPRPreservationAndHostPrunedMarker(t *testing.T) {
	cfg := testConfig(t, nil)
	sc := seedWorkDir(t, cfg.WorkDir)
	pr := filepath.Join(sc, "pr")

	for _, d := range ScaffoldCacheDirs {
		if d == "pr" {
			continue
		}
		mustFile(t, filepath.Join(pr, d, "marker"), "pr-x")
	}
	mustFile(t, filepath.Join(pr, "junk-dir", "marker"), "junk")
	mustFile(t, filepath.Join(pr, "loose.txt"), "junk")

	// Pre-plant a symlink at .host-pruned to confirm it is replaced safely.
	outside := filepath.Join(t.TempDir(), "outside")
	mustFile(t, outside, "keep")
	if err := os.Symlink(outside, filepath.Join(sc, HostPrunedMarker)); err != nil {
		t.Fatal(err)
	}

	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}

	for _, d := range PersistentCacheDirs {
		assertPresent(t, filepath.Join(pr, d, "marker"))
	}
	for _, d := range ScaffoldCacheDirs {
		if d == "pr" || slices.Contains(PersistentCacheDirs, d) {
			continue
		}
		assertPresent(t, filepath.Join(pr, d))
		assertMissing(t, filepath.Join(pr, d, "marker"))
	}
	assertMissing(t, filepath.Join(pr, "junk-dir"))
	assertMissing(t, filepath.Join(pr, "loose.txt"))

	// nx 0755 on both root and pr/ partition.
	for _, nxDir := range []string{filepath.Join(sc, "nx"), filepath.Join(pr, "nx")} {
		fi, err := os.Stat(nxDir)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o755 {
			t.Fatalf("%s mode %o, want 0755", nxDir, fi.Mode().Perm())
		}
	}

	// .host-pruned marker is a regular 0644 file; outside target untouched.
	mfi, err := os.Lstat(filepath.Join(sc, HostPrunedMarker))
	if err != nil {
		t.Fatal(err)
	}
	if mfi.Mode()&os.ModeSymlink != 0 || !mfi.Mode().IsRegular() || mfi.Mode().Perm() != 0o644 {
		t.Fatalf(".host-pruned mode = %v, want regular 0644", mfi.Mode())
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "keep" {
		t.Fatalf("symlink target modified: %q %v", data, err)
	}
}

// TestBtrfsDeleteSubvol: the show guard fails for a plain directory
// (not a subvolume — or no btrfs binary at all), so the delete never
// runs and the error is returned for the caller to discard.
func TestBtrfsDeleteSubvol(t *testing.T) {
	if err := btrfsDeleteSubvol(context.Background(),
		t.TempDir()); err == nil {
		t.Fatal("plain dir want show-guard error")
	}
}

func TestWorkerInitReplacesNonDirPRAndDirMarkerAndDeletedExe(t *testing.T) {
	cfg := testConfig(t, nil)
	sc := filepath.Join(cfg.WorkDir, SharedCacheName)
	// Plant a regular file at shared-cache/pr and a non-empty directory at .host-pruned.
	mustFile(t, filepath.Join(sc, "pr"), "not-a-dir")
	mustFile(t, filepath.Join(sc, HostPrunedMarker, "stale"), "dir-marker")

	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatalf("WorkerInit failed with non-dir pr / dir marker: %v", err)
	}
	fi, err := os.Stat(filepath.Join(sc, "pr"))
	if err != nil || !fi.IsDir() {
		t.Fatalf("shared-cache/pr stat=%v isDir=%v err=%v want directory", fi, fi != nil && fi.IsDir(), err)
	}
	mfi, err := os.Lstat(filepath.Join(sc, HostPrunedMarker))
	if err != nil || !mfi.Mode().IsRegular() {
		t.Fatalf(".host-pruned stat=%v err=%v want regular file", mfi, err)
	}

	got, err := resolveWrapperSource("", func() (string, error) {
		return "/usr/local/bin/node-host-agent (deleted)", nil
	})
	if err != nil || got != "/proc/self/exe" {
		t.Fatalf("resolveWrapperSource(deleted) = (%q, %v), want (/proc/self/exe, nil)", got, err)
	}
}

func TestWorkerInitCacheDirContract(t *testing.T) {
	for _, d := range []string{"cas-pkgs", "android", "gradle", "bundle"} {
		if !slices.Contains(PersistentCacheDirs, d) {
			t.Fatalf("%s must be in PersistentCacheDirs", d)
		}
		if !slices.Contains(ScaffoldCacheDirs, d) {
			t.Fatalf("%s must be in ScaffoldCacheDirs", d)
		}
	}
	for _, d := range []string{"build-app", "sarif", "ctrf"} {
		if !slices.Contains(ScaffoldCacheDirs, d) {
			t.Fatalf("%s must be in ScaffoldCacheDirs", d)
		}
		if slices.Contains(PersistentCacheDirs, d) {
			t.Fatalf("%s must NOT be in PersistentCacheDirs (wiped on rotation)", d)
		}
	}
	if slices.Contains(ScaffoldCacheDirs, "ytt") || slices.Contains(PersistentCacheDirs, "ytt") {
		t.Fatal("dead ytt dir must be removed from ScaffoldCacheDirs and PersistentCacheDirs")
	}

	// Verify /shared-cache/{android,android/sdk-extras,android/user,gradle,bundle}
	// and pr/ equivalents survive WorkerInit with existing contents intact.
	cfg := testConfig(t, nil)
	sc := seedWorkDir(t, cfg.WorkDir)
	survivePaths := []string{
		filepath.Join(sc, "android", "sdk-extras", "ndk", "27.1.12297006", "keep"),
		filepath.Join(sc, "android", "user", "keep"),
		filepath.Join(sc, "gradle", "caches", "keep"),
		filepath.Join(sc, "bundle", "ruby", "3.2.0", "keep"),
		filepath.Join(sc, "pr", "android", "sdk-extras", "ndk", "27.1.12297006", "keep"),
		filepath.Join(sc, "pr", "android", "user", "keep"),
		filepath.Join(sc, "pr", "gradle", "caches", "keep"),
		filepath.Join(sc, "pr", "bundle", "ruby", "3.2.0", "keep"),
	}
	for _, p := range survivePaths {
		mustFile(t, p, "keep")
	}
	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	for _, p := range survivePaths {
		assertPresent(t, p)
	}
}

func TestParseBtrfsSubvolumeListPathsWithSpaces(t *testing.T) {
	out := "ID 257 gen 12 top level 5 path volumes/live/my volume with spaces\n" +
		"ID 258 gen 13 top level 5 path volumes/live/normal\n"
	got := parseBtrfsSubvolumeListPaths(out)
	want := []string{"volumes/live/my volume with spaces", "volumes/live/normal"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseBtrfsSubvolumeListPaths = %q, want %q", got, want)
	}
}

func TestWorkerInitEmergencyWipeRemovesTrashDirs(t *testing.T) {
	cfg := testConfig(t, func(c *Config) {
		// Simulate >=80% disk usage so emergency synchronous wipe triggers.
		c.statfs = func(_ string, st *unix.Statfs_t) error {
			st.Blocks = 100
			st.Bfree = 10
			st.Bavail = 10
			st.Files = 100
			st.Ffree = 10
			return nil
		}
	})
	seedWorkDir(t, cfg.WorkDir)
	staleTrash := filepath.Join(cfg.WorkDir, TrashDirPrefix+"123456789")
	mustFile(t, filepath.Join(staleTrash, "volumes", "orphan"), "junk")

	if err := WorkerInit(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staleTrash); !os.IsNotExist(err) {
		t.Fatalf("emergency wipe left stranded %s behind (err=%v)", staleTrash, err)
	}
}
