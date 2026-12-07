// hostsblock_test.go — unit tests for shared /etc/hosts managed-block
// upsert, dual-marker removal, and tail-block unterminated rescue.
package fileconf

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestReplaceOrAppendHostsBlock(t *testing.T) {
	specs := AnsibleBlockSpecs("api-local-lb")
	block := "# BEGIN api-local-lb managed block\n127.0.0.1 api.example\n# END api-local-lb managed block\n"

	// Empty / missing input creates the block.
	next, changed := ReplaceOrAppendHostsBlock(nil, block, specs...)
	if !changed || string(next) != block {
		t.Fatalf("empty append = (%q, %v), want (%q, true)", next, changed, block)
	}

	// File missing trailing newline gets newline separator before append.
	next, changed = ReplaceOrAppendHostsBlock([]byte("127.0.0.1 localhost"), block, specs...)
	want := "127.0.0.1 localhost\n" + block
	if !changed || string(next) != want {
		t.Fatalf("no-newline append = (%q, %v), want (%q, true)", next, changed, want)
	}

	// Existing both marker styles: first replaced, second collapsed, unmanaged kept.
	both := "127.0.0.1 localhost\n" +
		"# BEGIN api-local-lb managed block\n127.0.0.1 old1\n# END api-local-lb managed block\n" +
		"# BEGIN ANSIBLE MANAGED BLOCK - api-local-lb\n127.0.0.1 old2\n# END ANSIBLE MANAGED BLOCK - api-local-lb\n" +
		"10.0.0.1 other\n"
	next, changed = ReplaceOrAppendHostsBlock([]byte(both), block, specs...)
	wantReplaced := "127.0.0.1 localhost\n" + block + "10.0.0.1 other\n"
	if !changed || string(next) != wantReplaced {
		t.Fatalf("dual replace = (%q, %v), want (%q, true)", next, changed, wantReplaced)
	}

	// Removal strips both styles.
	next, changed = ReplaceOrAppendHostsBlock([]byte(both), "", specs...)
	wantRemoved := "127.0.0.1 localhost\n10.0.0.1 other\n"
	if !changed || string(next) != wantRemoved {
		t.Fatalf("dual remove = (%q, %v), want (%q, true)", next, changed, wantRemoved)
	}

	// Unterminated block is left untouched (no EOF truncation).
	unterm := "127.0.0.1 localhost\n# BEGIN api-local-lb managed block\n10.0.0.9 keeper\n"
	next, changed = ReplaceOrAppendHostsBlock([]byte(unterm), "", specs...)
	if changed || string(next) != unterm {
		t.Fatalf("unterminated removal should no-op: (%q, %v)", next, changed)
	}
}

func TestRenderTailHostsBlock(t *testing.T) {
	spec := BlockSpec{
		Begin: "# BEGIN node-watchdog-dns",
		End:   "# END node-watchdog-dns",
	}

	// No block and empty inner is a no-op (even if no trailing newline).
	src := "127.0.0.1 localhost"
	if next, changed := RenderTailHostsBlock(src, spec, "", nil); changed || next != src {
		t.Fatalf("no-op render = (%q, %v)", next, changed)
	}

	// Unterminated BEGIN invokes rescue filter and places fresh block at EOF.
	corrupt := "127.0.0.1 localhost\n# BEGIN node-watchdog-dns\n1.1.1.1 stale\n10.0.0.5 foreign\n"
	next, changed := RenderTailHostsBlock(corrupt, spec, "2.2.2.2 fresh\n", func(tail []string) []string {
		var keep []string
		for _, l := range tail {
			if l != "1.1.1.1 stale" {
				keep = append(keep, l)
			}
		}
		return keep
	})
	want := "127.0.0.1 localhost\n10.0.0.5 foreign\n# BEGIN node-watchdog-dns\n2.2.2.2 fresh\n# END node-watchdog-dns\n"
	if !changed || next != want {
		t.Fatalf("unterminated rescue = (%q, %v), want (%q, true)", next, changed, want)
	}
}

func TestEditHostsLockedConcurrentUpdates(t *testing.T) {
	hostsPath := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(hostsPath, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 10)
	// Writer A updates api-local-lb block, Writer B updates node-watchdog-dns block concurrently.
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 5 {
			err := EditHostsLocked(context.Background(), hostsPath, func(cur []byte, _ bool) ([]byte, bool, error) {
				block := "# BEGIN api-local-lb managed block\n127.0.0.1 api.internal\n# END api-local-lb managed block\n"
				next, ch := ReplaceOrAppendHostsBlock(cur, block, AnsibleBlockSpecs("api-local-lb")...)
				return next, ch, nil
			})
			if err != nil {
				errs <- err
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range 5 {
			err := EditHostsLocked(context.Background(), hostsPath, func(cur []byte, _ bool) ([]byte, bool, error) {
				spec := BlockSpec{Begin: "# BEGIN node-watchdog-dns", End: "# END node-watchdog-dns"}
				next, ch := RenderTailHostsBlock(string(cur), spec, "10.0.0.5 registry.internal\n", nil)
				return []byte(next), ch, nil
			})
			if err != nil {
				errs <- err
				return
			}
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("EditHostsLocked concurrent error: %v", err)
	}

	got, err := os.ReadFile(hostsPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	if !strings.Contains(s, "127.0.0.1 api.internal") || !strings.Contains(s, "10.0.0.5 registry.internal") {
		t.Fatalf("lost concurrent update in /etc/hosts:\n%s", s)
	}
}

func TestEditHostsLockedSymlinkAndReadOnlyDirDirectFlock(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real-hosts")
	if err := os.WriteFile(realPath, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "hosts-link")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatal(err)
	}

	// Writing via symlink must preserve the symlink and share the same mutex key.
	if hostsMutexFor(resolveHostsPath(linkPath)) != hostsMutexFor(resolveHostsPath(realPath)) {
		t.Fatal("symlink and target did not resolve to the same mutex")
	}
	err := EditHostsLocked(context.Background(), linkPath, func(cur []byte, exists bool) ([]byte, bool, error) {
		if !exists {
			t.Fatal("expected symlink target to exist")
		}
		block := "# BEGIN sym managed block\n127.0.0.1 sym.local\n# END sym managed block\n"
		next, ch := ReplaceOrAppendHostsBlock(cur, block, AnsibleBlockSpecs("sym")...)
		return next, ch, nil
	})
	if err != nil {
		t.Fatalf("EditHostsLocked via symlink: %v", err)
	}
	if fi, lerr := os.Lstat(linkPath); lerr != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was overwritten or missing: fi=%v err=%v", fi, lerr)
	}

	// Read-only parent dir (sibling .lock creation fails with EACCES): direct flock fallback must succeed for no-op read.
	if os.Geteuid() != 0 {
		roDir := filepath.Join(t.TempDir(), "roetc")
		if err := os.MkdirAll(roDir, 0o755); err != nil {
			t.Fatal(err)
		}
		roHosts := filepath.Join(roDir, "hosts")
		if err := os.WriteFile(roHosts, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(roDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })
		err := EditHostsLocked(context.Background(), roHosts, func(cur []byte, exists bool) ([]byte, bool, error) {
			if !exists || !strings.Contains(string(cur), "localhost") {
				t.Fatalf("unexpected hosts content: exists=%v cur=%q", exists, cur)
			}
			return nil, false, nil
		})
		if err != nil {
			t.Fatalf("EditHostsLocked under read-only dir failed: %v", err)
		}
	}
}
