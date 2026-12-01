// hostsblock_test.go — unit tests for shared /etc/hosts managed-block
// upsert, dual-marker removal, and tail-block unterminated rescue.
package fileconf

import "testing"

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
