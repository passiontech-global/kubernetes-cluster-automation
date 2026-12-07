// reboot_nonce_test.go — tests for persisted at-most-once reboot nonce ledger.
package hoststate

import (
	"fmt"
	"path/filepath"
	"testing"
)

func TestRebootNoncePersistenceAndReplayGuard(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	st := New(dir, "", nil, nil)

	if st.HasRebootNonce("nonce-1") {
		t.Fatal("HasRebootNonce(nonce-1) = true before claim")
	}
	claimed, err := st.ClaimRebootNonce("nonce-1")
	if err != nil || !claimed {
		t.Fatalf("ClaimRebootNonce(nonce-1) = (%v, %v), want (true, nil)", claimed, err)
	}
	if !st.HasRebootNonce("nonce-1") {
		t.Fatal("HasRebootNonce(nonce-1) = false after claim")
	}

	// Same store rejects replay.
	claimed, err = st.ClaimRebootNonce("nonce-1")
	if err != nil || claimed {
		t.Fatalf("replay ClaimRebootNonce(nonce-1) = (%v, %v), want (false, nil)", claimed, err)
	}

	// Fresh store reading the persisted file also rejects replay.
	st2 := New(dir, "", nil, nil)
	if !st2.HasRebootNonce("nonce-1") {
		t.Fatal("fresh store HasRebootNonce(nonce-1) = false, want true")
	}
	claimed, err = st2.ClaimRebootNonce("nonce-1")
	if err != nil || claimed {
		t.Fatalf("fresh store ClaimRebootNonce(nonce-1) = (%v, %v), want (false, nil)", claimed, err)
	}

	// Invalid nonces fail closed.
	for _, bad := range []string{"", "   ", "bad\nnonce"} {
		if claimed, err := st.ClaimRebootNonce(bad); err == nil || claimed {
			t.Fatalf("ClaimRebootNonce(%q) = (%v, %v), want (false, err)", bad, claimed, err)
		}
	}

	// History cap keeps most recent maxRecordedRebootNonces entries.
	for i := range maxRecordedRebootNonces + 10 {
		n := fmt.Sprintf("nonce-seq-%03d", i)
		c, cerr := st2.ClaimRebootNonce(n)
		if cerr != nil || !c {
			t.Fatalf("ClaimRebootNonce(%s) = (%v, %v)", n, c, cerr)
		}
	}
	st3 := New(dir, "", nil, nil)
	if !st3.HasRebootNonce(fmt.Sprintf("nonce-seq-%03d", maxRecordedRebootNonces+9)) {
		t.Fatal("newest nonce missing after cap trim")
	}
}
