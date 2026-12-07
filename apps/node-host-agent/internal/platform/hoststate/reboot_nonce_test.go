// reboot_nonce_test.go — tests for persisted at-most-once reboot nonce ledger.
package hoststate

import (
	"fmt"
	"os"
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

func TestClaimRebootNonceFailsClosedOnPersistError(t *testing.T) {
	// Make s.Dir a regular file so os.MkdirAll fails.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := New(blocker, "", nil, nil)
	claimed, err := st.ClaimRebootNonce("nonce-fail")
	if err == nil || claimed {
		t.Fatalf("ClaimRebootNonce on bad dir = (%v, %v), want (false, error)", claimed, err)
	}
	if st.HasRebootNonce("nonce-fail") {
		t.Fatal("nonce remained in RAM mirror after persistence failure")
	}

	// Also verify WriteFileAtomic failure rolls back RAM mirror (read-only dir when non-root).
	roDir := filepath.Join(t.TempDir(), "ro")
	if err := os.MkdirAll(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(roDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })
		stRO := New(roDir, "", nil, nil)
		claimed, err := stRO.ClaimRebootNonce("nonce-ro")
		if err == nil || claimed {
			t.Fatalf("ClaimRebootNonce on read-only dir = (%v, %v), want (false, error)", claimed, err)
		}
		if stRO.HasRebootNonce("nonce-ro") {
			t.Fatal("nonce remained in RAM mirror after WriteFileAtomic failure")
		}
	}
}
