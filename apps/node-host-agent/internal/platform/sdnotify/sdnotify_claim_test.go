// sdnotify_claim_test.go — tests for process NOTIFY_SOCKET ownership claim
// preventing agent/sdnotify and controllerhygiene/feeder WATCHDOG=1 collisions.
package sdnotify

import "testing"

func TestClaimProcessSocket(t *testing.T) {
	const sock = "/run/systemd/notify-test-claim"
	if IsProcessOwned(sock) {
		t.Fatal("unclaimed socket reported owned")
	}
	rel1 := ClaimProcessSocket(sock)
	if !IsProcessOwned(sock) {
		t.Fatal("claimed socket not reported owned")
	}
	rel2 := ClaimProcessSocket(sock)
	rel1()
	if !IsProcessOwned(sock) {
		t.Fatal("socket released while second holder still active")
	}
	rel1() // idempotent
	if !IsProcessOwned(sock) {
		t.Fatal("duplicate release decremented refcount")
	}
	rel2()
	if IsProcessOwned(sock) {
		t.Fatal("socket still reported owned after all holders released")
	}
}
