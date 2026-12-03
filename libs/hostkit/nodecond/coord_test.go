package nodecond_test

import (
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestCoordConstantsAndParseKuredLockNodeID(t *testing.T) {
	t.Parallel()
	if nodecond.LocalRemediationLease != 3*time.Minute {
		t.Fatalf("LocalRemediationLease = %v, want 3m", nodecond.LocalRemediationLease)
	}
	if nodecond.KuredHealTTL != 10*time.Minute {
		t.Fatalf("KuredHealTTL = %v, want 10m", nodecond.KuredHealTTL)
	}
	if nodecond.LocalRemediationReason != "L1SelfHeal" {
		t.Fatalf("LocalRemediationReason = %q, want L1SelfHeal", nodecond.LocalRemediationReason)
	}

	cases := []struct {
		raw    string
		wantID string
		wantOK bool
	}{
		{"", "", false},
		{"   ", "", false},
		{`{"nodeID":"w1"}`, "w1", true},
		{`{"nodeId":"w1"}`, "w1", true},
		{`{"nodeid":"w1"}`, "w1", true},
		{`{"NODEID":"w1"}`, "w1", true},
		{`{"nodeID":"w1","extra":1}`, "w1", true},
		{"w1", "w1", true},
		{"  w1  ", "w1", true},
		{`{"nodeID":""}`, "", false},
		{`{"other":"x"}`, "", false},
		{`{not-valid-json`, "", false},
		{"not-json{", "", false},
		{"two words", "", false},
	}
	for _, tc := range cases {
		id, ok := nodecond.ParseKuredLockNodeID(tc.raw)
		if id != tc.wantID || ok != tc.wantOK {
			t.Fatalf("ParseKuredLockNodeID(%q) = (%q, %v), want (%q, %v)",
				tc.raw, id, ok, tc.wantID, tc.wantOK)
		}
	}
}
