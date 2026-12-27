// goaway_audit_test.go — Wave 3 P1 #1 realistic fixture tests for
// kube-apiserver --goaway-chance HA posture audit.
package apiserver_test

import (
	"context"
	"strings"
	"testing"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/apiserver"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
)

func TestParseAPIServerGoawayFlag(t *testing.T) {
	cases := []struct {
		name         string
		argv         []string
		wantSet      bool
		wantChance   float64
		wantDisabled bool
	}{
		{
			name:         "absent_defaults_disabled",
			argv:         []string{"kube-apiserver", "--secure-port=6443"},
			wantSet:      false,
			wantChance:   0,
			wantDisabled: true,
		},
		{
			name:         "explicit_zero_equals_disabled",
			argv:         []string{"kube-apiserver", "--goaway-chance=0"},
			wantSet:      true,
			wantChance:   0,
			wantDisabled: true,
		},
		{
			name:         "explicit_zero_two_arg_disabled",
			argv:         []string{"kube-apiserver", "--goaway-chance", "0.0"},
			wantSet:      true,
			wantChance:   0,
			wantDisabled: true,
		},
		{
			name:         "positive_probability_enabled",
			argv:         []string{"kube-apiserver", "--goaway-chance=0.001"},
			wantSet:      true,
			wantChance:   0.001,
			wantDisabled: false,
		},
		{
			name:         "positive_two_arg_enabled",
			argv:         []string{"kube-apiserver", "--goaway-chance", "0.005"},
			wantSet:      true,
			wantChance:   0.005,
			wantDisabled: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := apiserver.ParseAPIServerGoawayFlag(tc.argv)
			if got.Set != tc.wantSet || got.Chance != tc.wantChance || got.Disabled != tc.wantDisabled {
				t.Fatalf("ParseAPIServerGoawayFlag(%v) = %+v, want Set=%v Chance=%v Disabled=%v",
					tc.argv, got, tc.wantSet, tc.wantChance, tc.wantDisabled)
			}
		})
	}
}

func TestGoawayAuditHAControlPlaneObserveOnly(t *testing.T) {
	t.Run("ha_missing_goaway_chance_emits_metric_log_and_event_without_restart", func(t *testing.T) {
		e := fixture(t)
		cs := fake.NewClientset()
		e.H.Cfg.KubeClient = cs
		e.H.Cfg.NodeName = "ctl-01"
		e.H.Cfg.Hub.PeerAPI = "10.0.0.2:6443"
		plantAuditAPIServerProc(t, e.Proc, "501",
			"/var/lib/k0s/bin/kube-apiserver",
			"--secure-port=6443",
			"--enable-admission-plugins=NodeRestriction",
		)

		chk := cdepstest.Check[*apiserver.GoawayAuditCheck](e.H, cdeps.CheckGoawayAudit)
		chk.Run(context.Background())

		if got := promtest.ToFloat64(e.H.ApiserverGoawayChanceMissing); got != 1 {
			t.Fatalf("ApiserverGoawayChanceMissing = %v, want 1", got)
		}
		if got := promtest.ToFloat64(e.H.ApiserverGoawayChance); got != 0 {
			t.Fatalf("ApiserverGoawayChance = %v, want 0", got)
		}
		if !strings.Contains(e.LogLines(), "--goaway-chance disabled") {
			t.Fatalf("expected warning log for missing --goaway-chance:\n%s", e.LogLines())
		}
		if e.RstN() != 0 {
			t.Fatalf("observe-only check must never restart k0scontroller, got %v", e.Rst)
		}
		evs, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(evs.Items) != 1 || evs.Items[0].Reason != "APIServerGoawayChanceDisabled" || evs.Items[0].Type != corev1.EventTypeWarning {
			t.Fatalf("unexpected events: %+v", evs.Items)
		}
	})

	t.Run("ha_via_two_lb_servers_explicit_zero_flagged", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Hub.PeerAPI = ""
		e.H.Cfg.TotalControllers = 0
		e.H.Cfg.CCMLeaseLoss.Servers = []watchdogconf.APIBackend{
			{Name: "ctl-01", Addr: "10.0.0.1:6443"},
			{Name: "ctl-02", Addr: "10.0.0.2:6443"},
		}
		plantAuditAPIServerProc(t, e.Proc, "502",
			"/var/lib/k0s/bin/kube-apiserver",
			"--goaway-chance=0",
		)

		cdepstest.Check[*apiserver.GoawayAuditCheck](e.H, cdeps.CheckGoawayAudit).Run(context.Background())

		if got := promtest.ToFloat64(e.H.ApiserverGoawayChanceMissing); got != 1 {
			t.Fatalf("ApiserverGoawayChanceMissing = %v, want 1", got)
		}
	})

	t.Run("ha_positive_goaway_chance_ok", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Hub.PeerAPI = "10.0.0.2:6443"
		plantAuditAPIServerProc(t, e.Proc, "503",
			"/var/lib/k0s/bin/kube-apiserver",
			"--goaway-chance=0.001",
		)

		cdepstest.Check[*apiserver.GoawayAuditCheck](e.H, cdeps.CheckGoawayAudit).Run(context.Background())

		if got := promtest.ToFloat64(e.H.ApiserverGoawayChanceMissing); got != 0 {
			t.Fatalf("ApiserverGoawayChanceMissing = %v, want 0", got)
		}
		if got := promtest.ToFloat64(e.H.ApiserverGoawayChance); got != 0.001 {
			t.Fatalf("ApiserverGoawayChance = %v, want 0.001", got)
		}
		if strings.Contains(e.LogLines(), "--goaway-chance") {
			t.Fatalf("unexpected warning log when --goaway-chance=0.001:\n%s", e.LogLines())
		}
	})

	t.Run("single_controller_not_flagged", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Hub.PeerAPI = ""
		e.H.Cfg.TotalControllers = 1
		plantAuditAPIServerProc(t, e.Proc, "504",
			"/var/lib/k0s/bin/kube-apiserver",
			"--goaway-chance=0",
		)

		cdepstest.Check[*apiserver.GoawayAuditCheck](e.H, cdeps.CheckGoawayAudit).Run(context.Background())

		if got := promtest.ToFloat64(e.H.ApiserverGoawayChanceMissing); got != 0 {
			t.Fatalf("single-controller should not flag ApiserverGoawayChanceMissing, got %v", got)
		}
	})
}
