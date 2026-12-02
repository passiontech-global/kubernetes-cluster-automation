// checkreg_contract_test.go — the CheckReg row contract, proven
// against the live Modules table rather than a hand-maintained list:
// every row carries exactly one of Setup/CheckReg, every CheckReg has
// a non-empty Name (it becomes the kuberhealthy_check label value —
// ops contract) and a non-nil New (the constructor type itself is
// enforced at compile time — CheckReg.New is the typed
// func(*probefw.Deps) probefw.Check field, not `any`).
package registry

import (
	"slices"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// TestCheckRegContract walks every registry row: exactly one of
// Setup/CheckReg is set, and CheckReg rows are well-formed for the
// sweep that consumes them.
func TestCheckRegContract(t *testing.T) {
	for _, m := range Modules {
		t.Run(m.Name, func(t *testing.T) {
			switch {
			case m.Setup == nil && m.CheckReg == nil:
				t.Fatal("row has neither Setup nor CheckReg")
			case m.Setup != nil && m.CheckReg != nil:
				t.Fatal("row has both Setup and CheckReg — exactly one allowed")
			}
			if m.CheckReg == nil {
				return
			}
			if m.CheckReg.Name == "" {
				t.Fatal("CheckReg.Name is empty — it becomes the kuberhealthy_check label value")
			}
			// The row's module name doubles as the check name:
			// -modules selects checks by their kuberhealthy_check
			// label value and the predeclared queue series labels
			// match what an operator greps for — a row named
			// differently from its check would split that identity
			// for no gain.
			if m.Name != m.CheckReg.Name {
				t.Fatalf("module name %q != CheckReg.Name %q — check rows are named after the check",
					m.Name, m.CheckReg.Name)
			}
			// CheckReg.New's func type is enforced at compile time
			// now — a nil constructor is the only shape left that
			// could fail a sweep, so the contract pins non-nil.
			if m.CheckReg.New == nil {
				t.Fatal("CheckReg.New is nil — the row contributes nothing to the roster")
			}
		})
	}
}

// TestCheckRegSweepOrder pins the check roster order — the relative
// order of the health section's CheckReg rows in Modules is the
// cluster-health-probes sweep order verbatim (SetupModules collects
// in registry order), and that order is the ops contract the
// kuberhealthy checker Pods established. A reorder here reorders
// the sweep; this list is the migration-time checkDefs sequence
// kept as the explicit contract.
func TestCheckRegSweepOrder(t *testing.T) {
	want := []string{
		"dns-status-internal",
		"http-content-check",
		"pod-restarts",
		"pod-status-check",
		"resource-quota-check",
		"kcm-workqueue-watchdog",
		"operator-workqueue-watchdog",
		"stateful-masterless-services",
		"rabbitmq-suspended-listener",
		"localpv-stranded-pods",
		"olm-subscription-health",
		"scheduler-watchdog",
		"mesh-controlplane-watchdog",
		"node-hang-precordon",
		"linkerd-endpoint-sync",
		"scylla-cluster-health",
		"flux-helmrelease-retries",
		"percona-cluster-quorum",
		"cilium-bpf-map-pressure",
		"linkerd-protocol-detection-stall",
		"coredns-upstream",
		"cilium-node-ipam-exhaustion",
		"namespace-terminating-wedged",
		"argocd-app-stuck",
		"kargo-promotion-health",
		"rabbitmq-quorum-health",
		"dragonfly-replica-sync-storm",
		"image-pull-storm",
		"api-object-sprawl-report-gc",
		"cpu-steal-taint-sync",
		"cilium-missing-endpoint",
		"linkerd-h2-stream-guard",
		"cloudflared-tunnel-health",
		"liqo-tunnel-health",
		"konnectivity-tunnel-health",
		"postgres-wal-archive-guard",
		"scylla-compaction-schema-guard",
		"nats-jetstream-health",
		"keda-scaledobject-guard",
		"gateway-route-health",
		"controller-lease-guard",
		"pvc-resize-stall-guard",
		"endpointslice-zone-starvation",
		"linkerd-outlier-guard",
		"node-condition-sweeper",
		"onepassword-connect-sync-probe",
		"linkerd-sidecar-oom-guard",
		"cilium-datapath-map-guard",
		"cilium-l2-lease-guard",
		"observability-pipeline-guard",
		"apiserver-relist-storm-breaker",
		// The three gated gitops rows close out the roster —
		// they landed after the always-on sequence when checks first
		// became registry rows, so they stay last.
		"flux-kustomization-health",
		"workload-scale-flapping",
		"imagepull-secret-auditor",
		// argocd-agent-spin — the argocd-agent spin healer is the newest row.
		"argocd-agent-spin",
		// apiserver-node-reachability — the apiserver-dark detector is
		// the newest row; appended last so existing order is stable.
		"apiserver-node-reachability",
		// apf-selfheal-shield — the APF shield converge check;
		// appended after apiserver-node-reachability per the
		// self-healing wave's roster order.
		"apf-selfheal-shield",
		// The three L3 workload/drain unstickers close the roster.
		"statefulset-rollout-unstick",
		"daemonset-rollout-wedge",
		"cronjob-forbid-zombie",
		// The six self-healing wave-2 checks — appended after the
		// existing roster per the plan.
		"apiserver-write-storm-breaker",
		"critical-daemonset-starvation",
		"coredns-forward-saturation",
		"hpa-scaling-guard",
		"deployment-rollout-wedge",
		"subpath-config-drift",
		// Self-healing wave-3 checks — appended after the wave-2 roster.
		"service-selector-blackhole",
		"topology-spread-zone-deadlock",
		// Wave 4A checks — appended at end of healthRows.
		"admission-security-guard",
		// Wave 4B checks — appended at end of healthRows.
		"cilium-policy-bgp-guard",
		"service-traffic-policy-guard",
		"pvc-lifecycle-guard",
		"workload-admission-block-guard",
		// Wave 4C checks — appended at end of healthRows.
		"gitops-mass-prune-guard",
		"image-resilience-auditor",
		// Wave 5 checks — appended at end of healthRows.
		"volumesnapshot-lifecycle-guard",
		"dra-claim-wedge-guard",
		"pod-resize-wedge-guard",
		"ingress-nginx-retirement-guard",
		"workload-connection-skew-guard",
		// Wave 6 checks — appended at end of healthRows.
		"pvc-auto-expand",
		"oom-inplace-resize-guard",
		"netpol-egress-lockout-guard",
		"service-cidr-exhaustion-guard",
		"root-ca-drift-guard",
		"kms-secret-canary-guard",
		"crd-stored-versions-guard",
		"autoscaler-quota-posture-guard",
		"zone-gray-failure-guard",
		"init-container-wedge-guard",
		// Wave 7 standalone checks — appended at end of healthRows.
		"readiness-gate-wedge-guard",
		"scheduling-gate-wedge-guard",
		"workload-dangling-refs-guard",
		"service-lb-lifecycle-guard",
		"apiserver-admission-token-guard",
		"k8s-upgrade-gang-guard",
		"cluster-hygiene-guard",
		// Wave 8 standalone checks — appended at end of healthRows.
		"csi-stale-volume-inuse-guard",
		"autoscaler-runaway-breaker",
		"pod-terminating-sigkill-guard",
		"service-endpoints-hygiene-guard",
		"env-secret-config-drift",
		"cronjob-allow-runaway-guard",
		"apiserver-event-churn-guard",
		"kyverno-updaterequest-guard",
		// Wave 9 standalone checks — appended at end of healthRows.
		"kms-secret-migrator",
		"liveness-probe-cascade-guard",
		"cpu-cfs-throttle-guard",
		"autoscaler-nodeclaim-guard",
		"externaldns-health-guard",
		"argo-rollouts-guard",
		"flux-image-automation-guard",
		"distributed-csi-lock-guard",
		"datastore-wedge-guard",
		// Wave 10 standalone checks — appended at end of healthRows.
		"apf-quarantine-breaker",
		"k8s-version-skew-api-guard",
		"native-sidecar-health-guard",
		"workload-graceful-shutdown-auditor",
		"kube-proxy-sync-guard",
		"etcd-cluster-health-guard",
		"mounted-secret-reload-guard",
		// Wave 11 standalone checks — appended at end of healthRows.
		"multicluster-mesh-trust-guard",
		"crossplane-resilience-guard",
		"gpu-fleet-straggler-guard",
		// Wave 12 standalone checks — appended at end of healthRows.
		"ssa-field-manager-war-guard",
		"sa-token-cert-lifecycle-guard",
		"ai-training-gang-guard",
		"istio-ambient-envoy-guard",
		"volsync-dr-rpo-guard",
		"spot-termination-coord-guard",
		// Wave 13 standalone checks — appended at end of healthRows.
		"cilium-egress-gateway-guard",
		"vip-bgp-speaker-guard",
		"scheduler-preemption-storm-guard",
		"otel-collector-pipeline-guard",
		"ai-inference-lws-guard",
		"vault-secrets-sync-guard",
		"kubevirt-vmi-migration-guard",
		// Wave 14B standalone checks — appended at end of healthRows.
		"inference-pool-epp-guard",
		"kafka-connect-rebalance-guard",
		"workflow-compute-guard",
		"cloud-workload-identity-guard",
		"cloud-cni-nat-guard",
	}
	var got []string
	for _, m := range Modules {
		if m.CheckReg != nil {
			got = append(got, m.CheckReg.Name)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckReg sweep order = %v,\nwant %v", got, want)
	}
}

// TestSetupModulesCheckRegGate drives SetupModules over a synthetic
// CheckReg row plus a spy module that captures the Deps it was
// handed: a gated-off check row contributes nothing to
// Deps.CheckRegs (the roster never sees the check), an enabled one
// contributes exactly its registration.
func TestSetupModulesCheckRegGate(t *testing.T) {
	checkRow := shared.Module{
		Name:      "spy-check",
		GateEnv:   "TEST_CHECKREG_GATE",
		DefaultOn: true,
		CheckReg: &shared.CheckReg{
			Name: "spy-check",
			New:  func(*probefw.Deps) probefw.Check { return nil },
		},
	}
	var got []shared.CheckReg
	spy := shared.Module{
		Name:              "checkreg-spy",
		ConsumesCheckRegs: true,
		Setup: func(d shared.Deps) error {
			got = d.CheckRegs
			return nil
		},
	}

	t.Run("gated off contributes nothing", func(t *testing.T) {
		t.Setenv("TEST_CHECKREG_GATE", "false")
		got = nil
		m := testutil.NewStubManager()
		if err := SetupModules(testDeps(m), []shared.Module{checkRow, spy}); err != nil {
			t.Fatalf("SetupModules: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("gated-off check row contributed %d regs, want 0", len(got))
		}
	})

	t.Run("enabled contributes its reg", func(t *testing.T) {
		t.Setenv("TEST_CHECKREG_GATE", "true")
		got = nil
		m := testutil.NewStubManager()
		if err := SetupModules(testDeps(m), []shared.Module{checkRow, spy}); err != nil {
			t.Fatalf("SetupModules: %v", err)
		}
		if len(got) != 1 || got[0].Name != "spy-check" {
			t.Fatalf("CheckRegs = %+v, want exactly the spy-check reg", got)
		}
	})

	t.Run("non-consumer rows get a nil roster", func(t *testing.T) {
		t.Setenv("TEST_CHECKREG_GATE", "true")
		var plain []shared.CheckReg
		plainSpy := shared.Module{
			Name: "plain-spy",
			Setup: func(d shared.Deps) error {
				plain = d.CheckRegs
				return nil
			},
		}
		m := testutil.NewStubManager()
		if err := SetupModules(testDeps(m), []shared.Module{checkRow, spy, plainSpy}); err != nil {
			t.Fatalf("SetupModules: %v", err)
		}
		if plain != nil {
			t.Fatalf("non-consumer CheckRegs = %+v, want nil", plain)
		}
	})
}
