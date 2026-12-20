package cilium

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// Each datapath signature breaching fails the check and emits its
// reason series; a clean vector passes; a query failure is
// inconclusive (carry-forward, Infra) rather than "healthy".
func TestCiliumDatapathMapGuard(t *testing.T) {
	t.Run("breach flags reasons", func(t *testing.T) {
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "bpf_map_ops") ||
				strings.Contains(query, "unreachable_health") {
				return []probetest.PromTestSample{{Labels: map[string]string{}, Value: 1}}
			}
			return nil
		})
		p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
		chkPCiliumDatapathMapCheck := NewCiliumDatapathMapGuardCheck(p).(*probefw.ManagedCheck)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		chk := chkPCiliumDatapathMapCheck
		res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if res.Pass {
			t.Fatal("breached signatures must fail the check")
		}
		for _, r := range []string{"bpf_map_ops_fail", "unreachable_health_endpoints"} {
			if !ciliumDatapathDegradedGauge.DeleteLabelValues(r) {
				t.Fatalf("missing degraded series for %s", r)
			}
		}
		if ciliumDatapathDegradedGauge.DeleteLabelValues("endpoint_regeneration_fail") {
			t.Fatal("clean signature flagged degraded")
		}
	})

	t.Run("clean passes", func(t *testing.T) {
		srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })
		p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
		chkPCiliumDatapathMapCheck := NewCiliumDatapathMapGuardCheck(p).(*probefw.ManagedCheck)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		res := probetest.Drive(t, t.Context(), p, chkPCiliumDatapathMapCheck)
		if !res.Pass {
			t.Fatalf("clean datapath must pass: %+v", res)
		}
	})
}

// A query failure is inconclusive, not healthy: the check reports
// Infra and carries the previous gauge value forward; on the
// FIRST-EVER failure there is nothing to carry and nothing may be
// emitted.
func TestCiliumDatapathMapGuardQueryFailureCarryForward(t *testing.T) {
	testutil.CleanupMetric(t, ciliumDatapathDegradedGauge, "bpf_map_ops_fail")
	dead := prometheusDeadServer(t)

	t.Run("first-ever failure — infra, no emit", func(t *testing.T) {
		p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
		chkPCiliumDatapathMapCheck := NewCiliumDatapathMapGuardCheck(p).(*probefw.ManagedCheck)
		p.Cfg.HTTPContent.URL = dead
		p.HTTPClient = http.DefaultClient
		res := probetest.Drive(t, t.Context(), p, chkPCiliumDatapathMapCheck)
		if res.Pass {
			t.Fatalf("failed queries must not read healthy: %+v", res)
		}
		if ciliumDatapathDegradedGauge.DeleteLabelValues("bpf_map_ops_fail") {
			t.Fatal("emitted a degraded series from a failed query")
		}
	})

	t.Run("carried forward after a breach", func(t *testing.T) {
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "bpf_map_ops") {
				return []probetest.PromTestSample{{Labels: map[string]string{}, Value: 1}}
			}
			return nil
		})
		p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
		chkPCiliumDatapathMapCheck := NewCiliumDatapathMapGuardCheck(p).(*probefw.ManagedCheck)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		chk := chkPCiliumDatapathMapCheck
		if res := probetest.Drive(t, t.Context(), chk.Deps(), chk); res.Pass {
			t.Fatalf("breach must fail: %+v", res)
		}

		// Prometheus goes away — the previous gauge value must hold.
		p.Cfg.HTTPContent.URL = dead
		p.HTTPClient = http.DefaultClient
		res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if res.Pass {
			t.Fatalf("query outage must be Infra, not healthy: %+v", res)
		}
		m := probetest.FindMetric(t, "node_automation_cilium_datapath_degraded",
			map[string]string{"reason": "bpf_map_ops_fail"})
		if m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatal("degraded series dropped during the query outage — carry-forward broken")
		}
	})
}

// prometheusDeadServer returns the URL of a closed httptest server —
// every PromQuery against it fails at the transport layer.
func prometheusDeadServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()
	return url
}

func TestCiliumDatapathMapGuardDropReasons(t *testing.T) {
	positives := []string{
		"No mapping for NAT masquerade",
		"CT: Map insertion failed",
		"SNAT port exhaustion",
		"conntrack table full",
		"NAT table full",
	}
	negatives := []string{
		"select",
		"packet",
		"rejected",
		"sctp",
		"direction",
		"Invalid packet",
		"Policy denied",
	}

	// 1. Validate PromQL regex escaping and RE2 matching directly from
	// the issued query, and reject false-positive negatives in Run().
	t.Run("negatives do not trigger and PromQL RE2 is properly escaped", func(t *testing.T) {
		testutil.CleanupMetric(t, ciliumDatapathDegradedGauge, "nat_ct_map_exhaustion")
		testutil.CleanupMetric(t, ciliumDatapathDegradedGauge, "invalid_identity_drops")
		var dropQuery string
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "cilium_drop_count_total") {
				dropQuery = query
				var samples []probetest.PromTestSample
				for _, r := range negatives {
					samples = append(samples, probetest.PromTestSample{
						Labels: map[string]string{"node": "n1", "reason": r}, Value: 5,
					})
				}
				return samples
			}
			return nil
		})
		p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
		chkPCiliumDatapathMapCheck := NewCiliumDatapathMapGuardCheck(p).(*probefw.ManagedCheck)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		res := probetest.Drive(t, t.Context(), p, chkPCiliumDatapathMapCheck)
		if !res.Pass {
			t.Fatalf("unrelated drop reasons must not fail the check: %+v", res)
		}

		// Extract reason=~"..." from PromQL and unquote as PromQL double-quoted string.
		const prefix = `reason=~`
		idx := strings.Index(dropQuery, prefix)
		if idx < 0 {
			t.Fatalf("drop query missing reason=~ matcher: %q", dropQuery)
		}
		rest := dropQuery[idx+len(prefix):]
		end := strings.IndexByte(rest[1:], '"')
		if end < 0 {
			t.Fatalf("unterminated reason=~ matcher in %q", dropQuery)
		}
		unquoted, err := strconv.Unquote(rest[:end+2])
		if err != nil {
			t.Fatalf("unquote PromQL matcher %q: %v", rest[:end+2], err)
		}
		promRE, err := regexp.Compile("^(?:" + unquoted + ")$")
		if err != nil {
			t.Fatalf("compile extracted PromQL regex %q: %v", unquoted, err)
		}
		for _, pos := range positives {
			if !promRE.MatchString(pos) {
				t.Errorf("PromQL regex %q failed to match %q", unquoted, pos)
			}
		}
		for _, neg := range negatives {
			if promRE.MatchString(neg) {
				t.Errorf("PromQL regex %q falsely matched %q", unquoted, neg)
			}
		}
	})

	// 2. Each positive NAT/CT drop reason with rate > 1 flags nat_ct_map_exhaustion.
	for _, pos := range positives {
		t.Run("positive_"+pos, func(t *testing.T) {
			testutil.CleanupMetric(t, ciliumDatapathDegradedGauge, "nat_ct_map_exhaustion")
			srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
				if strings.Contains(query, "cilium_drop_count_total") {
					return []probetest.PromTestSample{{
						Labels: map[string]string{"node": "n1", "reason": pos}, Value: 2,
					}}
				}
				return nil
			})
			p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
			chkPCiliumDatapathMapCheck := NewCiliumDatapathMapGuardCheck(p).(*probefw.ManagedCheck)
			p.Cfg.HTTPContent.URL = srv.URL
			p.HTTPClient = srv.Client()
			res := probetest.Drive(t, t.Context(), p, chkPCiliumDatapathMapCheck)
			if res.Pass {
				t.Fatalf("NAT/CT drop reason %q (>1) must fail the check", pos)
			}
			m := probetest.FindMetric(t, "node_automation_cilium_datapath_degraded",
				map[string]string{"reason": "nat_ct_map_exhaustion"})
			if m == nil || m.GetGauge().GetValue() != 1 {
				t.Fatalf("missing nat_ct_map_exhaustion gauge for %q", pos)
			}
		})
	}

	// 3. invalid_identity_drops sums "Invalid identity" + "Unknown L3 target address" (>1 vs <=1).
	t.Run("invalid_identity_drops threshold", func(t *testing.T) {
		testutil.CleanupMetric(t, ciliumDatapathDegradedGauge, "invalid_identity_drops")
		val := 0.4
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "cilium_drop_count_total") {
				return []probetest.PromTestSample{
					{Labels: map[string]string{"node": "n1", "reason": "Invalid identity"}, Value: val},
					{Labels: map[string]string{"node": "n2", "reason": "Unknown L3 target address"}, Value: val},
				}
			}
			return nil
		})
		p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
		chkPCiliumDatapathMapCheck := NewCiliumDatapathMapGuardCheck(p).(*probefw.ManagedCheck)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		chk := chkPCiliumDatapathMapCheck
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("sum 0.8 <= 1 must pass: %+v", res)
		}
		val = 0.6
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("sum 1.2 > 1 must fail invalid_identity_drops")
		}
	})
}

func makeCiliumWorkersAndAgents(count int) ([]runtime.Object, []*corev1.Pod) {
	objs := make([]runtime.Object, 0, count*2)
	pods := make([]*corev1.Pod, 0, count)
	for i := range count {
		name := fmt.Sprintf("w%d", i+1)
		objs = append(objs, probetest.ReadyWorkerNode(name, "", 0, false))
		ap := ciliumAgentPod(name, time.Hour)
		objs = append(objs, ap)
		pods = append(pods, ap)
	}
	return objs, pods
}

func makeEstablishedBGPConfig(node string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "cilium.io/v2",
			"kind":       "CiliumBGPNodeConfig",
			"metadata": map[string]any{
				"name": node,
			},
			"status": map[string]any{
				"bgpInstances": []any{
					map[string]any{
						"localASN": int64(64512),
						"peers": []any{
							map[string]any{
								"peerAddress":  "10.0.0.1",
								"sessionState": "established",
							},
						},
					},
				},
			},
		},
	}
}

func TestCiliumDatapathQueriesUseNodeGrouping(t *testing.T) {
	if !strings.Contains(ciliumDatapathQueries[0].query, "sum by (node)") {
		t.Fatalf("bpf_map_ops_fail query must aggregate sum by (node), got %q", ciliumDatapathQueries[0].query)
	}
	if !strings.Contains(ciliumDatapathQueries[1].query, "sum by (node)") {
		t.Fatalf("endpoint_regeneration_fail query must aggregate sum by (node), got %q", ciliumDatapathQueries[1].query)
	}
}

func TestCiliumDatapathHealDefaultOffAndOptInSustainedSingleNode(t *testing.T) {
	testutil.CleanupMetric(t, ciliumDatapathDegradedGauge, "endpoint_regeneration_fail", "invalid_identity_drops")

	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "endpoint_regeneration_total") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"node": "w1"},
				Value:  1,
			}}
		}
		return nil
	})

	// 1. Default OFF: 3 consecutive sweeps on 1 of 8 Ready workers -> 0 restarts.
	objsOff, _ := makeCiliumWorkersAndAgents(8)
	csOff := fake.NewSimpleClientset(objsOff...)
	dOff := probetest.NewDeps(csOff, probetest.OpDyn())
	dOff.Cfg.HTTPContent.URL = srv.URL
	dOff.HTTPClient = srv.Client()
	chkOff := NewCiliumDatapathMapGuardCheck(dOff)
	for step := range 3 {
		probetest.FreezeNow(dOff, now.Add(time.Duration(step)*5*time.Minute))
		_ = probetest.Drive(t, t.Context(), dOff, chkOff)
	}
	if _, err := csOff.CoreV1().Pods("kube-system").Get(t.Context(), "cilium-w1", metav1.GetOptions{}); err != nil {
		t.Fatalf("opt-in default=false must not delete cilium-w1, got err=%v", err)
	}

	// 2. Opt-in ENABLED: sweeps 1 & 2 do NOT delete; sweep 3 (>=3 consecutive) gracefully deletes w1 with UID precondition;
	// 1h cooldown prevents re-delete on recreated pod within 1h.
	t.Setenv(EnvCiliumDatapathHealEnabled, "true")
	objsOn, _ := makeCiliumWorkersAndAgents(8)
	csOn := fake.NewSimpleClientset(objsOn...)
	var deletedUID string
	csOn.PrependReactor("delete", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		da := a.(k8stesting.DeleteAction)
		if opts := da.GetDeleteOptions(); opts.Preconditions != nil && opts.Preconditions.UID != nil {
			deletedUID = string(*opts.Preconditions.UID)
		}
		return false, nil, nil
	})
	dOn := probetest.NewDeps(csOn, probetest.OpDyn())
	dOn.Cfg.HTTPContent.URL = srv.URL
	dOn.HTTPClient = srv.Client()
	chkOn := NewCiliumDatapathMapGuardCheck(dOn)

	// Sweep 1 & 2: below >=3 threshold -> pod stays alive.
	for step := range 2 {
		probetest.FreezeNow(dOn, now.Add(time.Duration(step)*5*time.Minute))
		_ = probetest.Drive(t, t.Context(), dOn, chkOn)
		if _, err := csOn.CoreV1().Pods("kube-system").Get(t.Context(), "cilium-w1", metav1.GetOptions{}); err != nil {
			t.Fatalf("sweep %d (<3) must not delete cilium-w1, got err=%v", step+1, err)
		}
	}

	// Sweep 3: >=3 sustained sweeps -> deletes cilium-w1 with UID precondition.
	probetest.FreezeNow(dOn, now.Add(10*time.Minute))
	_ = probetest.Drive(t, t.Context(), dOn, chkOn)
	if _, err := csOn.CoreV1().Pods("kube-system").Get(t.Context(), "cilium-w1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("sweep 3 must delete cilium-w1, got err=%v", err)
	}
	if deletedUID != "uid-cilium-w1" {
		t.Fatalf("expected UID precondition uid-cilium-w1, got %q", deletedUID)
	}

	// Recreate cilium-w1 and run 3 more sweeps inside 1h cooldown -> 1h per-node cooldown blocks repeat restart.
	recreated := ciliumAgentPod("w1", time.Minute)
	recreated.UID = "uid-cilium-w1-new"
	_, _ = csOn.CoreV1().Pods("kube-system").Create(t.Context(), recreated, metav1.CreateOptions{})
	for step := range 3 {
		probetest.FreezeNow(dOn, now.Add(30*time.Minute+time.Duration(step)*5*time.Minute))
		_ = probetest.Drive(t, t.Context(), dOn, chkOn)
	}
	if _, err := csOn.CoreV1().Pods("kube-system").Get(t.Context(), "cilium-w1", metav1.GetOptions{}); err != nil {
		t.Fatalf("1h per-node cooldown must prevent second delete of recreated pod, got err=%v", err)
	}
}

func TestCiliumDatapathHealVetosBlastRadiusSoleVIPAndMultiNode(t *testing.T) {
	testutil.CleanupMetric(t, ciliumDatapathDegradedGauge, "endpoint_regeneration_fail", "invalid_identity_drops")
	t.Setenv(EnvCiliumDatapathHealEnabled, "true")

	now := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)

	// 1. Blast-radius <15% guard: 5 nodes total -> 1/5 = 20% >= 15% -> VETO restart.
	srvOne, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "endpoint_regeneration_total") {
			return []probetest.PromTestSample{{Labels: map[string]string{"node": "w1"}, Value: 1}}
		}
		return nil
	})
	objs5, _ := makeCiliumWorkersAndAgents(5)
	cs5 := fake.NewSimpleClientset(objs5...)
	d5 := probetest.NewDeps(cs5, probetest.OpDyn())
	d5.Cfg.HTTPContent.URL = srvOne.URL
	d5.HTTPClient = srvOne.Client()
	chk5 := NewCiliumDatapathMapGuardCheck(d5)
	for step := range 3 {
		probetest.FreezeNow(d5, now.Add(time.Duration(step)*5*time.Minute))
		_ = probetest.Drive(t, t.Context(), d5, chk5)
	}
	if _, err := cs5.CoreV1().Pods("kube-system").Get(t.Context(), "cilium-w1", metav1.GetOptions{}); err != nil {
		t.Fatalf("<15%% blast-radius guard must block delete on 5-node cluster, got err=%v", err)
	}

	// 2. Control-plane node skipped even with >=8 nodes and sustained errors.
	objsCP, _ := makeCiliumWorkersAndAgents(8)
	objsCP[0].(*corev1.Node).Labels = map[string]string{"node-role.kubernetes.io/control-plane": ""}
	csCP := fake.NewSimpleClientset(objsCP...)
	dCP := probetest.NewDeps(csCP, probetest.OpDyn())
	dCP.Cfg.HTTPContent.URL = srvOne.URL
	dCP.HTTPClient = srvOne.Client()
	chkCP := NewCiliumDatapathMapGuardCheck(dCP)
	for step := range 3 {
		probetest.FreezeNow(dCP, now.Add(time.Duration(step)*5*time.Minute))
		_ = probetest.Drive(t, t.Context(), dCP, chkCP)
	}
	if _, err := csCP.CoreV1().Pods("kube-system").Get(t.Context(), "cilium-w1", metav1.GetOptions{}); err != nil {
		t.Fatalf("control-plane node must NOT be restarted, got err=%v", err)
	}

	// 3. Sole active L2 VIP Lease holder -> VETO restart.
	objsL2, _ := makeCiliumWorkersAndAgents(8)
	l2Lease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cilium-l2announce-vip-apps"},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity:       ptr.To("w1"),
			LeaseDurationSeconds: ptr.To(int32(30)),
			RenewTime:            &metav1.MicroTime{Time: now.Add(15 * time.Minute)},
		},
	}
	csL2 := fake.NewSimpleClientset(append(objsL2, l2Lease)...)
	dL2 := probetest.NewDeps(csL2, probetest.OpDyn())
	dL2.Cfg.HTTPContent.URL = srvOne.URL
	dL2.HTTPClient = srvOne.Client()
	chkL2 := NewCiliumDatapathMapGuardCheck(dL2)
	for step := range 3 {
		probetest.FreezeNow(dL2, now.Add(time.Duration(step)*5*time.Minute))
		_ = probetest.Drive(t, t.Context(), dL2, chkL2)
	}
	if _, err := csL2.CoreV1().Pods("kube-system").Get(t.Context(), "cilium-w1", metav1.GetOptions{}); err != nil {
		t.Fatalf("sole active L2 VIP holder must NOT be restarted, got err=%v", err)
	}

	// 4. Sole active BGP speaker -> VETO restart; redundant BGP peers -> restart allowed.
	objsBGP, _ := makeCiliumWorkersAndAgents(8)
	csBGPSole := fake.NewSimpleClientset(objsBGP...)
	dBGPSole := probetest.NewDeps(csBGPSole, probetest.OpDyn(makeEstablishedBGPConfig("w1")))
	dBGPSole.Cfg.HTTPContent.URL = srvOne.URL
	dBGPSole.HTTPClient = srvOne.Client()
	chkBGPSole := NewCiliumDatapathMapGuardCheck(dBGPSole)
	for step := range 3 {
		probetest.FreezeNow(dBGPSole, now.Add(time.Duration(step)*5*time.Minute))
		_ = probetest.Drive(t, t.Context(), dBGPSole, chkBGPSole)
	}
	if _, err := csBGPSole.CoreV1().Pods("kube-system").Get(t.Context(), "cilium-w1", metav1.GetOptions{}); err != nil {
		t.Fatalf("sole active BGP speaker must NOT be restarted, got err=%v", err)
	}

	objsBGPMulti, _ := makeCiliumWorkersAndAgents(8)
	csBGPMulti := fake.NewSimpleClientset(objsBGPMulti...)
	dBGPMulti := probetest.NewDeps(csBGPMulti, probetest.OpDyn(makeEstablishedBGPConfig("w1"), makeEstablishedBGPConfig("w2")))
	dBGPMulti.Cfg.HTTPContent.URL = srvOne.URL
	dBGPMulti.HTTPClient = srvOne.Client()
	chkBGPMulti := NewCiliumDatapathMapGuardCheck(dBGPMulti)
	for step := range 3 {
		probetest.FreezeNow(dBGPMulti, now.Add(time.Duration(step)*5*time.Minute))
		_ = probetest.Drive(t, t.Context(), dBGPMulti, chkBGPMulti)
	}
	if _, err := csBGPMulti.CoreV1().Pods("kube-system").Get(t.Context(), "cilium-w1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("node with redundant BGP peer w2 SHOULD restart safely, got err=%v", err)
	}

	// 5. >=2 nodes simultaneous errors -> VETO restart AND escalate via heal.Escalate!
	var escMu sync.Mutex
	var escEvts []heal.EscalationEvent
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.UnmarshalRead(r.Body, &ev) == nil {
			escMu.Lock()
			escEvts = append(escEvts, ev)
			escMu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	srvTwo, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "endpoint_regeneration_total") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "w1"}, Value: 1},
				{Labels: map[string]string{"node": "w2"}, Value: 1},
			}
		}
		return nil
	})
	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}
	objsMulti, _ := makeCiliumWorkersAndAgents(8)
	csMulti := fake.NewSimpleClientset(objsMulti...)
	dMulti := probetest.NewDeps(csMulti, probetest.OpDyn())
	dMulti.Policy = pol
	dMulti.Cfg.HTTPContent.URL = srvTwo.URL
	dMulti.HTTPClient = srvTwo.Client()
	chkMulti := NewCiliumDatapathMapGuardCheck(dMulti)
	for step := range 3 {
		probetest.FreezeNow(dMulti, now.Add(time.Duration(step)*5*time.Minute))
		_ = probetest.Drive(t, t.Context(), dMulti, chkMulti)
	}
	pol.ShutdownEscalation(context.Background())

	for _, name := range []string{"cilium-w1", "cilium-w2"} {
		if _, err := csMulti.CoreV1().Pods("kube-system").Get(t.Context(), name, metav1.GetOptions{}); err != nil {
			t.Fatalf("multi-node error must VETO restarts (%s kept), got err=%v", name, err)
		}
	}
	escMu.Lock()
	defer escMu.Unlock()
	if len(escEvts) != 1 || escEvts[0].GuardrailReason != "cilium_datapath_multi_node_veto" {
		t.Fatalf("expected 1 multi-node veto escalation, got %+v", escEvts)
	}
}

func TestCiliumDatapathHealRespectsDryRunAndMaintenance(t *testing.T) {
	testutil.CleanupMetric(t, ciliumDatapathDegradedGauge, "invalid_identity_drops")
	t.Setenv(EnvCiliumDatapathHealEnabled, "true")

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	srvID, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "cilium_drop_count_total") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"node": "w1", "reason": "Invalid identity"},
				Value:  3,
			}}
		}
		return nil
	})

	// DRY_RUN=true -> 0 deletes after 3 sustained sweeps of invalid_identity_drops.
	objsDry, _ := makeCiliumWorkersAndAgents(8)
	csDry := fake.NewSimpleClientset(objsDry...)
	polDry := heal.NewPolicy()
	polDry.ConfigureDryRun(true, nil)
	dDry := probetest.NewDeps(csDry, probetest.OpDyn())
	dDry.Policy = polDry
	dDry.Cfg.HTTPContent.URL = srvID.URL
	dDry.HTTPClient = srvID.Client()
	chkDry := NewCiliumDatapathMapGuardCheck(dDry)
	for step := range 3 {
		probetest.FreezeNow(dDry, now.Add(time.Duration(step)*5*time.Minute))
		_ = probetest.Drive(t, t.Context(), dDry, chkDry)
	}
	if _, err := csDry.CoreV1().Pods("kube-system").Get(t.Context(), "cilium-w1", metav1.GetOptions{}); err != nil {
		t.Fatalf("DRY_RUN must preserve cilium-w1, got err=%v", err)
	}

	// Node maintenance cordon on w1 -> ScopeNode blocks delete.
	objsMaint, _ := makeCiliumWorkersAndAgents(8)
	objsMaint[0].(*corev1.Node).Spec.Unschedulable = true
	csMaint := fake.NewSimpleClientset(objsMaint...)
	dMaint := probetest.NewDeps(csMaint, probetest.OpDyn())
	dMaint.Cfg.HTTPContent.URL = srvID.URL
	dMaint.HTTPClient = srvID.Client()
	chkMaint := NewCiliumDatapathMapGuardCheck(dMaint)
	for step := range 3 {
		probetest.FreezeNow(dMaint, now.Add(time.Duration(step)*5*time.Minute))
		_ = probetest.Drive(t, t.Context(), dMaint, chkMaint)
	}
	if _, err := csMaint.CoreV1().Pods("kube-system").Get(t.Context(), "cilium-w1", metav1.GetOptions{}); err != nil {
		t.Fatalf("node-scoped maintenance must block delete on w1, got err=%v", err)
	}
}

func TestCiliumDatapathMapOpsQueryErrorGatesHeal(t *testing.T) {
	testutil.CleanupMetric(t, ciliumDatapathDegradedGauge, "bpf_map_ops_fail")
	testutil.CleanupMetric(t, ciliumDatapathDegradedGauge, "endpoint_regeneration_fail")
	t.Setenv(EnvCiliumDatapathHealEnabled, "true")

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.FormValue("query")
		if strings.Contains(q, "cilium_bpf_map_ops_total") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(q, "cilium_endpoint_regeneration_total") {
			fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"node":"w1"},"value":[1,"1"]}]}}`)
			return
		}
		fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	defer srv.Close()

	objs, _ := makeCiliumWorkersAndAgents(8)
	cs := fake.NewSimpleClientset(objs...)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	chk := NewCiliumDatapathMapGuardCheck(d)

	for step := range 3 {
		probetest.FreezeNow(d, now.Add(time.Duration(step)*5*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), "cilium-w1", metav1.GetOptions{}); err != nil {
		t.Fatalf("mapOpsQueryErr must gate evaluateDatapathHeal (cilium-w1 preserved), got err=%v", err)
	}
}
