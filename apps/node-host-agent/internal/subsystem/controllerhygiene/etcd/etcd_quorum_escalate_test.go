package etcd_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/escalate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/etcd"
)

func TestEtcdQuorumDegradedEscalates(t *testing.T) {
	var mu sync.Mutex
	var got []escalate.SelfHealPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p escalate.SelfHealPayload
		if err := json.Unmarshal(body, &p); err == nil {
			mu.Lock()
			got = append(got, p)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	esc := escalate.New(escalate.Config{WebhookURL: srv.URL, NodeName: "ctrl-01"})
	defer esc.Close()

	e := fixture(t)
	e.H.Cfg.NodeName = "ctrl-01"
	e.H.Cfg.Escalate = esc

	fg := &etcdGuardFake{
		status: `[{"Header":{"member_id":1,"revision":10},"Status":{"dbSize":1024,"dbSizeInUse":512,"leader":1}}]`,
		alarms: "memberID:1 alarm:CORRUPT\n",
	}
	e.wireEtcdGuard(t, fg)

	chk := cdepstest.Check[*etcd.GuardCheck](e.H, cdeps.CheckEtcd)
	chk.Run(context.Background())
	esc.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].GuardrailReason != "EtcdQuorumDegraded" || got[0].TargetName != "ctrl-01" {
		t.Fatalf("unexpected escalation payloads: %+v", got)
	}
}
