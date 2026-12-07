package etcd_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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

func TestEtcdQuorumForensicSnapshotAndPeerMatrixHighestSurvivor(t *testing.T) {
	var (
		mu  sync.Mutex
		got []escalate.SelfHealPayload
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p escalate.SelfHealPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		mu.Lock()
		got = append(got, p)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	esc := escalate.New(escalate.Config{WebhookURL: srv.URL, TargetKind: "node"})
	e := fixture(t)
	e.H.Cfg.NodeName = "ctrl-01"
	e.H.Cfg.Escalate = esc
	e.H.Cfg.EtcdBackupDir = t.TempDir()
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) {
		return 1 << 30, 2 << 30, nil
	}

	var dialCalls []string
	e.H.Cfg.PeerDialFn = func(_ context.Context, addr string) (time.Duration, error) {
		dialCalls = append(dialCalls, addr)
		if strings.HasPrefix(addr, "10.0.0.3") {
			return 0, fmt.Errorf("dial timeout")
		}
		return 3 * time.Millisecond, nil
	}

	fg := &etcdGuardFake{
		status: `[{"Endpoint":"https://10.0.0.1:2379","Status":{"header":{"member_id":1,"revision":10},"dbSize":1024,"dbSizeInUse":512,"leader":0}}]`,
		alarms: "memberID:1 alarm:NONE\n",
	}
	e.wireEtcdGuard(t, fg)

	var ctlCommands []string
	origCtl := e.H.Cfg.EtcdctlFn
	e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		ctlCommands = append(ctlCommands, joined)
		if strings.Contains(joined, "--force-new-cluster") {
			t.Fatalf("forbidden --force-new-cluster invocation: %v", args)
		}
		switch {
		case len(args) >= 3 && args[0] == "snapshot" && args[1] == "save":
			if err := os.WriteFile(args[2], []byte("etcd-snapshot-bytes"), 0o644); err != nil {
				return nil, err
			}
			return nil, nil
		case len(args) >= 3 && args[0] == "snapshot" && args[1] == "status":
			return []byte(`{"hash":123,"revision":420,"totalKey":99,"totalSize":1024}`), nil
		case len(args) >= 2 && args[0] == "member" && args[1] == "list":
			return []byte(`{"members":[` +
				`{"ID":1,"name":"ctrl-01","peerURLs":["https://10.0.0.1:2380"]},` +
				`{"ID":2,"name":"ctrl-02","peerURLs":["https://10.0.0.2:2380"]},` +
				`{"ID":3,"name":"ctrl-03","peerURLs":["https://10.0.0.3:2380"]}` +
				`]}`), nil
		case len(args) >= 3 && args[0] == "endpoint" && args[1] == "status" && args[2] == "--cluster":
			return []byte(`[` +
				`{"Endpoint":"https://10.0.0.1:2379","Status":{"header":{"member_id":1,"revision":410},"raftIndex":800,"raftAppliedIndex":800}},` +
				`{"Endpoint":"https://10.0.0.2:2379","Status":{"header":{"member_id":2,"revision":425},"raftIndex":850,"raftAppliedIndex":850}}` +
				`]`), nil
		default:
			return origCtl(ctx, args...)
		}
	}

	chk := cdepstest.Check[*etcd.GuardCheck](e.H, cdeps.CheckEtcd)
	chk.Run(context.Background())
	esc.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("got %d payloads, want 1", len(got))
	}
	p := got[0]
	if p.Forensics == nil {
		t.Fatal("expected ForensicBundle in quorum escalation")
	}
	if !strings.Contains(p.Forensics.Snippets["highest-survivor"], "highest_survivor=ctrl-02") ||
		!strings.Contains(p.Forensics.Snippets["highest-survivor"], "rev=425") {
		t.Fatalf("unexpected highest-survivor snippet: %q", p.Forensics.Snippets["highest-survivor"])
	}
	if !strings.Contains(p.Forensics.Snippets["peer-matrix"], "10.0.0.2:2380 tcp_rtt=") {
		t.Fatalf("missing peer RTT in matrix: %q", p.Forensics.Snippets["peer-matrix"])
	}
	if !strings.Contains(p.Forensics.Snippets["snapshot"], "quorum-forensic-") {
		t.Fatalf("missing saved snapshot snippet: %q", p.Forensics.Snippets["snapshot"])
	}
	snaps, err := filepath.Glob(filepath.Join(e.H.Cfg.EtcdBackupDir, "quorum-forensic-*.db"))
	if err != nil || len(snaps) != 1 {
		t.Fatalf("expected 1 forensic snapshot file, got %v (err=%v)", snaps, err)
	}
	if len(dialCalls) != 3 {
		t.Fatalf("expected 3 peer :2380 dial probes, got %v", dialCalls)
	}
}

func TestEtcdQuorumForensicLocalSnapshotWithoutEscalateAndLocalRevFallback(t *testing.T) {
	// SUB-13: forensic snapshot must be captured even when Escalate is nil/disabled.
	// SUB-17: local member fallback in peer matrix must report local Revision and RaftIndex.
	e := fixture(t)
	e.H.Cfg.NodeName = "ctrl-01"
	e.H.Cfg.Escalate = nil
	e.H.Cfg.EtcdBackupDir = t.TempDir()
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) {
		return 1 << 30, 2 << 30, nil
	}

	fg := &etcdGuardFake{
		status: `[{"Endpoint":"https://10.0.0.1:2379","Status":{"header":{"member_id":1,"revision":777},"raftIndex":999,"dbSize":1024,"dbSizeInUse":512,"leader":0}}]`,
		alarms: "memberID:1 alarm:NONE\n",
	}
	e.wireEtcdGuard(t, fg)

	origCtl := e.H.Cfg.EtcdctlFn
	e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
		switch {
		case len(args) >= 3 && args[0] == "snapshot" && args[1] == "save":
			return nil, os.WriteFile(args[2], []byte("etcd-snapshot-bytes"), 0o644)
		case len(args) >= 3 && args[0] == "snapshot" && args[1] == "status":
			return []byte(`{"hash":123,"revision":777,"totalKey":12,"totalSize":1024}`), nil
		case len(args) >= 2 && args[0] == "member" && args[1] == "list":
			return []byte(`{"members":[{"ID":1,"name":"ctrl-01","peerURLs":["https://10.0.0.1:2380"]}]}`), nil
		case len(args) >= 3 && args[0] == "endpoint" && args[1] == "status" && args[2] == "--cluster":
			return nil, fmt.Errorf("quorum lost: cluster status timeout")
		default:
			return origCtl(ctx, args...)
		}
	}

	chk := cdepstest.Check[*etcd.GuardCheck](e.H, cdeps.CheckEtcd)
	chk.Run(context.Background())

	snaps, err := filepath.Glob(filepath.Join(e.H.Cfg.EtcdBackupDir, "quorum-forensic-*.db"))
	if err != nil || len(snaps) != 1 {
		t.Fatalf("expected 1 local forensic snapshot without Escalate, got %v (err=%v)", snaps, err)
	}

	// Also verify local revision/raftIndex fallback via Escalate bundle when --cluster fails.
	var mu sync.Mutex
	var got []escalate.SelfHealPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p escalate.SelfHealPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err == nil {
			mu.Lock()
			got = append(got, p)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	esc := escalate.New(escalate.Config{WebhookURL: srv.URL, TargetKind: "node"})
	e2 := fixture(t)
	e2.H.Cfg.NodeName = "ctrl-01"
	e2.H.Cfg.Escalate = esc
	e2.H.Cfg.EtcdBackupDir = t.TempDir()
	e2.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 1 << 30, 2 << 30, nil }
	e2.wireEtcdGuard(t, fg)
	origCtl2 := e2.H.Cfg.EtcdctlFn
	e2.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
		switch {
		case len(args) >= 3 && args[0] == "snapshot" && args[1] == "save":
			return nil, os.WriteFile(args[2], []byte("snap"), 0o644)
		case len(args) >= 3 && args[0] == "snapshot" && args[1] == "status":
			return []byte(`{"hash":123,"revision":777,"totalKey":12,"totalSize":1024}`), nil
		case len(args) >= 2 && args[0] == "member" && args[1] == "list":
			return []byte(`{"members":[{"ID":1,"name":"ctrl-01","peerURLs":["https://10.0.0.1:2380"]}]}`), nil
		case len(args) >= 3 && args[0] == "endpoint" && args[1] == "status" && args[2] == "--cluster":
			return nil, fmt.Errorf("cluster status timeout")
		default:
			return origCtl2(ctx, args...)
		}
	}
	chk2 := cdepstest.Check[*etcd.GuardCheck](e2.H, cdeps.CheckEtcd)
	chk2.Run(context.Background())
	esc.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Forensics == nil {
		t.Fatalf("expected 1 payload with forensics, got %+v", got)
	}
	hs := got[0].Forensics.Snippets["highest-survivor"]
	if !strings.Contains(hs, "rev=777") || !strings.Contains(hs, "raft_index=999") {
		t.Fatalf("local member fallback lost rev/raft_index: %q", hs)
	}
}
