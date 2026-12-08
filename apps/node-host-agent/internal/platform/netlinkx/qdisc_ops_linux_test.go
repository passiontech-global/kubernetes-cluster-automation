// qdisc_ops_linux_test.go — unit tests for protected-interface qdisc guards and root qdisc classification.
package netlinkx

import (
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestQdiscOpsProtectedInterfacesRefused(t *testing.T) {
	for _, dev := range []string{"", "lo"} {
		if _, err := RootQdiscType(1, dev); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("RootQdiscType(1, %q) = %v, want refusal error", dev, err)
		}
		if changed, err := EnsureRootQdiscFq(1, dev); changed || err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("EnsureRootQdiscFq(1, %q) = (%v, %v), want (false, refusal error)", dev, changed, err)
		}
	}
}

func TestShouldReplaceNoqueueWithFq(t *testing.T) {
	cases := []struct {
		name        string
		qdiscs      []netlink.Qdisc
		wantCurrent string
		wantReplace bool
	}{
		{
			name:        "empty dump",
			qdiscs:      nil,
			wantCurrent: "",
			wantReplace: true,
		},
		{
			name: "wireguard default noqueue alongside clsact",
			qdiscs: []netlink.Qdisc{
				&netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: 5, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT}},
				&netlink.GenericQdisc{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: 5, Handle: 0, Parent: netlink.HANDLE_ROOT}, QdiscType: "noqueue"},
			},
			wantCurrent: "noqueue",
			wantReplace: true,
		},
		{
			name: "wireguard already running fq",
			qdiscs: []netlink.Qdisc{
				netlink.NewFq(netlink.QdiscAttrs{LinkIndex: 5, Handle: netlink.MakeHandle(1, 0), Parent: netlink.HANDLE_ROOT}),
			},
			wantCurrent: "fq",
			wantReplace: false,
		},
		{
			name: "cilium or host nic fq_codel preserved",
			qdiscs: []netlink.Qdisc{
				netlink.NewFqCodel(netlink.QdiscAttrs{LinkIndex: 2, Handle: 0, Parent: netlink.HANDLE_ROOT}),
			},
			wantCurrent: "fq_codel",
			wantReplace: false,
		},
		{
			name: "multi-queue nic mq preserved",
			qdiscs: []netlink.Qdisc{
				&netlink.GenericQdisc{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: 2, Handle: 0, Parent: netlink.HANDLE_ROOT}, QdiscType: "mq"},
			},
			wantCurrent: "mq",
			wantReplace: false,
		},
		{
			name: "clsact only with no root qdisc still triggers fq replace",
			qdiscs: []netlink.Qdisc{
				&netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: 5, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT}},
			},
			wantCurrent: "",
			wantReplace: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotCurrent, gotReplace := shouldReplaceNoqueueWithFq(tc.qdiscs)
			if gotCurrent != tc.wantCurrent || gotReplace != tc.wantReplace {
				t.Fatalf("shouldReplaceNoqueueWithFq() = (%q, %v), want (%q, %v)", gotCurrent, gotReplace, tc.wantCurrent, tc.wantReplace)
			}
		})
	}
}

func TestRouteSessionEnsureRootQdiscFq(t *testing.T) {
	h := &fakeRouteHandle{
		links: map[string]netlink.Link{
			"wireguard.cali": fakeRouteLink{attrs: netlink.LinkAttrs{Name: "wireguard.cali", Index: 7}},
			"eth0":           fakeRouteLink{attrs: netlink.LinkAttrs{Name: "eth0", Index: 2}},
		},
		qdiscs: []netlink.Qdisc{
			&netlink.GenericQdisc{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: 7, Handle: 0, Parent: netlink.HANDLE_ROOT}, QdiscType: "noqueue"},
			netlink.NewFqCodel(netlink.QdiscAttrs{LinkIndex: 2, Handle: 0, Parent: netlink.HANDLE_ROOT}),
		},
	}
	sess := &RouteSession{h: h}

	qtype, err := sess.RootQdiscType("wireguard.cali")
	if err != nil || qtype != "noqueue" {
		t.Fatalf("RootQdiscType(wireguard.cali) = (%q, %v), want (\"noqueue\", nil)", qtype, err)
	}
	changed, err := sess.EnsureRootQdiscFq("wireguard.cali")
	if err != nil || !changed {
		t.Fatalf("EnsureRootQdiscFq(wireguard.cali) = (%v, %v), want (true, nil)", changed, err)
	}
	if len(h.replQdiscs) != 1 {
		t.Fatalf("replQdiscs len = %d, want 1", len(h.replQdiscs))
	}
	fq, ok := h.replQdiscs[0].(*netlink.Fq)
	if !ok {
		t.Fatalf("replQdiscs[0] = %T, want *netlink.Fq", h.replQdiscs[0])
	}
	if fq.LinkIndex != 7 || fq.Parent != netlink.HANDLE_ROOT || fq.Handle != netlink.MakeHandle(1, 0) || fq.Pacing != 1 {
		t.Fatalf("installed Fq = %+v, want link=7 root handle=1:0 pacing=1", fq)
	}

	// Physical eth0 running fq_codel must NOT be replaced.
	changed, err = sess.EnsureRootQdiscFq("eth0")
	if err != nil || changed {
		t.Fatalf("EnsureRootQdiscFq(eth0) = (%v, %v), want (false, nil)", changed, err)
	}
	if len(h.replQdiscs) != 1 {
		t.Fatalf("replQdiscs modified on eth0: %d", len(h.replQdiscs))
	}
}
