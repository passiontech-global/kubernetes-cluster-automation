package hostconfig

import (
	"net"
	"slices"
	"strings"
	"testing"
)

func TestDesiredNebnatRulesPreservesPodCIDRSource(t *testing.T) {
	got := desiredNebnatRules("neb1", "103.186.101.23", "172.29.0.11", "172.29.0", nil, "10.242.11.0/24")
	podIdx := slices.Index(got, `oifname "neb1" ip saddr 10.242.11.0/24 return`)
	markerSnatIdx := slices.Index(got, `oifname "neb1" ip daddr 172.29.0.0/24 snat to 172.29.0.11`)
	snatIdx := slices.Index(got, `oifname "neb1" snat to 103.186.101.23`)
	if podIdx < 0 {
		t.Fatalf("missing pod_cidr SNAT bypass rule in %v", got)
	}
	if markerSnatIdx < 0 || podIdx >= markerSnatIdx {
		t.Fatalf("pod_cidr bypass (idx %d) must precede marker SNAT (idx %d): %v", podIdx, markerSnatIdx, got)
	}
	if snatIdx < 0 || podIdx >= snatIdx {
		t.Fatalf("pod_cidr bypass (idx %d) must precede catch-all SNAT (idx %d): %v", podIdx, snatIdx, got)
	}
}

func TestNebulaUpRestoresPodCIDRRouteAndBypass(t *testing.T) {
	vars := writeVarsDir(t, "interdc_nebula_enabled: true\ninterdc_overlay_default: nebula\n")
	patchVarsFile(t, vars, "interdc_nodes.yaml", `node-a:
  name: datahub_01
  ip: "103.186.101.23"
  site: datahub
  marker_octet: 11
  pod_cidr: "10.242.11.0/24"
  overlay: nebula
node-b:
  name: datahub_02
  ip: "103.186.101.22"
  site: datahub
  marker_octet: 12
  pod_cidr: "10.242.12.0/24"
  overlay: nebula
`)
	sr := newScripted(nil, nil)
	nl, _ := newFakeNebulaNetlink()
	var synced [][]string
	nl.RouteSyncOwnedCIDRDev = func(dsts []*net.IPNet, dev string) error {
		cur := make([]string, 0, len(dsts))
		for _, d := range dsts {
			cur = append(cur, d.String())
		}
		synced = append(synced, cur)
		return nil
	}
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr, NebulaNetlink: nl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-a")
	renderedBytes, err := r.render("nebula-up.sh.j2", c.tplCtx())
	if err != nil {
		t.Fatalf("render nebula-up.sh.j2: %v", err)
	}
	rendered := string(renderedBytes)
	if !strings.Contains(rendered, "ip route replace 10.242.12.0/24 dev $DEV proto 199") {
		t.Fatalf("nebula-up.sh.j2 missing peer pod_cidr route restore:\n%s", rendered)
	}
	bypassPos := strings.Index(rendered, `nft insert rule ip nebnat post oifname $DEV ip saddr 10.242.11.0/24 return`)
	snatPos := strings.Index(rendered, `nft add rule ip nebnat post oifname $DEV snat to`)
	if bypassPos < 0 || snatPos < 0 || bypassPos >= snatPos {
		t.Fatalf("nebula-up.sh.j2 missing or misordered pod_cidr bypass (bypass=%d snat=%d):\n%s", bypassPos, snatPos, rendered)
	}

	c.nebulaRouting()
	c.t.Overlay = "tinc"
	c.nebulaRouting()
	if len(synced) != 2 || !slices.Equal(synced[0], []string{"10.242.12.0/24"}) || len(synced[1]) != 0 {
		t.Fatalf("RouteSyncOwnedCIDRDev calls = %v, want [[10.242.12.0/24] []]", synced)
	}
}
