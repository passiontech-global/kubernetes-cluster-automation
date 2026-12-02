// checks.go — the guards-domain check constructors: the leak/storm
// detectors (dstate_scopes.go), the PSI memory-thrash evictor
// (psi_thrash.go), the journald-integrity probe (journald.go) and
// the network datapath guards (spegel.go, calico.go, cni_netns.go). The parent
// workerhygiene package wires them into its ordered dispatch list.
package guards

import (
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

// NewZombieStorm returns the A2 zombie-storm detector.
func NewZombieStorm(d *wdeps.Deps) *ZombieStormCheck {
	return &ZombieStormCheck{d: d, streaks: map[ZombieParent]int{}}
}

// NewDstate returns the d-state-storm D-state storm detector.
func NewDstate(d *wdeps.Deps) *DstateCheck { return &DstateCheck{d: d} }

// NewPipeWrite returns the pipe-write-freeze stdout pipe deadlock
// detector (A1 — the state-S pipe_write class DstateCheck misses).
func NewPipeWrite(d *wdeps.Deps) *PipeWriteCheck {
	return &PipeWriteCheck{
		d:       d,
		streak:  map[pipeWriteKey]int{},
		evented: map[string]bool{},
	}
}

// NewScopes returns the systemd-scopes abandoned cri-containerd-*.scope sweep.
func NewScopes(d *wdeps.Deps) *ScopesCheck { return &ScopesCheck{d: d} }

// NewPSIThrash returns the psi-memory-thrash PSI memory-thrash evictor.
func NewPSIThrash(d *wdeps.Deps) *PSIThrashCheck {
	return &PSIThrashCheck{d: d}
}

// NewJournald returns the A5 journald-integrity probe.
func NewJournald(d *wdeps.Deps) *JournaldCheck {
	c := &JournaldCheck{d: d}
	c.ig = newJournaldIntegrity(c)
	return c
}

// NewSpegel returns the spegel-mirror spegel-mirror guard.
func NewSpegel(d *wdeps.Deps) *SpegelCheck { return &SpegelCheck{d: d} }

// NewCalico returns the calico-hygiene calico-hygiene guard.
func NewCalico(d *wdeps.Deps) *CalicoCheck { return &CalicoCheck{d: d} }

// NewCNINetns returns the orphan /run/netns/cni-* reaper.
func NewCNINetns(d *wdeps.Deps) *CNINetnsCheck {
	return &CNINetnsCheck{d: d}
}

// NewSystemdOOMD returns the #9 systemd-oomd pod/k0s slice kill guard.
func NewSystemdOOMD(d *wdeps.Deps) *SystemdOOMDCheck {
	return newSystemdOOMD(d)
}

// NewWorkloadIdentityProxy returns the Wave-14A local Workload Identity
// metadata proxy health guard.
func NewWorkloadIdentityProxy(d *wdeps.Deps) *WorkloadIdentityProxyCheck {
	return &WorkloadIdentityProxyCheck{d: d}
}
