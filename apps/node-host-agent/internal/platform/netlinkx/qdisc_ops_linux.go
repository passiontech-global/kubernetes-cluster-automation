// qdisc_ops_linux.go — Linux tc qdisc inspection and WireGuard-safe fq root replacement via netlink.
package netlinkx

import (
	"fmt"

	"github.com/vishvananda/netlink"
)

func validateQdiscDev(name string) error {
	if name == "" || name == "lo" {
		return fmt.Errorf("qdisc: refusing to modify protected interface %q", name)
	}
	return nil
}

func rootQdiscType(qdiscs []netlink.Qdisc) string {
	for _, q := range qdiscs {
		if q == nil {
			continue
		}
		attrs := q.Attrs()
		if attrs != nil && attrs.Parent == netlink.HANDLE_ROOT {
			return q.Type()
		}
	}
	return ""
}

func shouldReplaceNoqueueWithFq(qdiscs []netlink.Qdisc) (current string, replace bool) {
	current = rootQdiscType(qdiscs)
	return current, current == "" || current == "noqueue"
}

// RootQdiscType returns the active root qdisc type (e.g. "noqueue", "fq", "fq_codel")
// on link name in pid's network namespace. Refuses empty names and "lo".
func RootQdiscType(pid int, name string) (string, error) {
	if err := validateQdiscDev(name); err != nil {
		return "", err
	}
	var qtype string
	err := WithRouteSession(pid, func(s *RouteSession) error {
		var rerr error
		qtype, rerr = s.RootQdiscType(name)
		return rerr
	})
	return qtype, err
}

// RootQdiscType returns the active root qdisc type on link name in this session's netns.
func (s *RouteSession) RootQdiscType(name string) (string, error) {
	if err := validateQdiscDev(name); err != nil {
		return "", err
	}
	h, err := s.handle()
	if err != nil {
		return "", err
	}
	l, err := h.LinkByName(name)
	if err != nil {
		return "", err
	}
	qdiscs, err := retryDumpInterrupted(func() ([]netlink.Qdisc, error) {
		return h.QdiscList(l)
	})
	if err != nil {
		return "", err
	}
	return rootQdiscType(qdiscs), nil
}

// EnsureRootQdiscFq replaces an empty or "noqueue" root qdisc on link name in
// pid's netns with fq (handle 1:, pacing enabled), returning true if replaced.
// Existing non-noqueue root qdiscs (e.g. Cilium Bandwidth Manager's fq, mq,
// fq_codel, pfifo_fast) are left untouched.
func EnsureRootQdiscFq(pid int, name string) (bool, error) {
	if err := validateQdiscDev(name); err != nil {
		return false, err
	}
	var changed bool
	err := WithRouteSession(pid, func(s *RouteSession) error {
		var rerr error
		changed, rerr = s.EnsureRootQdiscFq(name)
		return rerr
	})
	return changed, err
}

// EnsureRootQdiscFq replaces an empty or "noqueue" root qdisc on link name in
// this session's netns with fq (pacing enabled), returning true if replaced.
func (s *RouteSession) EnsureRootQdiscFq(name string) (bool, error) {
	if err := validateQdiscDev(name); err != nil {
		return false, err
	}
	h, err := s.handle()
	if err != nil {
		return false, err
	}
	l, err := h.LinkByName(name)
	if err != nil {
		return false, err
	}
	attrs := l.Attrs()
	if attrs == nil || attrs.Index <= 0 {
		return false, fmt.Errorf("qdisc: link %q missing interface index", name)
	}
	qdiscs, err := retryDumpInterrupted(func() ([]netlink.Qdisc, error) {
		return h.QdiscList(l)
	})
	if err != nil {
		return false, err
	}
	if _, replace := shouldReplaceNoqueueWithFq(qdiscs); !replace {
		return false, nil
	}
	fq := netlink.NewFq(netlink.QdiscAttrs{
		LinkIndex: attrs.Index,
		Parent:    netlink.HANDLE_ROOT,
		Handle:    netlink.MakeHandle(1, 0),
	})
	if err := h.QdiscReplace(fq); err != nil {
		return false, err
	}
	return true, nil
}
