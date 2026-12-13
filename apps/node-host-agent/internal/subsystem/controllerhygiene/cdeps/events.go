// events.go — shared events.v1 Warning Event helper for controllerhygiene
// domain checks (konnectivity TLS SAN validation, embedded etcd backup check).
package cdeps

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	eventCreateTimeout = 5 * time.Second
	maxEventNameLen    = 253
	maxEventNoteBytes  = 1024
)

func capEventName(name string) string {
	if len(name) <= maxEventNameLen {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	hash := hex.EncodeToString(sum[:4])
	keep := maxEventNameLen - 1 - len(hash)
	prefix := strings.TrimRight(name[:keep], ".-")
	if prefix == "" {
		return hash
	}
	return prefix + "." + hash
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	const ellipsis = "..."
	if maxBytes <= len(ellipsis) {
		return ""
	}
	limit := maxBytes - len(ellipsis)
	n := 0
	for n < len(s) {
		_, size := utf8.DecodeRuneInString(s[n:])
		if size <= 0 || n+size > limit {
			break
		}
		n += size
	}
	return s[:n] + ellipsis
}

// EmitNodeWarningEvent emits a best-effort node-scoped events.v1 Warning Event
// when a Kubernetes client is configured. Never panics when KubeClient is nil.
func (d *Deps) EmitNodeWarningEvent(ctx context.Context, reason, action, note string) {
	if d == nil {
		return
	}
	cs := d.Cfg.KubeClient
	if cs == nil && d.Cfg.KubeClientFn != nil {
		cs, _ = d.EnsureKubeClient()
	}
	if cs == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ectx, cancel := context.WithTimeout(context.WithoutCancel(ctx), eventCreateTimeout)
	defer cancel()

	now := d.Cfg.Clock.Now()
	nodeName := strings.TrimSpace(d.Cfg.NodeName)
	if nodeName == "" {
		nodeName = "unknown"
	}
	if action == "" {
		action = reason
	}
	ev := &eventsv1.Event{
		ObjectMeta: metav1.ObjectMeta{
			Name:      capEventName(fmt.Sprintf("%s.%s.%x", nodeName, strings.ToLower(reason), now.UnixNano())),
			Namespace: "default",
		},
		EventTime:           metav1.NewMicroTime(now),
		Reason:              reason,
		Note:                truncateUTF8Bytes(note, maxEventNoteBytes),
		Type:                corev1.EventTypeWarning,
		ReportingController: "node-host-agent",
		ReportingInstance:   nodeName,
		Action:              action,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Node",
			Name:       nodeName,
		},
	}
	if _, err := cs.EventsV1().Events("default").Create(ectx, ev, metav1.CreateOptions{}); err != nil && d.State != nil {
		d.State.AppendLogWarn(fmt.Sprintf("controllerhygiene: %s warning event create failed: %v", reason, err))
	}
}
