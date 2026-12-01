// workload_graceful_shutdown_auditor_checks.go — preStop inspection,
// FailedPreStopHook event correlation, and Warning Event emission for
// workload-graceful-shutdown-auditor.
package rollout

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func gracefulShutdownMissingPreStop(spec corev1.PodSpec) (string, bool) {
	for i := range spec.Containers {
		ct := &spec.Containers[i]
		if ct.Lifecycle == nil || ct.Lifecycle.PreStop == nil {
			return ct.Name, true
		}
	}
	return "", false
}

func gracefulShutdownPreStopExceedsGrace(spec corev1.PodSpec) (container string, sleepDur, graceDur time.Duration, exceeds bool) {
	graceDur = gracefulShutdownDefaultGrace
	if spec.TerminationGracePeriodSeconds != nil {
		graceDur = time.Duration(*spec.TerminationGracePeriodSeconds) * time.Second
	}
	checkContainers := func(list []corev1.Container, onlyNative bool) (string, time.Duration, bool) {
		for i := range list {
			ct := &list[i]
			if onlyNative && !kube.IsNativeSidecarContainer(*ct) {
				continue
			}
			if ct.Lifecycle == nil || ct.Lifecycle.PreStop == nil {
				continue
			}
			dur, ok := gracefulShutdownParsePreStopSleep(ct.Lifecycle.PreStop)
			if ok && dur >= graceDur {
				return ct.Name, dur, true
			}
		}
		return "", 0, false
	}
	if name, dur, ok := checkContainers(spec.Containers, false); ok {
		return name, dur, graceDur, true
	}
	if name, dur, ok := checkContainers(spec.InitContainers, true); ok {
		return name, dur, graceDur, true
	}
	return "", 0, graceDur, false
}

func gracefulShutdownParsePreStopSleep(h *corev1.LifecycleHandler) (time.Duration, bool) {
	if h == nil {
		return 0, false
	}
	if h.Sleep != nil {
		return time.Duration(h.Sleep.Seconds) * time.Second, true
	}
	if h.Exec == nil || len(h.Exec.Command) == 0 {
		return 0, false
	}
	cmd := h.Exec.Command
	base0 := filepath.Base(cmd[0])
	if base0 == "sleep" {
		if len(cmd) >= 2 {
			if d, ok := gracefulShutdownParseDurationToken(cmd[1]); ok {
				return d, true
			}
		}
		return 0, false
	}
	// Shell wrapper (e.g. ["sh", "-c", "sleep 35"]) or arbitrary command slice.
	var total time.Duration
	found := false
	for _, arg := range cmd {
		d, ok := gracefulShutdownScanShellSleep(arg)
		if ok {
			total += d
			found = true
		}
	}
	return total, found
}

func gracefulShutdownScanShellSleep(script string) (time.Duration, bool) {
	// Split on shell command separators while keeping whitespace tokens intact.
	replaced := strings.NewReplacer(";", " ", "&&", " ", "||", " ", "|", " ", "\n", " ", "\t", " ").Replace(script)
	fields := strings.Fields(replaced)
	var total time.Duration
	found := false
	for i := 0; i < len(fields)-1; i++ {
		if filepath.Base(fields[i]) == "sleep" {
			if d, ok := gracefulShutdownParseDurationToken(fields[i+1]); ok {
				total += d
				found = true
			}
		}
	}
	return total, found
}

func gracefulShutdownParseDurationToken(tok string) (time.Duration, bool) {
	tok = strings.TrimSpace(strings.Trim(tok, `"'`))
	if tok == "" {
		return 0, false
	}
	if d, err := time.ParseDuration(tok); err == nil && d >= 0 {
		return d, true
	}
	if secs, err := strconv.ParseFloat(tok, 64); err == nil && secs >= 0 {
		return time.Duration(secs * float64(time.Second)), true
	}
	return 0, false
}

func (c *workloadGracefulShutdownAuditorCheck) findFailedPreStopWorkloads(
	ctx context.Context,
	events []corev1.Event,
	exposedWLs map[string]gracefulShutdownWorkload,
	now time.Time,
) map[string]string {
	var (
		podsLoaded bool
		podByKey   map[string]*corev1.Pod
		rsOwner    map[string]string
	)
	out := map[string]string{}

	for i := range events {
		ev := &events[i]
		if ev.Reason != "FailedPreStopHook" {
			continue
		}
		if ev.Type != "" && ev.Type != corev1.EventTypeWarning {
			continue
		}
		if ev.InvolvedObject.Kind != "Pod" || ev.InvolvedObject.Name == "" {
			continue
		}
		evTime := kube.EventTime(ev)
		if evTime.IsZero() {
			continue
		}
		age := now.Sub(evTime)
		if age < -gracefulShutdownEventSkewTolerance || age > gracefulShutdownFailedEventWindow {
			continue
		}

		if !podsLoaded {
			podsLoaded = true
			podByKey = map[string]*corev1.Pod{}
			if pods, err := c.AllPods(ctx); err == nil {
				for j := range pods {
					podByKey[pods[j].Namespace+"/"+pods[j].Name] = &pods[j]
				}
			}
			rsOwner = map[string]string{}
			if rss, err := c.AllReplicaSets(ctx); err == nil {
				for j := range rss {
					for _, ref := range rss[j].OwnerReferences {
						if ref.Controller != nil && *ref.Controller && ref.Kind == "Deployment" {
							rsOwner[rss[j].Namespace+"/"+rss[j].Name] = ref.Name
							break
						}
					}
				}
			}
		}

		ns := cmp.Or(ev.InvolvedObject.Namespace, ev.Namespace)
		podName := ev.InvolvedObject.Name
		wlKey := gracefulShutdownResolveEventWorkload(ns, podName, podByKey, rsOwner, exposedWLs)
		if wlKey != "" {
			if _, ok := out[wlKey]; !ok {
				out[wlKey] = podName
			}
		}
	}
	return out
}

func gracefulShutdownResolveEventWorkload(
	ns string,
	podName string,
	podByKey map[string]*corev1.Pod,
	rsOwner map[string]string,
	exposedWLs map[string]gracefulShutdownWorkload,
) string {
	if pod := podByKey[ns+"/"+podName]; pod != nil {
		if ref := metav1.GetControllerOf(pod); ref != nil && ref.Name != "" {
			switch ref.Kind {
			case "ReplicaSet":
				depName := rsOwner[ns+"/"+ref.Name]
				if depName == "" {
					depName = kube.DeploymentFromReplicaSetName(ref.Name)
				}
				if depName != "" {
					k := "Deployment/" + ns + "/" + depName
					if _, ok := exposedWLs[k]; ok {
						return k
					}
				}
			case "StatefulSet":
				k := "StatefulSet/" + ns + "/" + ref.Name
				if _, ok := exposedWLs[k]; ok {
					return k
				}
			}
		}
	}
	// Fallback when pod already terminated/disappeared: match <sts>-<ordinal>
	// or Deployment pod <dep>-<rsHash>-<podHash>.
	if idx := strings.LastIndexByte(podName, '-'); idx > 0 {
		prefix := podName[:idx]
		if _, digitsErr := strconv.Atoi(podName[idx+1:]); digitsErr == nil {
			k := "StatefulSet/" + ns + "/" + prefix
			if _, ok := exposedWLs[k]; ok {
				return k
			}
		}
		if rsName := kube.DeploymentFromReplicaSetName(podName); rsName != "" {
			if depName := rsOwner[ns+"/"+rsName]; depName != "" {
				k := "Deployment/" + ns + "/" + depName
				if _, ok := exposedWLs[k]; ok {
					return k
				}
			}
			if depName := kube.DeploymentFromReplicaSetName(rsName); depName != "" {
				k := "Deployment/" + ns + "/" + depName
				if _, ok := exposedWLs[k]; ok {
					return k
				}
			}
		}
	}
	return ""
}

func (c *workloadGracefulShutdownAuditorCheck) emitWarningEvent(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	f gracefulShutdownFinding,
) bool {
	cdKey := "gracefulshutdown." + f.wl.ns + "." + f.wl.name + "." + f.reason
	note := fmt.Sprintf("%s %s/%s graceful-shutdown hazard (%s): %s",
		f.wl.kind, f.wl.ns, f.wl.name, f.reason, f.detail)
	return probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, gracefulShutdownEventCooldown, now, kube.WarningEvent{
		Namespace: f.wl.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: f.wl.apiVersion,
			Kind:       f.wl.kind,
			Namespace:  f.wl.ns,
			Name:       f.wl.name,
			UID:        f.wl.uid,
		},
		Reason:            gracefulShutdownEventReason,
		Note:              note,
		ReportingInstance: cmp.Or(c.Name, CheckNameWorkloadGracefulShutdownAuditor),
	})
}
