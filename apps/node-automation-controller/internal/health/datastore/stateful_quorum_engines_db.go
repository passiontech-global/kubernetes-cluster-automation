// stateful_quorum_engines_db.go — etcd, CNPG, Percona (PXC/PG/PSMDB), Scylla,
// RabbitMQ, and NATS quorum evaluators for P07 Stateful Quorum Maintenance Gate.
package datastore

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func evalEtcdQuorum(
	nodes []corev1.Node,
	include func(ns string, labels, annos map[string]string) bool,
) []statefulClusterStatus {
	var out []statefulClusterStatus
	for i := range nodes {
		n := &nodes[i]
		if !kube.IsControlPlane(n) || kube.IsVirtualNode(n) {
			continue
		}
		if !include("kube-system", n.Labels, n.Annotations) {
			continue
		}
		var nodeReasons []string
		if !kube.NodeReady(n) {
			nodeReasons = append(nodeReasons, "cp_node_not_ready")
		}
		cond := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.EtcdQuorumDegraded))
		if cond != nil && cond.Status == corev1.ConditionTrue {
			nodeReasons = append(nodeReasons, "EtcdQuorumDegraded")
		}
		safe := len(nodeReasons) == 0
		reason := strings.Join(nodeReasons, "+")
		out = append(out, statefulClusterStatus{
			engine:    "etcd",
			namespace: "kube-system",
			cluster:   n.Name,
			safe:      safe,
			reason:    reason,
		})
	}
	return out
}

func evalCNPGQuorum(
	ctx context.Context,
	d *probefw.Deps,
	hasCRD func(schema.GroupVersionResource) bool,
	include func(ns string, labels, annos map[string]string) bool,
) ([]statefulClusterStatus, error) {
	clusters, err := listEngineCRs(ctx, d, k8smeta.GVRCNPGCluster)
	if err != nil {
		return nil, err
	}
	if len(clusters) == 0 {
		return nil, nil
	}

	activeBackupByCluster := map[string]string{}
	var backupErr error
	if hasCRD(k8smeta.GVRCNPGBackup) {
		backups, berr := listEngineCRs(ctx, d, k8smeta.GVRCNPGBackup)
		if berr != nil {
			backupErr = berr
		} else {
			for i := range backups {
				b := &backups[i]
				if b.GetDeletionTimestamp() != nil {
					continue
				}
				bPhase, _ := k8smeta.NestedString(b.Object, "status", "phase")
				switch strings.ToLower(strings.TrimSpace(bPhase)) {
				case "running", "started", "pending":
					cName, _ := k8smeta.NestedString(b.Object, "spec", "cluster", "name")
					if cName != "" {
						activeBackupByCluster[b.GetNamespace()+"/"+cName] = b.GetName()
					}
				}
			}
		}
	}

	var out []statefulClusterStatus
	for i := range clusters {
		cr := &clusters[i]
		if cr.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := cr.GetNamespace(), cr.GetName()
		annos := kube.EffectiveAnnos(ctx, cr)
		var reps *int32
		if n, ok := k8smeta.NestedNumber(cr.Object, "spec", "instances"); ok {
			r := int32(n)
			reps = &r
		}
		if kube.IsIntentionallyDownscaled(annos, reps) {
			continue
		}
		if !include(ns, cr.GetLabels(), annos) {
			continue
		}

		var reasons []string
		instances, iok := k8smeta.NestedNumber(cr.Object, "status", "instances")
		ready, rok := k8smeta.NestedNumber(cr.Object, "status", "readyInstances")
		if iok && instances > 0 {
			if !rok {
				ready = 0
			}
			if ready < instances {
				reasons = append(reasons, fmt.Sprintf("under_replicated(%d/%d)", ready, instances))
			}
		}
		phase, _ := k8smeta.NestedString(cr.Object, "status", "phase")
		phaseNorm := strings.ToLower(strings.TrimSpace(phase))
		if phaseNorm != "" && phaseNorm != "cluster in healthy state" && phaseNorm != "healthy" {
			reasons = append(reasons, "phase="+phase)
		}
		if c, ok := k8smeta.ConditionOf(cr.Object, "Ready"); ok && strings.EqualFold(c.Status, "False") {
			reasons = append(reasons, "Ready=False")
		}
		curBackup, _ := k8smeta.NestedString(cr.Object, "status", "currentBackup")
		if curBackup != "" || strings.Contains(phaseNorm, "basebackup") || activeBackupByCluster[ns+"/"+name] != "" {
			reasons = append(reasons, "active_basebackup")
		}

		out = append(out, statefulClusterStatus{
			engine:    "cnpg",
			namespace: ns,
			cluster:   name,
			safe:      len(reasons) == 0,
			reason:    strings.Join(reasons, "+"),
		})
	}
	return out, backupErr
}

var perconaEngineNames = map[schema.GroupVersionResource]string{
	k8smeta.GVRPerconaXtraDBCluster: "percona-pxc",
	k8smeta.GVRPerconaPGCluster:     "percona-pg",
	k8smeta.GVRPerconaServerMongoDB: "percona-psmdb",
}

func evalPerconaQuorum(
	ctx context.Context,
	d *probefw.Deps,
	gvr schema.GroupVersionResource,
	include func(ns string, labels, annos map[string]string) bool,
) ([]statefulClusterStatus, error) {
	items, err := listEngineCRs(ctx, d, gvr)
	if err != nil {
		return nil, err
	}
	engine := perconaEngineNames[gvr]
	var out []statefulClusterStatus
	for i := range items {
		cr := &items[i]
		if cr.GetDeletionTimestamp() != nil {
			continue
		}
		if paused, ok := k8smeta.NestedBool(cr.Object, "spec", "pause"); ok && paused {
			continue
		}
		ns, name := cr.GetNamespace(), cr.GetName()
		annos := kube.EffectiveAnnos(ctx, cr)
		if !include(ns, cr.GetLabels(), annos) {
			continue
		}

		var reasons []string
		stateVal, _ := k8smeta.NestedString(cr.Object, "status", "state")
		if stateVal == "" {
			stateVal, _ = k8smeta.NestedString(cr.Object, "status", "status")
		}
		if stateVal != "" && !strings.EqualFold(strings.TrimSpace(stateVal), "ready") {
			reasons = append(reasons, "state="+stateVal)
		}
		if ready, size, ok := perconaReadyCounts(cr); ok && size > 0 && ready < size {
			reasons = append(reasons, fmt.Sprintf("under_replicated(%d/%d)", ready, size))
		}
		if c, ok := k8smeta.ConditionOf(cr.Object, "Ready"); ok && strings.EqualFold(c.Status, "False") {
			reasons = append(reasons, "Ready=False")
		}
		if c, ok := k8smeta.ConditionOf(cr.Object, "Error"); ok && strings.EqualFold(c.Status, "True") {
			reasons = append(reasons, "Error=True")
		}

		out = append(out, statefulClusterStatus{
			engine:    engine,
			namespace: ns,
			cluster:   name,
			safe:      len(reasons) == 0,
			reason:    strings.Join(reasons, "+"),
		})
	}
	return out, nil
}

func perconaReadyCounts(cr *unstructured.Unstructured) (ready, size int64, ok bool) {
	if s, sok := k8smeta.NestedNumber(cr.Object, "status", "size"); sok && s > 0 {
		r, rok := k8smeta.NestedNumber(cr.Object, "status", "ready")
		if !rok {
			r = 0
		}
		return r, s, true
	}
	if s, sok := k8smeta.NestedNumber(cr.Object, "status", "postgres", "size"); sok && s > 0 {
		r, rok := k8smeta.NestedNumber(cr.Object, "status", "postgres", "ready")
		if !rok {
			r = 0
		}
		return r, s, true
	}
	return 0, 0, false
}

func evalScyllaQuorum(
	ctx context.Context,
	d *probefw.Deps,
	include func(ns string, labels, annos map[string]string) bool,
) ([]statefulClusterStatus, error) {
	items, err := listEngineCRs(ctx, d, k8smeta.GVRScyllaCluster)
	if err != nil {
		return nil, err
	}
	var out []statefulClusterStatus
	for i := range items {
		cr := &items[i]
		if cr.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := cr.GetNamespace(), cr.GetName()
		annos := kube.EffectiveAnnos(ctx, cr)
		if !include(ns, cr.GetLabels(), annos) {
			continue
		}

		var reasons []string
		if c, ok := k8smeta.ConditionOf(cr.Object, "Degraded"); ok && strings.EqualFold(c.Status, "True") {
			reasons = append(reasons, "Degraded=True")
		}
		if c, ok := k8smeta.ConditionOf(cr.Object, "Available"); ok && strings.EqualFold(c.Status, "False") {
			reasons = append(reasons, "Available=False")
		}
		if c, ok := k8smeta.ConditionOf(cr.Object, "Progressing"); ok && strings.EqualFold(c.Status, "True") {
			reasons = append(reasons, "Progressing=True")
		}
		if racksRaw, ok := k8smeta.NestedMap(cr.Object, "status", "racks"); ok {
			for _, rackName := range slices.Sorted(maps.Keys(racksRaw)) {
				m, mok := racksRaw[rackName].(map[string]any)
				if !mok {
					continue
				}
				members, mok := k8smeta.NestedNumber(m, "members")
				ready, rok := k8smeta.NestedNumber(m, "readyMembers")
				if mok && members > 0 {
					if !rok {
						ready = 0
					}
					if ready < members {
						reasons = append(reasons, fmt.Sprintf("rack_%s(%d/%d)", rackName, ready, members))
					}
				}
				if replacing, ok := k8smeta.NestedNumber(m, "replacingMembers"); ok && replacing > 0 {
					reasons = append(reasons, fmt.Sprintf("rack_%s_replacing(%d)", rackName, replacing))
				}
			}
		} else if racksSlice, ok := k8smeta.NestedSlice(cr.Object, "status", "racks"); ok {
			for _, raw := range racksSlice {
				m, mok := raw.(map[string]any)
				if !mok {
					continue
				}
				rackName, _ := k8smeta.NestedString(m, "name")
				rLabel := cmp.Or(rackName, "rack")
				members, mok := k8smeta.NestedNumber(m, "members")
				ready, rok := k8smeta.NestedNumber(m, "readyMembers")
				if mok && members > 0 {
					if !rok {
						ready = 0
					}
					if ready < members {
						reasons = append(reasons, fmt.Sprintf("rack_%s(%d/%d)", rLabel, ready, members))
					}
				}
				if replacing, ok := k8smeta.NestedNumber(m, "replacingMembers"); ok && replacing > 0 {
					reasons = append(reasons, fmt.Sprintf("rack_%s_replacing(%d)", rLabel, replacing))
				}
			}
		}

		out = append(out, statefulClusterStatus{
			engine:    "scylla",
			namespace: ns,
			cluster:   name,
			safe:      len(reasons) == 0,
			reason:    strings.Join(reasons, "+"),
		})
	}
	return out, nil
}

func evalRabbitMQCRs(
	ctx context.Context,
	d *probefw.Deps,
	stss []appsv1.StatefulSet,
	include func(ns string, labels, annos map[string]string) bool,
) ([]statefulClusterStatus, map[string]bool, error) {
	items, err := listEngineCRs(ctx, d, k8smeta.GVRRabbitMQCluster)
	if err != nil {
		return nil, nil, err
	}
	stsByKey := make(map[string]*appsv1.StatefulSet, len(stss))
	for i := range stss {
		stsByKey[stss[i].Namespace+"/"+stss[i].Name] = &stss[i]
	}

	seen := map[string]bool{}
	var out []statefulClusterStatus
	for i := range items {
		cr := &items[i]
		if cr.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := cr.GetNamespace(), cr.GetName()
		annos := kube.EffectiveAnnos(ctx, cr)
		var reps *int32
		if n, ok := k8smeta.NestedNumber(cr.Object, "spec", "replicas"); ok {
			r := int32(n)
			reps = &r
		}
		if kube.IsIntentionallyDownscaled(annos, reps) {
			seen[ns+"/"+name] = true
			continue
		}
		if !include(ns, cr.GetLabels(), annos) {
			seen[ns+"/"+name] = true
			continue
		}
		seen[ns+"/"+name] = true

		var reasons []string
		for _, condType := range []string{"ClusterAvailable", "AllReplicasReady", "ReconcileSuccess"} {
			if c, ok := k8smeta.ConditionOf(cr.Object, condType); ok && strings.EqualFold(c.Status, "False") {
				reasons = append(reasons, condType+"=False")
			}
		}
		if sts := stsByKey[ns+"/"+name+"-server"]; sts != nil {
			desired := int32(1)
			if sts.Spec.Replicas != nil {
				desired = *sts.Spec.Replicas
			}
			if desired > 0 && sts.Status.ReadyReplicas < desired {
				reasons = append(reasons, fmt.Sprintf("under_replicated(%d/%d)", sts.Status.ReadyReplicas, desired))
			}
		}
		out = append(out, statefulClusterStatus{
			engine:    "rabbitmq",
			namespace: ns,
			cluster:   name,
			safe:      len(reasons) == 0,
			reason:    strings.Join(reasons, "+"),
		})
	}
	return out, seen, nil
}

func evalRabbitMQStatefulSets(
	stss []appsv1.StatefulSet,
	seenCRs map[string]bool,
	include func(ns string, labels, annos map[string]string) bool,
) []statefulClusterStatus {
	var out []statefulClusterStatus
	for i := range stss {
		sts := &stss[i]
		if sts.DeletionTimestamp != nil || !isRabbitMQSTS(sts) {
			continue
		}
		clusterName := cmp.Or(sts.Labels["app.kubernetes.io/name"], strings.TrimSuffix(sts.Name, "-server"))
		if seenCRs[sts.Namespace+"/"+clusterName] {
			continue
		}
		if kube.IsIntentionallyDownscaled(sts.Annotations, sts.Spec.Replicas) {
			continue
		}
		if !include(sts.Namespace, sts.Labels, sts.Annotations) {
			continue
		}
		desired := int32(1)
		if sts.Spec.Replicas != nil {
			desired = *sts.Spec.Replicas
		}
		if desired == 0 {
			continue
		}
		safe := sts.Status.ReadyReplicas >= desired
		reason := ""
		if !safe {
			reason = fmt.Sprintf("under_replicated(%d/%d)", sts.Status.ReadyReplicas, desired)
		}
		out = append(out, statefulClusterStatus{
			engine:    "rabbitmq",
			namespace: sts.Namespace,
			cluster:   clusterName,
			safe:      safe,
			reason:    reason,
		})
	}
	return out
}

func isRabbitMQSTS(sts *appsv1.StatefulSet) bool {
	return sts.Labels["app.kubernetes.io/part-of"] == "rabbitmq" ||
		sts.Labels["app.kubernetes.io/component"] == "rabbitmq" ||
		sts.Labels["app.kubernetes.io/name"] == "rabbitmq"
}

func evalNATSQuorum(
	stss []appsv1.StatefulSet,
	pods []corev1.Pod,
	include func(ns string, labels, annos map[string]string) bool,
) []statefulClusterStatus {
	stsSet := map[string]*appsv1.StatefulSet{}
	unreadyPodBySTS := map[string]bool{}
	for i := range stss {
		sts := &stss[i]
		if sts.DeletionTimestamp != nil || !isNATSSTS(sts) {
			continue
		}
		stsSet[sts.Namespace+"/"+sts.Name] = sts
	}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || !isNATSPod(p) {
			continue
		}
		if ctrl := metav1.GetControllerOf(p); ctrl != nil && ctrl.Kind == "StatefulSet" {
			key := p.Namespace + "/" + ctrl.Name
			if sts := stsSet[key]; sts != nil && !probefw.PodRunningReady(p) {
				unreadyPodBySTS[key] = true
			}
		}
	}

	var out []statefulClusterStatus
	for key, sts := range stsSet {
		if kube.IsIntentionallyDownscaled(sts.Annotations, sts.Spec.Replicas) {
			continue
		}
		if !include(sts.Namespace, sts.Labels, sts.Annotations) {
			continue
		}
		desired := int32(1)
		if sts.Spec.Replicas != nil {
			desired = *sts.Spec.Replicas
		}
		if desired == 0 {
			continue
		}
		var reasons []string
		if sts.Status.ReadyReplicas < desired {
			reasons = append(reasons, fmt.Sprintf("under_replicated(%d/%d)", sts.Status.ReadyReplicas, desired))
		} else if unreadyPodBySTS[key] {
			reasons = append(reasons, "member_pod_unready")
		}
		out = append(out, statefulClusterStatus{
			engine:    "nats",
			namespace: sts.Namespace,
			cluster:   sts.Name,
			safe:      len(reasons) == 0,
			reason:    strings.Join(reasons, "+"),
		})
	}
	return out
}

func isNATSSTS(sts *appsv1.StatefulSet) bool {
	return sts.Labels["app.kubernetes.io/name"] == "nats" ||
		sts.Labels["app.kubernetes.io/part-of"] == "nats"
}

func isNATSPod(p *corev1.Pod) bool {
	return p.Labels["app.kubernetes.io/name"] == "nats" ||
		p.Labels["app.kubernetes.io/part-of"] == "nats" ||
		p.Labels["nats_cluster"] != ""
}
