// drift_scanner.go — shared workload collection, once-per-sweep PodSpec
// workload-ref indexing, and bounded-concurrency ConfigMap/Secret fetch
// helpers (via poolx.ForEachBounded) for env-secret-config-drift,
// mounted-secret-reload-guard, and subpath-config-drift.
package resources

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/poolx"
)

const driftFetchConcurrencyLimit = 4

type driftObjRef struct {
	ns   string
	name string
}

type subPathMountTuple struct {
	kind   string
	name   string
	volKey string
}

type driftPodSpecRefs struct {
	env            envDriftRefs
	nonSubPathSecs []string
	subPathCMs     []string
	subPathSecs    []string
	subPathTuples  []subPathMountTuple
}

type driftWorkload struct {
	apiVersion string
	kind       string
	ns         string
	name       string
	podSpec    *corev1.PodSpec
	selector   *metav1.LabelSelector
	template   map[string]string
	obj        metav1.Object
	refs       driftPodSpecRefs
}

func (w driftWorkload) effectiveAnnos(ctx context.Context) map[string]string {
	return kube.EffectiveAnnos(ctx, w.obj)
}

type driftWorkloadsKey struct {
	skipZeroReplicas bool
}

type driftListError struct {
	label string
	err   error
}

func (e *driftListError) Error() string { return e.err.Error() }
func (e *driftListError) Unwrap() error { return e.err }

// driftRefIndexHook is an optional test hook incremented once per
// buildDriftWorkloadBundle execution to verify cross-check sweep sharing.
var driftRefIndexHook atomic.Pointer[func()]

type driftFetchOpts struct {
	CheckTag            string
	TolerateCMForbidden bool
}

type driftFetchResult struct {
	cmData        map[string]map[string]string
	secrets       map[string]*corev1.Secret
	secretData    map[string]map[string][]byte
	cmModTime     map[string]time.Time
	secModTime    map[string]time.Time
	forbiddenCMs  map[string]bool
	forbiddenSecs map[string]bool
}

func indexPodSpecRefs(podSpec *corev1.PodSpec) driftPodSpecRefs {
	if podSpec == nil {
		return driftPodSpecRefs{}
	}
	var refs driftPodSpecRefs

	wholeCMSeen := map[string]bool{}
	wholeSecSeen := map[string]bool{}
	cmKeySeen := map[envKeyRef]bool{}
	secKeySeen := map[envKeyRef]bool{}

	volNonSubPathSecs := map[string][]string{}
	type volSubPathTarget struct {
		kind  string
		name  string
		items map[string]string
	}
	volSubPath := map[string]volSubPathTarget{}

	for _, v := range podSpec.Volumes {
		if v.Secret != nil && v.Secret.SecretName != "" {
			volNonSubPathSecs[v.Name] = append(volNonSubPathSecs[v.Name], v.Secret.SecretName)
		}
		if v.Projected != nil {
			for _, src := range v.Projected.Sources {
				if src.Secret != nil && src.Secret.Name != "" {
					volNonSubPathSecs[v.Name] = append(volNonSubPathSecs[v.Name], src.Secret.Name)
				}
			}
		}
		switch {
		case v.ConfigMap != nil:
			items := make(map[string]string, len(v.ConfigMap.Items))
			for _, it := range v.ConfigMap.Items {
				items[it.Path] = it.Key
			}
			volSubPath[v.Name] = volSubPathTarget{kind: "configmap", name: v.ConfigMap.Name, items: items}
		case v.Secret != nil:
			items := make(map[string]string, len(v.Secret.Items))
			for _, it := range v.Secret.Items {
				items[it.Path] = it.Key
			}
			volSubPath[v.Name] = volSubPathTarget{kind: "secret", name: v.Secret.SecretName, items: items}
		}
	}

	nonSubPathSecSeen := map[string]bool{}
	subPathCMSeen := map[string]bool{}
	subPathSecSeen := map[string]bool{}

	scanContainer := func(c corev1.Container, includeEnvAndSubPath bool) {
		if includeEnvAndSubPath {
			for _, ef := range c.EnvFrom {
				if ef.ConfigMapRef != nil && ef.ConfigMapRef.Name != "" {
					if !wholeCMSeen[ef.ConfigMapRef.Name] {
						wholeCMSeen[ef.ConfigMapRef.Name] = true
						refs.env.wholeCMs = append(refs.env.wholeCMs, ef.ConfigMapRef.Name)
					}
				}
				if ef.SecretRef != nil && ef.SecretRef.Name != "" {
					if !wholeSecSeen[ef.SecretRef.Name] {
						wholeSecSeen[ef.SecretRef.Name] = true
						refs.env.wholeSecs = append(refs.env.wholeSecs, ef.SecretRef.Name)
					}
				}
			}
			for _, e := range c.Env {
				if e.ValueFrom == nil {
					continue
				}
				if r := e.ValueFrom.ConfigMapKeyRef; r != nil && r.Name != "" && r.Key != "" {
					kr := envKeyRef{name: r.Name, key: r.Key}
					if !cmKeySeen[kr] {
						cmKeySeen[kr] = true
						refs.env.cmKeys = append(refs.env.cmKeys, kr)
					}
				}
				if r := e.ValueFrom.SecretKeyRef; r != nil && r.Name != "" && r.Key != "" {
					kr := envKeyRef{name: r.Name, key: r.Key}
					if !secKeySeen[kr] {
						secKeySeen[kr] = true
						refs.env.secKeys = append(refs.env.secKeys, kr)
					}
				}
			}
		}
		for _, m := range c.VolumeMounts {
			if m.SubPath == "" && m.SubPathExpr == "" {
				for _, secName := range volNonSubPathSecs[m.Name] {
					nonSubPathSecSeen[secName] = true
				}
			}
			if includeEnvAndSubPath && m.SubPath != "" {
				if target, ok := volSubPath[m.Name]; ok {
					if target.name != "" {
						if target.kind == "configmap" {
							if !subPathCMSeen[target.name] {
								subPathCMSeen[target.name] = true
								refs.subPathCMs = append(refs.subPathCMs, target.name)
							}
						} else {
							if !subPathSecSeen[target.name] {
								subPathSecSeen[target.name] = true
								refs.subPathSecs = append(refs.subPathSecs, target.name)
							}
						}
					}
					key := m.SubPath
					if k, found := target.items[m.SubPath]; found {
						key = k
					}
					refs.subPathTuples = append(refs.subPathTuples, subPathMountTuple{
						kind:   target.kind,
						name:   target.name,
						volKey: key,
					})
				}
			}
		}
	}

	for _, c := range podSpec.InitContainers {
		scanContainer(c, true)
	}
	for _, c := range podSpec.Containers {
		scanContainer(c, true)
	}
	for _, ec := range podSpec.EphemeralContainers {
		scanContainer(corev1.Container{VolumeMounts: ec.VolumeMounts}, false)
	}
	if len(nonSubPathSecSeen) > 0 {
		refs.nonSubPathSecs = slices.Sorted(maps.Keys(nonSubPathSecSeen))
	}
	return refs
}

func collectDriftWorkloads(ctx context.Context, d *probefw.Deps, skipZeroReplicas bool) ([]driftWorkload, string, error) {
	workloads, err := probefw.SweepDerived(ctx, driftWorkloadsKey{skipZeroReplicas: skipZeroReplicas}, func(lctx context.Context) ([]driftWorkload, error) {
		return buildDriftWorkloads(lctx, d, skipZeroReplicas)
	})
	if err != nil {
		var dle *driftListError
		if errors.As(err, &dle) {
			return nil, dle.label, dle.err
		}
		return nil, "workload list error", err
	}
	return workloads, "", nil
}

func buildDriftWorkloads(ctx context.Context, d *probefw.Deps, skipZeroReplicas bool) ([]driftWorkload, error) {
	if fn := driftRefIndexHook.Load(); fn != nil {
		(*fn)()
	}
	var workloads []driftWorkload

	deps, err := d.AllDeployments(ctx)
	if err != nil {
		return nil, &driftListError{label: "deployment list error", err: fmt.Errorf("list deployments: %w", err)}
	}
	for i := range deps {
		dep := &deps[i]
		if skipZeroReplicas && dep.Spec.Replicas != nil && *dep.Spec.Replicas == 0 {
			continue
		}
		workloads = append(workloads, driftWorkload{
			apiVersion: "apps/v1",
			kind:       "Deployment",
			ns:         dep.Namespace,
			name:       dep.Name,
			podSpec:    &dep.Spec.Template.Spec,
			selector:   dep.Spec.Selector,
			template:   dep.Spec.Template.Labels,
			obj:        dep,
			refs:       indexPodSpecRefs(&dep.Spec.Template.Spec),
		})
	}

	sts, err := d.AllStatefulSets(ctx)
	if err != nil {
		return nil, &driftListError{label: "statefulset list error", err: fmt.Errorf("list statefulsets: %w", err)}
	}
	for i := range sts {
		s := &sts[i]
		if skipZeroReplicas && s.Spec.Replicas != nil && *s.Spec.Replicas == 0 {
			continue
		}
		workloads = append(workloads, driftWorkload{
			apiVersion: "apps/v1",
			kind:       "StatefulSet",
			ns:         s.Namespace,
			name:       s.Name,
			podSpec:    &s.Spec.Template.Spec,
			selector:   s.Spec.Selector,
			template:   s.Spec.Template.Labels,
			obj:        s,
			refs:       indexPodSpecRefs(&s.Spec.Template.Spec),
		})
	}

	dss, err := d.AllDaemonSets(ctx)
	if err != nil {
		return nil, &driftListError{label: "daemonset list error", err: fmt.Errorf("list daemonsets: %w", err)}
	}
	for i := range dss {
		ds := &dss[i]
		workloads = append(workloads, driftWorkload{
			apiVersion: "apps/v1",
			kind:       "DaemonSet",
			ns:         ds.Namespace,
			name:       ds.Name,
			podSpec:    &ds.Spec.Template.Spec,
			selector:   ds.Spec.Selector,
			template:   ds.Spec.Template.Labels,
			obj:        ds,
			refs:       indexPodSpecRefs(&ds.Spec.Template.Spec),
		})
	}

	return workloads, nil
}

type driftFetchTask struct {
	isSecret bool
	ref      driftObjRef
}

func fetchDriftRefs(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	opts driftFetchOpts,
	needCMs, needSecs map[driftObjRef]bool,
) (*driftFetchResult, error) {
	res := &driftFetchResult{
		cmData:        map[string]map[string]string{},
		secrets:       map[string]*corev1.Secret{},
		secretData:    map[string]map[string][]byte{},
		cmModTime:     map[string]time.Time{},
		secModTime:    map[string]time.Time{},
		forbiddenCMs:  map[string]bool{},
		forbiddenSecs: map[string]bool{},
	}
	tasks := make([]driftFetchTask, 0, len(needCMs)+len(needSecs))
	for ref := range needCMs {
		tasks = append(tasks, driftFetchTask{ref: ref})
	}
	for ref := range needSecs {
		tasks = append(tasks, driftFetchTask{isSecret: true, ref: ref})
	}
	if len(tasks) == 0 {
		return res, nil
	}

	fctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex

	outcomes := poolx.RunBounded(fctx, driftFetchConcurrencyLimit, tasks, func(wctx context.Context, task driftFetchTask) error {
		key := task.ref.ns + "/" + task.ref.name
		if !task.isSecret {
			cm, gerr := d.GetConfigMap(wctx, task.ref.ns, task.ref.name)
			if apierrors.IsNotFound(gerr) {
				return nil
			}
			if opts.TolerateCMForbidden && apierrors.IsForbidden(gerr) {
				log.V(1).Info(opts.CheckTag+" skipped configmap (403)", "configmap", key, "error", gerr)
				mu.Lock()
				res.forbiddenCMs[key] = true
				mu.Unlock()
				return nil
			}
			if gerr != nil {
				cancel()
				return fmt.Errorf("get configmap %s: %w", key, gerr)
			}
			merged := make(map[string]string, len(cm.Data)+len(cm.BinaryData))
			for k, v := range cm.Data {
				merged[k] = v
			}
			for k, v := range cm.BinaryData {
				merged[k] = string(v)
			}
			modTime := driftObjectModTime(cm)
			mu.Lock()
			res.cmData[key] = merged
			res.cmModTime[key] = modTime
			mu.Unlock()
			return nil
		}

		sec, gerr := d.GetSecret(wctx, task.ref.ns, task.ref.name)
		if apierrors.IsNotFound(gerr) {
			return nil
		}
		if apierrors.IsForbidden(gerr) {
			log.V(1).Info(opts.CheckTag+" skipped secret (403)", "secret", key, "error", gerr)
			mu.Lock()
			res.forbiddenSecs[key] = true
			mu.Unlock()
			return nil
		}
		if gerr != nil {
			cancel()
			return fmt.Errorf("get secret %s: %w", key, gerr)
		}
		modTime := driftObjectModTime(sec)
		mu.Lock()
		res.secrets[key] = sec
		res.secretData[key] = sec.Data
		res.secModTime[key] = modTime
		mu.Unlock()
		return nil
	})

	for i, err := range outcomes {
		if err == nil {
			continue
		}
		var pe *poolx.PanicError
		if errors.As(err, &pe) {
			kind := "configmap"
			if tasks[i].isSecret {
				kind = "secret"
			}
			return nil, fmt.Errorf("%s panic fetching %s %s/%s: %v",
				opts.CheckTag, kind, tasks[i].ref.ns, tasks[i].ref.name, pe.Value)
		}
		return nil, err
	}
	return res, nil
}

func driftObjectModTime(obj metav1.Object) time.Time {
	var latest time.Time
	for _, mf := range obj.GetManagedFields() {
		if mf.Time != nil && mf.Time.Time.After(latest) {
			latest = mf.Time.Time
		}
	}
	if !latest.IsZero() {
		return latest
	}
	return obj.GetCreationTimestamp().Time
}
