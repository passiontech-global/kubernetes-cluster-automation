// drift_scanner.go — shared workload collection and bounded-concurrency
// ConfigMap/Secret fetch helpers (with goroutine panic recovery, M4/R9) for
// env-secret-config-drift, mounted-secret-reload-guard, and subpath-config-drift.
package resources

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/sync/errgroup"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const driftFetchConcurrencyLimit = 4

type driftObjRef struct {
	ns   string
	name string
}

type driftWorkload struct {
	apiVersion string
	kind       string
	ns         string
	name       string
	podSpec    *corev1.PodSpec
	selector   *metav1.LabelSelector
	template   map[string]string
	annos      map[string]string
	obj        metav1.Object
}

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

func collectDriftWorkloads(ctx context.Context, d *probefw.Deps, skipZeroReplicas bool) ([]driftWorkload, string, error) {
	var workloads []driftWorkload

	deps, err := d.AllDeployments(ctx)
	if err != nil {
		return nil, "deployment list error", fmt.Errorf("list deployments: %w", err)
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
			annos:      kube.EffectiveAnnos(ctx, dep),
			obj:        dep,
		})
	}

	sts, err := d.AllStatefulSets(ctx)
	if err != nil {
		return nil, "statefulset list error", fmt.Errorf("list statefulsets: %w", err)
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
			annos:      kube.EffectiveAnnos(ctx, s),
			obj:        s,
		})
	}

	dss, err := d.AllDaemonSets(ctx)
	if err != nil {
		return nil, "daemonset list error", fmt.Errorf("list daemonsets: %w", err)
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
			annos:      kube.EffectiveAnnos(ctx, ds),
			obj:        ds,
		})
	}

	return workloads, "", nil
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
	var mu sync.Mutex
	eg, egctx := errgroup.WithContext(ctx)
	eg.SetLimit(driftFetchConcurrencyLimit)

	for ref := range needCMs {
		eg.Go(func() (err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("%s panic fetching configmap %s/%s: %v", opts.CheckTag, ref.ns, ref.name, r)
				}
			}()
			if egctx.Err() != nil {
				return nil
			}
			cm, gerr := d.GetConfigMap(egctx, ref.ns, ref.name)
			if apierrors.IsNotFound(gerr) {
				return nil
			}
			key := ref.ns + "/" + ref.name
			if opts.TolerateCMForbidden && apierrors.IsForbidden(gerr) {
				log.V(1).Info(opts.CheckTag+" skipped configmap (403)", "configmap", key, "error", gerr)
				mu.Lock()
				res.forbiddenCMs[key] = true
				mu.Unlock()
				return nil
			}
			if gerr != nil {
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
		})
	}

	for ref := range needSecs {
		eg.Go(func() (err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("%s panic fetching secret %s/%s: %v", opts.CheckTag, ref.ns, ref.name, r)
				}
			}()
			if egctx.Err() != nil {
				return nil
			}
			sec, gerr := d.GetSecret(egctx, ref.ns, ref.name)
			if apierrors.IsNotFound(gerr) {
				return nil
			}
			key := ref.ns + "/" + ref.name
			if apierrors.IsForbidden(gerr) {
				log.V(1).Info(opts.CheckTag+" skipped secret (403)", "secret", key, "error", gerr)
				mu.Lock()
				res.forbiddenSecs[key] = true
				mu.Unlock()
				return nil
			}
			if gerr != nil {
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
	}

	if err := eg.Wait(); err != nil {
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
