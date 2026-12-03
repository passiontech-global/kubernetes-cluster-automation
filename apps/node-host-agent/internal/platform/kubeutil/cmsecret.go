// cmsecret.go — native Kubernetes API ConfigMap and Secret read/upsert
// helpers for one-shot ops subcommands (kine-backup, dr-verify,
// nebula-rotate) and their metrics exporters, eliminating kubectl
// status-sync sidecars.
package kubeutil

import (
	"context"
	"fmt"
	"maps"
	"os"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/util/retry"
)

// InClusterOrKubeconfigClient builds a Kubernetes clientset from the
// pod's ServiceAccount token, falling back to $KUBECONFIG when outside a
// cluster. Uses JSON wire format so small ConfigMap/Secret requests stay
// compatible with standard API servers and httptest mocks alike.
func InClusterOrKubeconfigClient(timeout time.Duration) (kubernetes.Interface, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		if kc := os.Getenv("KUBECONFIG"); kc != "" {
			cfg, err = clientcmd.BuildConfigFromFlags("", kc)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("build kube config: %w", err)
	}
	if timeout > 0 && cfg.Timeout <= 0 {
		cfg.Timeout = timeout
	}
	cfg.AcceptContentTypes = "application/json"
	cfg.ContentType = "application/json"
	return kubernetes.NewForConfig(cfg)
}

// GetConfigMap fetches ns/name, returning (nil, nil) on 404 NotFound.
func GetConfigMap(ctx context.Context, cs kubernetes.Interface, ns, name string) (*corev1.ConfigMap, error) {
	cm, err := cs.CoreV1().ConfigMaps(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return cm, nil
}

// UpsertConfigMap creates or updates ns/name with retry-on-conflict,
// replacing labels, annotations, and data with the supplied values.
func UpsertConfigMap(
	ctx context.Context,
	cs kubernetes.Interface,
	ns, name string,
	labels, annotations, data map[string]string,
) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		cur, err := cs.CoreV1().ConfigMaps(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				return err
			}
			_, createErr := cs.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:        name,
					Namespace:   ns,
					Labels:      maps.Clone(labels),
					Annotations: maps.Clone(annotations),
				},
				Data: maps.Clone(data),
			}, metav1.CreateOptions{})
			if apierrors.IsAlreadyExists(createErr) {
				return apierrors.NewConflict(corev1.Resource("configmaps"), name, createErr)
			}
			return createErr
		}
		next := cur.DeepCopy()
		if len(labels) > 0 {
			if next.Labels == nil {
				next.Labels = map[string]string{}
			}
			maps.Copy(next.Labels, labels)
		}
		if len(annotations) > 0 {
			if next.Annotations == nil {
				next.Annotations = map[string]string{}
			}
			maps.Copy(next.Annotations, annotations)
		}
		next.Data = maps.Clone(data)
		_, updateErr := cs.CoreV1().ConfigMaps(ns).Update(ctx, next, metav1.UpdateOptions{})
		return updateErr
	})
}

// GetSecret fetches ns/name, returning (nil, nil) on 404 NotFound.
func GetSecret(ctx context.Context, cs kubernetes.Interface, ns, name string) (*corev1.Secret, error) {
	sec, err := cs.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return sec, nil
}

// UpsertSecret creates or updates an Opaque Secret with retry-on-conflict,
// replacing labels, annotations, and byte data with the supplied values.
func UpsertSecret(
	ctx context.Context,
	cs kubernetes.Interface,
	ns, name string,
	labels, annotations map[string]string,
	data map[string][]byte,
) error {
	cloneData := func() map[string][]byte {
		out := make(map[string][]byte, len(data))
		for k, v := range data {
			cp := make([]byte, len(v))
			copy(cp, v)
			out[k] = cp
		}
		return out
	}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		cur, err := cs.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				return err
			}
			_, createErr := cs.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:        name,
					Namespace:   ns,
					Labels:      maps.Clone(labels),
					Annotations: maps.Clone(annotations),
				},
				Type: corev1.SecretTypeOpaque,
				Data: cloneData(),
			}, metav1.CreateOptions{})
			if apierrors.IsAlreadyExists(createErr) {
				return apierrors.NewConflict(corev1.Resource("secrets"), name, createErr)
			}
			return createErr
		}
		next := cur.DeepCopy()
		if len(labels) > 0 {
			if next.Labels == nil {
				next.Labels = map[string]string{}
			}
			maps.Copy(next.Labels, labels)
		}
		if len(annotations) > 0 {
			if next.Annotations == nil {
				next.Annotations = map[string]string{}
			}
			maps.Copy(next.Annotations, annotations)
		}
		next.Type = corev1.SecretTypeOpaque
		next.Data = cloneData()
		_, updateErr := cs.CoreV1().Secrets(ns).Update(ctx, next, metav1.UpdateOptions{})
		return updateErr
	})
}
