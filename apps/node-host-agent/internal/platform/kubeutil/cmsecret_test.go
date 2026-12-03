package kubeutil

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestConfigMapAndSecretUpsert(t *testing.T) {
	cs := fake.NewSimpleClientset()
	ctx := t.Context()

	// Missing returns nil, nil
	cm, err := GetConfigMap(ctx, cs, "node-ops", "status-cm")
	if err != nil || cm != nil {
		t.Fatalf("GetConfigMap missing = (%v, %v)", cm, err)
	}
	sec, err := GetSecret(ctx, cs, "node-ops", "nebula-node-certs")
	if err != nil || sec != nil {
		t.Fatalf("GetSecret missing = (%v, %v)", sec, err)
	}

	// Create via Upsert
	labels := map[string]string{"app.kubernetes.io/name": "test"}
	annos := map[string]string{"kustomize.toolkit.fluxcd.io/prune": "disabled"}
	if err := UpsertConfigMap(ctx, cs, "node-ops", "status-cm", labels, annos, map[string]string{"state": "ok"}); err != nil {
		t.Fatalf("UpsertConfigMap create: %v", err)
	}
	if err := UpsertSecret(ctx, cs, "node-ops", "nebula-node-certs", labels, annos, map[string][]byte{"ca.crt": []byte("abc")}); err != nil {
		t.Fatalf("UpsertSecret create: %v", err)
	}

	// Update via Upsert
	if err := UpsertConfigMap(ctx, cs, "node-ops", "status-cm", labels, nil, map[string]string{"state": "updated"}); err != nil {
		t.Fatalf("UpsertConfigMap update: %v", err)
	}
	gotCM, err := GetConfigMap(ctx, cs, "node-ops", "status-cm")
	if err != nil || gotCM == nil || gotCM.Data["state"] != "updated" {
		t.Fatalf("gotCM = %+v, err = %v", gotCM, err)
	}
	if gotCM.Annotations["kustomize.toolkit.fluxcd.io/prune"] != "disabled" {
		t.Fatalf("annotation lost on update: %+v", gotCM.Annotations)
	}

	if err := UpsertSecret(ctx, cs, "node-ops", "nebula-node-certs", labels, annos, map[string][]byte{"ca.crt": []byte("xyz")}); err != nil {
		t.Fatalf("UpsertSecret update: %v", err)
	}
	gotSec, err := GetSecret(ctx, cs, "node-ops", "nebula-node-certs")
	if err != nil || gotSec == nil || string(gotSec.Data["ca.crt"]) != "xyz" {
		t.Fatalf("gotSec = %+v, err = %v", gotSec, err)
	}
	if gotSec.Type != corev1.SecretTypeOpaque {
		t.Fatalf("secret type = %q", gotSec.Type)
	}

	// Verify pre-existing CM update preserves resourceVersion path
	cs2 := fake.NewSimpleClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "pre", Namespace: "node-ops"},
		Data:       map[string]string{"old": "1"},
	})
	if err := UpsertConfigMap(ctx, cs2, "node-ops", "pre", nil, nil, map[string]string{"new": "2"}); err != nil {
		t.Fatalf("UpsertConfigMap existing: %v", err)
	}
	gotPre, _ := GetConfigMap(ctx, cs2, "node-ops", "pre")
	if gotPre.Data["new"] != "2" || gotPre.Data["old"] != "" {
		t.Fatalf("expected replaced Data map, got %+v", gotPre.Data)
	}
}
