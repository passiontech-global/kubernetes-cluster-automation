package calicocontrollerspatcher

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestM36CalicoNodeValueFromClearedInPatch(t *testing.T) {
	ds := calicoNodeDS("", 3)
	ds.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{{
		Name: calicoIPAutoEnvName,
		ValueFrom: &corev1.EnvVarSource{
			FieldRef: &corev1.ObjectFieldSelector{FieldPath: "status.hostIP"},
		},
	}}
	if !calicoNodeNeedsPatch(ds) {
		t.Fatal("calico-node env using valueFrom must be detected as drifted")
	}
	if !strings.Contains(string(calicoNodePatch), `"valueFrom":null`) {
		t.Fatalf("calicoNodePatch must clear valueFrom with null to avoid 422 Invalid: %s", calicoNodePatch)
	}
}
