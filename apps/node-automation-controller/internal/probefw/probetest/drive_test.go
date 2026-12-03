package probetest

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

type checkFunc func(context.Context) probefw.Result

func (f checkFunc) Run(ctx context.Context) probefw.Result { return f(ctx) }

func TestDriveInstallsSweepCtxAndReturnsResult(t *testing.T) {
	frozen := time.Date(2026, 12, 3, 1, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-0", UID: "u1"},
	})
	d := &probefw.Deps{
		CS:  cs,
		Now: func() time.Time { return frozen },
	}

	var count int
	res := Drive(t, nil, d, checkFunc(func(ctx context.Context) probefw.Result {
		pods1, err := d.AllPods(ctx)
		if err != nil {
			return probefw.Result{Infra: err}
		}
		pods2, err := d.AllPods(ctx)
		if err != nil {
			return probefw.Result{Infra: err}
		}
		if len(pods1) != 1 || len(pods2) != 1 {
			return probefw.Result{Why: "unexpected pod count"}
		}
		count = len(pods1)
		return probefw.Result{Pass: true}
	}))
	if !res.Pass || res.Infra != nil || count != 1 {
		t.Fatalf("Drive = %+v (count=%d), want Pass=true count=1", res, count)
	}
}

func TestDriveVerifiesSweepUnmutated(t *testing.T) {
	cs := fake.NewSimpleClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-0", UID: "u1"},
	})
	d := &probefw.Deps{CS: cs}

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("Drive did not panic on in-place sweep snapshot mutation")
		}
	}()
	Drive(t, t.Context(), d, checkFunc(func(ctx context.Context) probefw.Result {
		pods, err := d.AllPods(ctx)
		if err != nil {
			return probefw.Result{Infra: err}
		}
		pods[0].Spec.NodeName = "mutated-in-place"
		return probefw.Result{Pass: true}
	}))
}
