// cel_policy_mutating.go — MutatingAdmissionPolicy v1/v1beta1/v1alpha1
// census loader and version adapters (split from cel_policy.go).
package celpolicy

import (
	"context"
	json "encoding/json/v2"
	"fmt"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	admissionv1alpha1 "k8s.io/api/admissionregistration/v1alpha1"
	admissionv1beta1 "k8s.io/api/admissionregistration/v1beta1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func convertFailurePolicy[S ~string](fp *S) *admissionv1.FailurePolicyType {
	if fp == nil {
		return nil
	}
	v := admissionv1.FailurePolicyType(*fp)
	return &v
}

func convertViaJSON[Src, Dst any](src *Src) *Dst {
	if src == nil {
		return nil
	}
	raw, err := json.Marshal(src)
	if err != nil {
		return nil
	}
	var dst Dst
	if err := json.Unmarshal(raw, &dst); err != nil {
		return nil
	}
	return &dst
}

type mutatingVersionClient struct {
	apiVersion   string
	listPolicies func(context.Context, metav1.ListOptions) ([]policyView, error)
	listBindings func(context.Context, metav1.ListOptions) ([]bindingView, error)
}

func mutatingVersionClients(g *guardstate.Guard) []mutatingVersionClient {
	return []mutatingVersionClient{
		{
			apiVersion: "admissionregistration.k8s.io/v1",
			listPolicies: func(ctx context.Context, opts metav1.ListOptions) ([]policyView, error) {
				items, err := kube.ListAll(ctx, opts, func(ctx context.Context, o metav1.ListOptions) ([]admissionv1.MutatingAdmissionPolicy, string, error) {
					l, e := g.CS.AdmissionregistrationV1().MutatingAdmissionPolicies().List(ctx, o)
					if e != nil {
						return nil, "", e
					}
					return l.Items, l.Continue, nil
				})
				if err != nil {
					return nil, err
				}
				views := make([]policyView, len(items))
				for i := range items {
					views[i] = mutatingPolicyViewV1(g, &items[i])
				}
				return views, nil
			},
			listBindings: func(ctx context.Context, opts metav1.ListOptions) ([]bindingView, error) {
				items, err := kube.ListAll(ctx, opts, func(ctx context.Context, o metav1.ListOptions) ([]admissionv1.MutatingAdmissionPolicyBinding, string, error) {
					l, e := g.CS.AdmissionregistrationV1().MutatingAdmissionPolicyBindings().List(ctx, o)
					if e != nil {
						return nil, "", e
					}
					return l.Items, l.Continue, nil
				})
				if err != nil {
					return nil, err
				}
				views := make([]bindingView, len(items))
				for i := range items {
					b := &items[i]
					views[i] = bindingView{
						APIVersion:     "admissionregistration.k8s.io/v1",
						Name:           b.Name,
						UID:            b.UID,
						PolicyName:     b.Spec.PolicyName,
						ParamRef:       b.Spec.ParamRef,
						MatchResources: b.Spec.MatchResources,
					}
				}
				return views, nil
			},
		},
		{
			apiVersion: "admissionregistration.k8s.io/v1beta1",
			listPolicies: func(ctx context.Context, opts metav1.ListOptions) ([]policyView, error) {
				items, err := kube.ListAll(ctx, opts, func(ctx context.Context, o metav1.ListOptions) ([]admissionv1beta1.MutatingAdmissionPolicy, string, error) {
					l, e := g.CS.AdmissionregistrationV1beta1().MutatingAdmissionPolicies().List(ctx, o)
					if e != nil {
						return nil, "", e
					}
					return l.Items, l.Continue, nil
				})
				if err != nil {
					return nil, err
				}
				views := make([]policyView, len(items))
				for i := range items {
					views[i] = mutatingPolicyViewV1Beta1(g, &items[i])
				}
				return views, nil
			},
			listBindings: func(ctx context.Context, opts metav1.ListOptions) ([]bindingView, error) {
				items, err := kube.ListAll(ctx, opts, func(ctx context.Context, o metav1.ListOptions) ([]admissionv1beta1.MutatingAdmissionPolicyBinding, string, error) {
					l, e := g.CS.AdmissionregistrationV1beta1().MutatingAdmissionPolicyBindings().List(ctx, o)
					if e != nil {
						return nil, "", e
					}
					return l.Items, l.Continue, nil
				})
				if err != nil {
					return nil, err
				}
				views := make([]bindingView, len(items))
				for i := range items {
					b := &items[i]
					views[i] = bindingView{
						APIVersion:     "admissionregistration.k8s.io/v1beta1",
						Name:           b.Name,
						UID:            b.UID,
						PolicyName:     b.Spec.PolicyName,
						ParamRef:       convertViaJSON[admissionv1beta1.ParamRef, admissionv1.ParamRef](b.Spec.ParamRef),
						MatchResources: convertViaJSON[admissionv1beta1.MatchResources, admissionv1.MatchResources](b.Spec.MatchResources),
					}
				}
				return views, nil
			},
		},
		{
			apiVersion: "admissionregistration.k8s.io/v1alpha1",
			listPolicies: func(ctx context.Context, opts metav1.ListOptions) ([]policyView, error) {
				items, err := kube.ListAll(ctx, opts, func(ctx context.Context, o metav1.ListOptions) ([]admissionv1alpha1.MutatingAdmissionPolicy, string, error) {
					l, e := g.CS.AdmissionregistrationV1alpha1().MutatingAdmissionPolicies().List(ctx, o)
					if e != nil {
						return nil, "", e
					}
					return l.Items, l.Continue, nil
				})
				if err != nil {
					return nil, err
				}
				views := make([]policyView, len(items))
				for i := range items {
					views[i] = mutatingPolicyViewV1Alpha1(g, &items[i])
				}
				return views, nil
			},
			listBindings: func(ctx context.Context, opts metav1.ListOptions) ([]bindingView, error) {
				items, err := kube.ListAll(ctx, opts, func(ctx context.Context, o metav1.ListOptions) ([]admissionv1alpha1.MutatingAdmissionPolicyBinding, string, error) {
					l, e := g.CS.AdmissionregistrationV1alpha1().MutatingAdmissionPolicyBindings().List(ctx, o)
					if e != nil {
						return nil, "", e
					}
					return l.Items, l.Continue, nil
				})
				if err != nil {
					return nil, err
				}
				views := make([]bindingView, len(items))
				for i := range items {
					b := &items[i]
					views[i] = bindingView{
						APIVersion:     "admissionregistration.k8s.io/v1alpha1",
						Name:           b.Name,
						UID:            b.UID,
						PolicyName:     b.Spec.PolicyName,
						ParamRef:       convertViaJSON[admissionv1alpha1.ParamRef, admissionv1.ParamRef](b.Spec.ParamRef),
						MatchResources: convertViaJSON[admissionv1alpha1.MatchResources, admissionv1.MatchResources](b.Spec.MatchResources),
					}
				}
				return views, nil
			},
		},
	}
}

func loadMutatingPolicies(ctx context.Context, g *guardstate.Guard) kindCensus {
	log := logf.FromContext(ctx)
	opts := metav1.ListOptions{ResourceVersion: "0", Limit: kube.DefaultListPageSize}
	clients := mutatingVersionClients(g)

	var policies []policyView
	matchedIdx := -1
	for i, c := range clients {
		items, err := c.listPolicies(ctx, opts)
		if err == nil {
			policies = items
			matchedIdx = i
			break
		}
		if kube.IsCRDAbsent(err) {
			log.V(1).Info("MutatingAdmissionPolicy API version not served — trying fallback",
				"apiVersion", c.apiVersion, "error", err)
			continue
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("MutatingAdmissionPolicy list forbidden (403) — skipping",
				"apiVersion", c.apiVersion, "error", err)
			return kindCensus{kind: KindMutatingPolicy, skipped: true}
		}
		return kindCensus{kind: KindMutatingPolicy, skipped: true, err: fmt.Errorf("list mutatingadmissionpolicies: %w", err)}
	}
	if matchedIdx < 0 {
		log.V(1).Info("MutatingAdmissionPolicy API not served on v1/v1beta1/v1alpha1 — skipping")
		return kindCensus{kind: KindMutatingPolicy, absent: true}
	}

	bindingOrder := make([]int, 0, len(clients))
	bindingOrder = append(bindingOrder, matchedIdx)
	for i := range clients {
		if i != matchedIdx {
			bindingOrder = append(bindingOrder, i)
		}
	}

	var bindings []bindingView
	bindingsLoaded := false
	for _, idx := range bindingOrder {
		c := clients[idx]
		items, err := c.listBindings(ctx, opts)
		if err == nil {
			bindings = items
			bindingsLoaded = true
			break
		}
		if kube.IsCRDAbsent(err) {
			log.V(1).Info("MutatingAdmissionPolicyBinding API version not served — trying fallback",
				"apiVersion", c.apiVersion, "error", err)
			continue
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("MutatingAdmissionPolicyBinding list forbidden (403) — skipping",
				"apiVersion", c.apiVersion, "error", err)
			return kindCensus{kind: KindMutatingPolicy, skipped: true}
		}
		return kindCensus{kind: KindMutatingPolicy, skipped: true, err: fmt.Errorf("list mutatingadmissionpolicybindings: %w", err)}
	}
	if !bindingsLoaded {
		log.V(1).Info("MutatingAdmissionPolicyBinding API not served on v1/v1beta1/v1alpha1 — skipping")
		return kindCensus{kind: KindMutatingPolicy, absent: true}
	}

	out := kindCensus{
		kind:     KindMutatingPolicy,
		policies: policies,
		bindings: make(map[string][]bindingView),
	}
	for _, b := range bindings {
		out.bindings[b.PolicyName] = append(out.bindings[b.PolicyName], b)
	}
	return out
}

func mutatingPolicyViewV1(g *guardstate.Guard, p *admissionv1.MutatingAdmissionPolicy) policyView {
	return policyView{
		Kind:             KindMutatingPolicy,
		APIVersion:       "admissionregistration.k8s.io/v1",
		Name:             p.Name,
		UID:              p.UID,
		Annotations:      p.Annotations,
		Object:           p,
		FailurePolicy:    p.Spec.FailurePolicy,
		MatchConstraints: p.Spec.MatchConstraints,
		ParamKind:        p.Spec.ParamKind,
		patchFn: func(ctx context.Context, payload []byte) (*policyView, error) {
			patched, err := g.CS.AdmissionregistrationV1().MutatingAdmissionPolicies().
				Patch(ctx, p.Name, types.MergePatchType, payload, metav1.PatchOptions{})
			if err != nil {
				return nil, err
			}
			v := mutatingPolicyViewV1(g, patched)
			return &v, nil
		},
	}
}

func mutatingPolicyViewV1Beta1(g *guardstate.Guard, p *admissionv1beta1.MutatingAdmissionPolicy) policyView {
	return policyView{
		Kind:             KindMutatingPolicy,
		APIVersion:       "admissionregistration.k8s.io/v1beta1",
		Name:             p.Name,
		UID:              p.UID,
		Annotations:      p.Annotations,
		Object:           p,
		FailurePolicy:    convertFailurePolicy(p.Spec.FailurePolicy),
		MatchConstraints: convertViaJSON[admissionv1beta1.MatchResources, admissionv1.MatchResources](p.Spec.MatchConstraints),
		ParamKind:        convertViaJSON[admissionv1beta1.ParamKind, admissionv1.ParamKind](p.Spec.ParamKind),
		patchFn: func(ctx context.Context, payload []byte) (*policyView, error) {
			patched, err := g.CS.AdmissionregistrationV1beta1().MutatingAdmissionPolicies().
				Patch(ctx, p.Name, types.MergePatchType, payload, metav1.PatchOptions{})
			if err != nil {
				return nil, err
			}
			v := mutatingPolicyViewV1Beta1(g, patched)
			return &v, nil
		},
	}
}

func mutatingPolicyViewV1Alpha1(g *guardstate.Guard, p *admissionv1alpha1.MutatingAdmissionPolicy) policyView {
	return policyView{
		Kind:             KindMutatingPolicy,
		APIVersion:       "admissionregistration.k8s.io/v1alpha1",
		Name:             p.Name,
		UID:              p.UID,
		Annotations:      p.Annotations,
		Object:           p,
		FailurePolicy:    convertFailurePolicy(p.Spec.FailurePolicy),
		MatchConstraints: convertViaJSON[admissionv1alpha1.MatchResources, admissionv1.MatchResources](p.Spec.MatchConstraints),
		ParamKind:        convertViaJSON[admissionv1alpha1.ParamKind, admissionv1.ParamKind](p.Spec.ParamKind),
		patchFn: func(ctx context.Context, payload []byte) (*policyView, error) {
			patched, err := g.CS.AdmissionregistrationV1alpha1().MutatingAdmissionPolicies().
				Patch(ctx, p.Name, types.MergePatchType, payload, metav1.PatchOptions{})
			if err != nil {
				return nil, err
			}
			v := mutatingPolicyViewV1Alpha1(g, patched)
			return &v, nil
		},
	}
}
