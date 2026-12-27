// cel_policy_mutating.go — MutatingAdmissionPolicy v1/v1beta1/v1alpha1
// census loader and generic version adapter (split from cel_policy.go).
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

func makeMutatingVersionClient[P, B any](
	apiVersion string,
	listP func(context.Context, metav1.ListOptions) ([]P, string, error),
	toPolicyView func(*P) policyView,
	listB func(context.Context, metav1.ListOptions) ([]B, string, error),
	toBindingView func(*B) bindingView,
) mutatingVersionClient {
	return mutatingVersionClient{
		apiVersion: apiVersion,
		listPolicies: func(ctx context.Context, opts metav1.ListOptions) ([]policyView, error) {
			items, err := kube.ListAll(ctx, opts, listP)
			if err != nil {
				return nil, err
			}
			views := make([]policyView, len(items))
			for i := range items {
				views[i] = toPolicyView(&items[i])
			}
			return views, nil
		},
		listBindings: func(ctx context.Context, opts metav1.ListOptions) ([]bindingView, error) {
			items, err := kube.ListAll(ctx, opts, listB)
			if err != nil {
				return nil, err
			}
			views := make([]bindingView, len(items))
			for i := range items {
				views[i] = toBindingView(&items[i])
			}
			return views, nil
		},
	}
}

func initMutatingPolicyView(
	v policyView,
	apiVersion string,
	meta metav1.Object,
	fp *admissionv1.FailurePolicyType,
	rp admissionv1.ReinvocationPolicyType,
	mc *admissionv1.MatchResources,
	conds []admissionv1.MatchCondition,
	pk *admissionv1.ParamKind,
) policyView {
	v.Kind = KindMutatingPolicy
	v.APIVersion = apiVersion
	v.Name = meta.GetName()
	v.UID = meta.GetUID()
	v.Annotations = meta.GetAnnotations()
	v.Object = meta
	v.FailurePolicy = fp
	v.ReinvocationPolicy = rp
	v.MatchConstraints = mc
	v.MatchConditions = conds
	v.ParamKind = pk
	return v
}

func convertMatchConditions[S any](in []S) []admissionv1.MatchCondition {
	if len(in) == 0 {
		return nil
	}
	dst := convertViaJSON[[]S, []admissionv1.MatchCondition](&in)
	if dst == nil {
		return nil
	}
	return *dst
}

func mutatingVersionClients(g *guardstate.Guard) []mutatingVersionClient {
	var toV1View func(*admissionv1.MutatingAdmissionPolicy) policyView
	toV1View = func(p *admissionv1.MutatingAdmissionPolicy) policyView {
		return initMutatingPolicyView(policyView{
			patchFn: func(ctx context.Context, payload []byte) (*policyView, error) {
				patched, err := g.CS.AdmissionregistrationV1().MutatingAdmissionPolicies().
					Patch(ctx, p.Name, types.MergePatchType, payload, metav1.PatchOptions{})
				if err != nil {
					return nil, err
				}
				v := toV1View(patched)
				return &v, nil
			},
		}, "admissionregistration.k8s.io/v1", p,
			p.Spec.FailurePolicy, p.Spec.ReinvocationPolicy,
			p.Spec.MatchConstraints, p.Spec.MatchConditions, p.Spec.ParamKind)
	}

	var toV1Beta1View func(*admissionv1beta1.MutatingAdmissionPolicy) policyView
	toV1Beta1View = func(p *admissionv1beta1.MutatingAdmissionPolicy) policyView {
		return initMutatingPolicyView(policyView{
			patchFn: func(ctx context.Context, payload []byte) (*policyView, error) {
				patched, err := g.CS.AdmissionregistrationV1beta1().MutatingAdmissionPolicies().
					Patch(ctx, p.Name, types.MergePatchType, payload, metav1.PatchOptions{})
				if err != nil {
					return nil, err
				}
				v := toV1Beta1View(patched)
				return &v, nil
			},
		}, "admissionregistration.k8s.io/v1beta1", p,
			convertFailurePolicy(p.Spec.FailurePolicy),
			p.Spec.ReinvocationPolicy,
			convertViaJSON[admissionv1beta1.MatchResources, admissionv1.MatchResources](p.Spec.MatchConstraints),
			convertMatchConditions(p.Spec.MatchConditions),
			convertViaJSON[admissionv1beta1.ParamKind, admissionv1.ParamKind](p.Spec.ParamKind))
	}

	var toV1Alpha1View func(*admissionv1alpha1.MutatingAdmissionPolicy) policyView
	toV1Alpha1View = func(p *admissionv1alpha1.MutatingAdmissionPolicy) policyView {
		return initMutatingPolicyView(policyView{
			patchFn: func(ctx context.Context, payload []byte) (*policyView, error) {
				patched, err := g.CS.AdmissionregistrationV1alpha1().MutatingAdmissionPolicies().
					Patch(ctx, p.Name, types.MergePatchType, payload, metav1.PatchOptions{})
				if err != nil {
					return nil, err
				}
				v := toV1Alpha1View(patched)
				return &v, nil
			},
		}, "admissionregistration.k8s.io/v1alpha1", p,
			convertFailurePolicy(p.Spec.FailurePolicy),
			p.Spec.ReinvocationPolicy,
			convertViaJSON[admissionv1alpha1.MatchResources, admissionv1.MatchResources](p.Spec.MatchConstraints),
			convertMatchConditions(p.Spec.MatchConditions),
			convertViaJSON[admissionv1alpha1.ParamKind, admissionv1.ParamKind](p.Spec.ParamKind))
	}

	return []mutatingVersionClient{
		makeMutatingVersionClient(
			"admissionregistration.k8s.io/v1",
			func(ctx context.Context, o metav1.ListOptions) ([]admissionv1.MutatingAdmissionPolicy, string, error) {
				l, e := g.CS.AdmissionregistrationV1().MutatingAdmissionPolicies().List(ctx, o)
				if e != nil {
					return nil, "", e
				}
				return l.Items, l.Continue, nil
			},
			toV1View,
			func(ctx context.Context, o metav1.ListOptions) ([]admissionv1.MutatingAdmissionPolicyBinding, string, error) {
				l, e := g.CS.AdmissionregistrationV1().MutatingAdmissionPolicyBindings().List(ctx, o)
				if e != nil {
					return nil, "", e
				}
				return l.Items, l.Continue, nil
			},
			func(b *admissionv1.MutatingAdmissionPolicyBinding) bindingView {
				return bindingView{
					APIVersion:     "admissionregistration.k8s.io/v1",
					Name:           b.Name,
					UID:            b.UID,
					PolicyName:     b.Spec.PolicyName,
					ParamRef:       b.Spec.ParamRef,
					MatchResources: b.Spec.MatchResources,
				}
			},
		),
		makeMutatingVersionClient(
			"admissionregistration.k8s.io/v1beta1",
			func(ctx context.Context, o metav1.ListOptions) ([]admissionv1beta1.MutatingAdmissionPolicy, string, error) {
				l, e := g.CS.AdmissionregistrationV1beta1().MutatingAdmissionPolicies().List(ctx, o)
				if e != nil {
					return nil, "", e
				}
				return l.Items, l.Continue, nil
			},
			toV1Beta1View,
			func(ctx context.Context, o metav1.ListOptions) ([]admissionv1beta1.MutatingAdmissionPolicyBinding, string, error) {
				l, e := g.CS.AdmissionregistrationV1beta1().MutatingAdmissionPolicyBindings().List(ctx, o)
				if e != nil {
					return nil, "", e
				}
				return l.Items, l.Continue, nil
			},
			func(b *admissionv1beta1.MutatingAdmissionPolicyBinding) bindingView {
				return bindingView{
					APIVersion:     "admissionregistration.k8s.io/v1beta1",
					Name:           b.Name,
					UID:            b.UID,
					PolicyName:     b.Spec.PolicyName,
					ParamRef:       convertViaJSON[admissionv1beta1.ParamRef, admissionv1.ParamRef](b.Spec.ParamRef),
					MatchResources: convertViaJSON[admissionv1beta1.MatchResources, admissionv1.MatchResources](b.Spec.MatchResources),
				}
			},
		),
		makeMutatingVersionClient(
			"admissionregistration.k8s.io/v1alpha1",
			func(ctx context.Context, o metav1.ListOptions) ([]admissionv1alpha1.MutatingAdmissionPolicy, string, error) {
				l, e := g.CS.AdmissionregistrationV1alpha1().MutatingAdmissionPolicies().List(ctx, o)
				if e != nil {
					return nil, "", e
				}
				return l.Items, l.Continue, nil
			},
			toV1Alpha1View,
			func(ctx context.Context, o metav1.ListOptions) ([]admissionv1alpha1.MutatingAdmissionPolicyBinding, string, error) {
				l, e := g.CS.AdmissionregistrationV1alpha1().MutatingAdmissionPolicyBindings().List(ctx, o)
				if e != nil {
					return nil, "", e
				}
				return l.Items, l.Continue, nil
			},
			func(b *admissionv1alpha1.MutatingAdmissionPolicyBinding) bindingView {
				return bindingView{
					APIVersion:     "admissionregistration.k8s.io/v1alpha1",
					Name:           b.Name,
					UID:            b.UID,
					PolicyName:     b.Spec.PolicyName,
					ParamRef:       convertViaJSON[admissionv1alpha1.ParamRef, admissionv1.ParamRef](b.Spec.ParamRef),
					MatchResources: convertViaJSON[admissionv1alpha1.MatchResources, admissionv1.MatchResources](b.Spec.MatchResources),
				}
			},
		),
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
