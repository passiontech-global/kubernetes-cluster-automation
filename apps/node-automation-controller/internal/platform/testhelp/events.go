// events.go — fake-clientset validation reactor enforcing the Kubernetes
// events.k8s.io/v1 admission rules client-go's fake tracker skips.
package testhelp

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/k8sname"
)

// EmulateEventsV1Validation teaches the fake clientset the real
// kube-apiserver events.k8s.io/v1 Create validation rules so tests fail on
// 422 Invalid shapes that client-go's fake tracker otherwise accepts:
//   - metadata.name must be a valid DNS-1123 subdomain (1..253 bytes)
//   - eventTime, reason, action, reportingController, reportingInstance non-empty
//   - note <= 1024 bytes, type in {Normal, Warning}
//   - regarding.namespace == "" requires event.namespace == "default";
//     otherwise regarding.namespace must equal event.namespace.
func EmulateEventsV1Validation(cs *fake.Clientset) {
	cs.PrependReactor("create", "events",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			ca, ok := a.(ktesting.CreateAction)
			if !ok || ca.GetResource().Group != eventsv1.GroupName {
				return false, nil, nil
			}
			ev, ok := ca.GetObject().(*eventsv1.Event)
			if !ok {
				return false, nil, nil
			}
			if errs := validateEventsV1Create(ca.GetNamespace(), ev); len(errs) > 0 {
				return true, nil, apierrors.NewInvalid(
					eventsv1.SchemeGroupVersion.WithKind("Event").GroupKind(),
					ev.Name, errs)
			}
			return false, nil, nil
		})
}

func validateEventsV1Create(reqNS string, ev *eventsv1.Event) field.ErrorList {
	var errs field.ErrorList
	ns := reqNS
	if ns == "" {
		ns = ev.Namespace
	}
	if ns == "" {
		errs = append(errs, field.Required(field.NewPath("metadata", "namespace"), "event namespace is required"))
	} else if ev.Namespace != "" && ev.Namespace != ns {
		errs = append(errs, field.Invalid(field.NewPath("metadata", "namespace"), ev.Namespace,
			fmt.Sprintf("does not match request namespace %q", ns)))
	}
	if ev.Name == "" || !k8sname.IsValidDNS1123Subdomain(ev.Name) {
		errs = append(errs, field.Invalid(field.NewPath("metadata", "name"), ev.Name,
			"must be a valid RFC-1123 DNS subdomain (<= 253 bytes)"))
	}
	if ev.EventTime.IsZero() {
		errs = append(errs, field.Required(field.NewPath("eventTime"), "eventTime is required"))
	}
	if ev.Reason == "" {
		errs = append(errs, field.Required(field.NewPath("reason"), "reason is required"))
	}
	if ev.Action == "" {
		errs = append(errs, field.Required(field.NewPath("action"), "action is required"))
	}
	if ev.ReportingController == "" {
		errs = append(errs, field.Required(field.NewPath("reportingController"), "reportingController is required"))
	}
	if ev.ReportingInstance == "" {
		errs = append(errs, field.Required(field.NewPath("reportingInstance"), "reportingInstance is required"))
	}
	if len(ev.Note) > 1024 {
		errs = append(errs, field.TooLong(field.NewPath("note"), ev.Note, 1024))
	}
	if ev.Type != corev1.EventTypeNormal && ev.Type != corev1.EventTypeWarning {
		errs = append(errs, field.NotSupported(field.NewPath("type"), ev.Type,
			[]string{corev1.EventTypeNormal, corev1.EventTypeWarning}))
	}
	if ev.Regarding.Namespace == "" {
		if ns != metav1.NamespaceDefault {
			errs = append(errs, field.Invalid(field.NewPath("regarding", "namespace"),
				ev.Regarding.Namespace, "does not match event.namespace"))
		}
	} else if ns != ev.Regarding.Namespace {
		errs = append(errs, field.Invalid(field.NewPath("regarding", "namespace"),
			ev.Regarding.Namespace, "does not match event.namespace"))
	}
	return errs
}
