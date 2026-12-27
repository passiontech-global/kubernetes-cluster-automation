package fencecfg

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
)

func makeTemplateObj(ns, name, agent, secretName string, shared, nodePlug, selector map[string]any) *unstructured.Unstructured {
	tmplSpec := map[string]any{
		"agent":            agent,
		"sharedparameters": shared,
		"nodeparameters": map[string]any{
			"--plug": nodePlug,
		},
	}
	if secretName != "" {
		tmplSpec["secretName"] = secretName
	}
	if selector != nil {
		tmplSpec["nodeSelector"] = selector
	}
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "fence-agents-remediation.medik8s.io/v1alpha1",
			"kind":       "FenceAgentsRemediationTemplate",
			"metadata": map[string]any{
				"namespace": ns,
				"name":      name,
			},
			"spec": map[string]any{
				"template": map[string]any{
					"spec": tmplSpec,
				},
			},
		},
	}
}

func makeNode(name string, labels map[string]string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: labels,
		},
	}
}

func TestListTemplatesCRDAbsentAndForbidden(t *testing.T) {
	t.Parallel()

	// CRD absent (404 NotFound) -> avail=false, err=nil.
	kinds := map[schema.GroupVersionResource]string{
		k8smeta.GVRFenceAgentsRemediationTemplate: "FenceAgentsRemediationTemplateList",
	}
	dynAbsent := testhelp.NewFakeDyn(kinds)
	dynAbsent.PrependReactor("list", "fenceagentsremediationtemplates", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: k8smeta.GVRFenceAgentsRemediationTemplate.Group, Resource: "fenceagentsremediationtemplates"}, "")
	})
	tmpls, avail, err := ListTemplates(t.Context(), dynAbsent)
	if err != nil || avail || len(tmpls) != 0 {
		t.Fatalf("absent CRD: got (%d, avail=%v, err=%v), want (0, false, nil)", len(tmpls), avail, err)
	}

	// 403 Forbidden -> ErrForbidden, avail=false.
	dynForbidden := testhelp.NewFakeDyn(kinds)
	dynForbidden.PrependReactor("list", "fenceagentsremediationtemplates", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: k8smeta.GVRFenceAgentsRemediationTemplate.Group, Resource: "fenceagentsremediationtemplates"}, "", errors.New("rbac denied"))
	})
	_, avail, err = ListTemplates(t.Context(), dynForbidden)
	if avail || !errors.Is(err, ErrForbidden) {
		t.Fatalf("forbidden list: got (avail=%v, err=%v), want (false, ErrForbidden)", avail, err)
	}

	// Present + sorted, skipping unsupported provider.
	tB := makeTemplateObj("ns-b", "b-tmpl", "/usr/sbin/fence_datahub", "dh-sec", nil, map[string]any{"w2": "10.0.0.2"}, nil)
	tA := makeTemplateObj("ns-a", "a-tmpl", "fence_contabo", "ct-sec", nil, map[string]any{"w1": "101"}, nil)
	tSkip := makeTemplateObj("ns-a", "ipmi-tmpl", "fence_ipmilan", "", nil, nil, nil)
	dynOK := testhelp.NewFakeDyn(kinds, tB, tA, tSkip)

	tmpls, avail, err = ListTemplates(t.Context(), dynOK)
	if err != nil || !avail || len(tmpls) != 2 {
		t.Fatalf("list present: got (%d, avail=%v, err=%v), want (2, true, nil)", len(tmpls), avail, err)
	}
	if tmpls[0].Key != "ns-a/a-tmpl" || tmpls[1].Key != "ns-b/b-tmpl" {
		t.Fatalf("unexpected template order: %s, %s", tmpls[0].Key, tmpls[1].Key)
	}
}

func TestMatchNodeSelectionAndErrors(t *testing.T) {
	t.Parallel()

	tContabo := ParseTemplate(makeTemplateObj("medik8s", "contabo", "fence_contabo", "ct-sec",
		nil, map[string]any{"w1": "101"}, map[string]any{"provider": "contabo"}))
	tDatahub := ParseTemplate(makeTemplateObj("medik8s", "datahub", "fence_datahub", "dh-sec",
		nil, map[string]any{"w2": "10.0.0.2"}, nil))
	tDatahub2 := ParseTemplate(makeTemplateObj("medik8s", "datahub-dup", "fence_datahub", "dh-sec",
		nil, map[string]any{"w3": "10.0.0.3", "w-ambig": "10.0.0.9"}, nil))
	tDatahub2b := ParseTemplate(makeTemplateObj("medik8s", "datahub-dup2", "fence_datahub", "dh-sec",
		nil, map[string]any{"w-ambig": "10.0.0.10"}, nil))

	tmpls := []Template{tContabo, tDatahub, tDatahub2, tDatahub2b}

	// w1 matches tContabo by selector and nodeparameters.
	m, err := MatchNode(tmpls, makeNode("w1", map[string]string{"provider": "contabo"}))
	if err != nil || m.Template.Key != "medik8s/contabo" || m.Plug != "101" {
		t.Fatalf("MatchNode(w1) = (%+v, %v), want medik8s/contabo plug=101", m, err)
	}

	// w2 matches multiple empty-selector datahub templates, but only tDatahub maps w2.
	m, err = MatchNode(tmpls, makeNode("w2", nil))
	if err != nil || m.Template.Key != "medik8s/datahub" || m.Plug != "10.0.0.2" {
		t.Fatalf("MatchNode(w2) = (%+v, %v), want medik8s/datahub plug=10.0.0.2", m, err)
	}

	// Unmapped node -> ErrMissingNodeMapping.
	_, err = MatchNode(tmpls, makeNode("w-unmapped", nil))
	if !errors.Is(err, ErrMissingNodeMapping) {
		t.Fatalf("MatchNode(w-unmapped) err = %v, want ErrMissingNodeMapping", err)
	}

	// Node mapped by two templates -> ErrAmbiguousTemplate.
	_, err = MatchNode(tmpls, makeNode("w-ambig", nil))
	if !errors.Is(err, ErrAmbiguousTemplate) {
		t.Fatalf("MatchNode(w-ambig) err = %v, want ErrAmbiguousTemplate", err)
	}

	// No selector matches -> ErrTemplateNotFound.
	_, err = MatchNode([]Template{tContabo}, makeNode("w-other", map[string]string{"provider": "other"}))
	if !errors.Is(err, ErrTemplateNotFound) {
		t.Fatalf("MatchNode(w-other) err = %v, want ErrTemplateNotFound", err)
	}
}

func TestResolveCredentialsErrorsAndCaching(t *testing.T) {
	t.Parallel()

	cs := fake.NewSimpleClientset(
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "good-sec"},
			Data: map[string][]byte{
				"api_key": []byte("k123"),
			},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "empty-sec"},
			Data:       map[string][]byte{},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "incomplete-sec"},
			Data: map[string][]byte{
				"api-url": []byte("https://panel.example.com"),
			},
		},
	)
	var getCalls atomic.Int32
	cs.PrependReactor("get", "secrets", func(act k8stesting.Action) (bool, runtime.Object, error) {
		getCalls.Add(1)
		ga := act.(k8stesting.GetAction)
		switch ga.GetName() {
		case "forbidden-sec":
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, ga.GetName(), errors.New("forbidden"))
		case "transient-sec":
			return true, nil, apierrors.NewInternalError(errors.New("apiserver timeout"))
		}
		return false, nil, nil
	})
	getter := ClientsetSecretGetter(cs)
	cache := make(map[SecretRef]*corev1.Secret)

	// Good secret via annotation + cache reuse.
	objGood := makeTemplateObj("medik8s", "dh", "fence_datahub", "", nil, map[string]any{"w1": "1"}, nil)
	objGood.SetAnnotations(map[string]string{"passiontech.dev/fence-secret": "medik8s/good-sec"})
	tmplGood := ParseTemplate(objGood)

	params, err := ResolveCredentials(t.Context(), getter, &tmplGood, cache)
	if err != nil || params["api-key"] != "k123" {
		t.Fatalf("ResolveCredentials(good) = (%v, %v), want api-key=k123", params, err)
	}
	if _, err := ResolveCredentials(t.Context(), getter, &tmplGood, cache); err != nil {
		t.Fatalf("ResolveCredentials(good cached) err = %v", err)
	}
	if getCalls.Load() != 1 {
		t.Fatalf("expected 1 Secret GET due to cache, got %d", getCalls.Load())
	}

	// 404 Secret.
	t404 := ParseTemplate(makeTemplateObj("medik8s", "t404", "fence_datahub", "missing-sec", nil, nil, nil))
	if _, err := ResolveCredentials(t.Context(), getter, &t404, cache); !errors.Is(err, ErrSecretNotFound) || !IsSecretConfigError(err) {
		t.Fatalf("404 secret err = %v, want ErrSecretNotFound + IsSecretConfigError", err)
	}

	// 403 Secret.
	t403 := ParseTemplate(makeTemplateObj("medik8s", "t403", "fence_datahub", "forbidden-sec", nil, nil, nil))
	if _, err := ResolveCredentials(t.Context(), getter, &t403, cache); !errors.Is(err, ErrSecretForbidden) || !IsSecretConfigError(err) {
		t.Fatalf("403 secret err = %v, want ErrSecretForbidden + IsSecretConfigError", err)
	}

	// Empty Secret.
	tEmpty := ParseTemplate(makeTemplateObj("medik8s", "tempty", "fence_datahub", "empty-sec", nil, nil, nil))
	if _, err := ResolveCredentials(t.Context(), getter, &tEmpty, cache); !errors.Is(err, ErrSecretEmpty) || !IsSecretConfigError(err) {
		t.Fatalf("empty secret err = %v, want ErrSecretEmpty + IsSecretConfigError", err)
	}

	// Missing required cred keys.
	tIncomp := ParseTemplate(makeTemplateObj("medik8s", "tincomp", "fence_virtualizor", "incomplete-sec", nil, nil, nil))
	if _, err := ResolveCredentials(t.Context(), getter, &tIncomp, cache); !errors.Is(err, ErrMissingCredentials) || !IsSecretConfigError(err) {
		t.Fatalf("incomplete secret err = %v, want ErrMissingCredentials + IsSecretConfigError", err)
	}

	// Transient error must NOT classify as IsSecretConfigError.
	tTrans := ParseTemplate(makeTemplateObj("medik8s", "ttrans", "fence_datahub", "transient-sec", nil, nil, nil))
	if _, err := ResolveCredentials(t.Context(), getter, &tTrans, cache); err == nil || IsSecretConfigError(err) {
		t.Fatalf("transient secret err = %v, must NOT satisfy IsSecretConfigError", err)
	}
}

func TestProbeNodePowerAndEndToEndProviders(t *testing.T) {
	t.Parallel()

	// Contabo mock supporting running, stopped, unknown, 404, 401.
	contaboSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":300}`))
		case "/v1/compute/instances/101":
			_, _ = w.Write([]byte(`{"data":[{"instanceId":101,"name":"w1","status":"stopped"}]}`))
		case "/v1/compute/instances/102":
			_, _ = w.Write([]byte(`{"data":[{"instanceId":102,"name":"w2","status":"provisioning"}]}`))
		case "/v1/compute/instances/404":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
		case "/v1/compute/instances":
			_, _ = w.Write([]byte(`{"data":[{"instanceId":1,"name":"dup","status":"running"},{"instanceId":2,"name":"dup","status":"running"}]}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer contaboSrv.Close()

	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "ct-creds"},
		Data: map[string][]byte{
			"client-id":     []byte("cid"),
			"client-secret": []byte("csec"),
			"username":      []byte("u"),
			"password":      []byte("p"),
		},
	})

	tmplOff := makeTemplateObj("medik8s", "ct", "fence_contabo", "ct-creds",
		map[string]any{"--api-url": contaboSrv.URL + "/v1", "--auth-url": contaboSrv.URL + "/token"},
		map[string]any{
			"w-off":     "101",
			"w-unknown": "102",
			"w-missing": "404",
			"w-ambig":   "dup",
		},
		nil)
	tmpls := ParseTemplates([]unstructured.Unstructured{*tmplOff})
	getter := ClientsetSecretGetter(cs)

	// PowerOff via ProbeNodeFromTemplates (explicit test factory permitting httptest loopback).
	testFactory := func(provider string, p map[string]string) (fenceprobe.StatusLister, error) {
		return NewClientWithOptions(provider, p, ClientOptions{Timeout: time.Second, AllowLoopbackForTest: true})
	}
	_, res, err := ProbeNodeFromTemplates(t.Context(), getter, nil, testFactory, tmpls, makeNode("w-off", nil), time.Second)
	if err != nil || res.PowerState != fenceprobe.PowerOff || res.Instance == nil || res.Instance.ID != "101" {
		t.Fatalf("ProbeNodeFromTemplates(w-off) = (%+v, %v), want PowerOff id=101", res, err)
	}

	// PowerUnknown -> ErrPowerUnknown.
	_, res, err = ProbeNodeFromTemplates(t.Context(), getter, nil, testFactory, tmpls, makeNode("w-unknown", nil), time.Second)
	if !errors.Is(err, ErrPowerUnknown) || res.PowerState != fenceprobe.PowerUnknown {
		t.Fatalf("ProbeNodeFromTemplates(w-unknown) = (%+v, %v), want ErrPowerUnknown", res, err)
	}

	// NotFound -> ErrInstanceNotFound.
	_, _, err = ProbeNodeFromTemplates(t.Context(), getter, nil, testFactory, tmpls, makeNode("w-missing", nil), time.Second)
	if !errors.Is(err, ErrInstanceNotFound) {
		t.Fatalf("ProbeNodeFromTemplates(w-missing) err = %v, want ErrInstanceNotFound", err)
	}

	// Ambiguous -> ErrAmbiguousInstance.
	_, _, err = ProbeNodeFromTemplates(t.Context(), getter, nil, testFactory, tmpls, makeNode("w-ambig", nil), time.Second)
	if !errors.Is(err, ErrAmbiguousInstance) {
		t.Fatalf("ProbeNodeFromTemplates(w-ambig) err = %v, want ErrAmbiguousInstance", err)
	}

	// Virtualizor ResolveInstance + GetPowerStatusByID path.
	virtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("act") {
		case "listvs":
			_, _ = w.Write([]byte(`{"vs":{"55":{"vpsid":"55","hostname":"v-on","status":1}}}`))
		case "start":
			_, _ = w.Write([]byte(`{"status":1}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer virtSrv.Close()

	virtLister, err := NewClientWithOptions(ProviderVirtualizor, map[string]string{
		"api-url":  virtSrv.URL,
		"api-key":  "vk",
		"api-pass": "vp",
		"insecure": "true",
	}, ClientOptions{Timeout: DefaultCallTimeout, AllowLoopbackForTest: true})
	if err != nil {
		t.Fatalf("NewClient(virtualizor): %v", err)
	}
	defer CloseClient(virtLister)

	vRes, err := ProbeNodePower(t.Context(), virtLister, ProviderVirtualizor, "v-on", 2*time.Second)
	if err != nil || vRes.PowerState != fenceprobe.PowerOn || vRes.Instance == nil || vRes.Instance.ID != "55" {
		t.Fatalf("ProbeNodePower(virtualizor) = (%+v, %v), want PowerOn id=55", vRes, err)
	}

	// Auth failure classification.
	authLister := &stubStatusLister{err: errors.New("HTTP 401 unauthorized")}
	_, err = ProbeNodePower(t.Context(), authLister, ProviderDatahub, "1", time.Second)
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("ProbeNodePower(401) err = %v, want ErrAuthFailed", err)
	}

	// Transient API error classification.
	netLister := &stubStatusLister{err: errors.New("dial tcp 10.0.0.1:443: i/o timeout")}
	_, err = ProbeNodePower(t.Context(), netLister, ProviderDatahub, "1", time.Second)
	if !errors.Is(err, ErrProviderUnreachable) || strings.Contains(err.Error(), "auth") {
		t.Fatalf("ProbeNodePower(timeout) err = %v, want ErrProviderUnreachable", err)
	}
}

type stubStatusLister struct {
	state fenceprobe.PowerState
	err   error
}

func (s *stubStatusLister) CheckAuth(context.Context) error { return s.err }
func (s *stubStatusLister) ListInstances(context.Context) ([]fenceprobe.Instance, error) {
	return nil, s.err
}
func (s *stubStatusLister) GetPowerStatus(context.Context, string) (fenceprobe.PowerState, error) {
	return s.state, s.err
}

type stubNetErr struct{ msg string }

func (e stubNetErr) Error() string   { return e.msg }
func (e stubNetErr) Timeout() bool   { return false }
func (e stubNetErr) Temporary() bool { return true }

var _ net.Error = stubNetErr{}

func TestNewClientUntypedNilAndTemplateNilSafe(t *testing.T) {
	t.Parallel()

	var nilTmpl *Template
	if nilTmpl.MatchesNode(makeNode("w1", nil)) {
		t.Fatal("nil *Template.MatchesNode must return false")
	}

	cases := []struct {
		name     string
		provider string
		params   map[string]string
	}{
		{"contabo bad url", ProviderContabo, map[string]string{"api-url": "://bad"}},
		{"datahub bad url", ProviderDatahub, map[string]string{"api-url": "://bad"}},
		{"virtualizor missing url", ProviderVirtualizor, map[string]string{}},
		{"virtualizor bad insecure", ProviderVirtualizor, map[string]string{"api-url": "https://panel.example.com", "insecure": "maybe"}},
		{"unsupported provider", "ipmilan", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lister, err := NewClientWithTimeout(tc.provider, tc.params, 2*time.Second)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if lister != nil {
				t.Fatalf("expected untyped nil StatusLister on error, got %T (%v)", lister, lister)
			}
			CloseClient(lister)
		})
	}
}

func TestProbeErrorClassificationAndPowerUnknownHandling(t *testing.T) {
	t.Parallel()

	// Auth errors containing "not found" must classify as ErrAuthFailed, not ErrInstanceNotFound.
	for _, msg := range []string{
		`token request HTTP 401: {"error":"invalid_client","error_description":"Client not found"}`,
		`virtualizor error: API key not found`,
	} {
		lister := &stubStatusLister{state: fenceprobe.PowerUnknown, err: errors.New(msg)}
		_, err := ProbeNodePower(t.Context(), lister, ProviderContabo, "101", time.Second)
		if !errors.Is(err, ErrAuthFailed) || errors.Is(err, ErrInstanceNotFound) || errors.Is(err, ErrPowerUnknown) {
			t.Fatalf("ProbeNodePower(%q) err = %v, want ErrAuthFailed only", msg, err)
		}
	}

	// Token-endpoint 404, context errors, and net.Error ("host not found") must classify as ErrProviderUnreachable.
	for _, rawErr := range []error{
		errors.New("token request HTTP 404: Not Found"),
		context.DeadlineExceeded,
		context.Canceled,
		stubNetErr{msg: "lookup api.example.com: host not found"},
	} {
		lister := &stubStatusLister{state: fenceprobe.PowerUnknown, err: rawErr}
		_, err := ProbeNodePower(t.Context(), lister, ProviderContabo, "101", time.Second)
		if !errors.Is(err, ErrProviderUnreachable) || errors.Is(err, ErrInstanceNotFound) || errors.Is(err, ErrPowerUnknown) {
			t.Fatalf("ProbeNodePower(%v) err = %v, want ErrProviderUnreachable only", rawErr, err)
		}
	}

	// Existing sentinels must be preserved without re-wrapping under another sentinel.
	sentinels := []error{ErrAmbiguousInstance, ErrInstanceNotFound, ErrAuthFailed, ErrPowerUnknown, ErrProviderUnreachable}
	for i, sentinel := range sentinels {
		got := wrapProbeError(sentinel)
		if !errors.Is(got, sentinel) || got.Error() != sentinel.Error() {
			t.Fatalf("wrapProbeError(%v) = %v, want exact sentinel", sentinel, got)
		}
		for j, other := range sentinels {
			if i != j && errors.Is(got, other) {
				t.Fatalf("wrapProbeError(%v) unexpectedly matched %v", sentinel, other)
			}
		}
	}

	// Unknown power state with nil error still returns ErrPowerUnknown.
	res, err := ProbeNodePower(t.Context(), &stubStatusLister{state: fenceprobe.PowerUnknown}, ProviderDatahub, "101", time.Second)
	if !errors.Is(err, ErrPowerUnknown) || res.PowerState != fenceprobe.PowerUnknown {
		t.Fatalf("ProbeNodePower(PowerUnknown, nil) = (%+v, %v), want ErrPowerUnknown", res, err)
	}
}

func TestH1ParseTemplateNodeParametersExplicitAllowlist(t *testing.T) {
	t.Parallel()

	// Non-plug nodeparameters (--delay, --action, --ipport, --username) must NEVER
	// populate NodePlugMap or mask ErrMissingNodeMapping.
	nonPlugObj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "fence-agents-remediation.medik8s.io/v1alpha1",
			"kind":       "FenceAgentsRemediationTemplate",
			"metadata":   map[string]any{"namespace": "medik8s", "name": "nonplug"},
			"spec": map[string]any{
				"template": map[string]any{
					"spec": map[string]any{
						"agent": "fence_contabo",
						"nodeparameters": map[string]any{
							"--plug":     map[string]any{"w-mapped": "101"},
							"--delay":    map[string]any{"w-unmapped": "5"},
							"--action":   map[string]any{"w-unmapped": "off"},
							"--ipport":   map[string]any{"w-unmapped": "443"},
							"--username": map[string]any{"w-unmapped": "admin"},
						},
					},
				},
			},
		},
	}
	tmpl := ParseTemplate(nonPlugObj)
	if plug, ok := tmpl.PlugForNode("w-unmapped"); ok || plug != "" {
		t.Fatalf("non-plug nodeparameters polluted NodePlugMap[w-unmapped] = %q", plug)
	}
	if _, err := MatchNode([]Template{tmpl}, makeNode("w-unmapped", nil)); !errors.Is(err, ErrMissingNodeMapping) {
		t.Fatalf("MatchNode(w-unmapped) err = %v, want ErrMissingNodeMapping", err)
	}
	if m, err := MatchNode([]Template{tmpl}, makeNode("w-mapped", nil)); err != nil || m.Plug != "101" {
		t.Fatalf("MatchNode(w-mapped) = (%+v, %v), want plug=101", m, err)
	}

	// All allowlisted plug/address keys resolve in deterministic priority order.
	allowObj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "fence-agents-remediation.medik8s.io/v1alpha1",
			"kind":       "FenceAgentsRemediationTemplate",
			"metadata":   map[string]any{"namespace": "medik8s", "name": "allow"},
			"spec": map[string]any{
				"template": map[string]any{
					"spec": map[string]any{
						"agent": "fence_virtualizor",
						"nodeparameters": map[string]any{
							"--plug":        map[string]any{"n-plug": "p1"},
							"plug":          map[string]any{"n-plug2": "p2"},
							"-n":            map[string]any{"n-short": "p3"},
							"--port":        map[string]any{"n-port": "p4"},
							"port":          map[string]any{"n-port2": "p5"},
							"--ipaddr":      map[string]any{"n-ipaddr": "10.0.1.1"},
							"ipaddr":        map[string]any{"n-ipaddr2": "10.0.1.2"},
							"-a":            map[string]any{"n-shorta": "10.0.1.3"},
							"--ip":          map[string]any{"n-ip": "10.0.0.1"},
							"ip":            map[string]any{"n-ip2": "10.0.0.2"},
							"--instance-id": map[string]any{"n-inst": "inst-1"},
							"instance-id":   map[string]any{"n-inst2": "inst-2"},
							"instance_id":   map[string]any{"n-inst3": "inst-3"},
							"--vps-id":      map[string]any{"n-vps": "vps-9", "n-plug": "shadowed"},
							"vps-id":        map[string]any{"n-vps2": "vps-10"},
							"vps_id":        map[string]any{"n-vps3": "vps-11"},
						},
					},
				},
			},
		},
	}
	allowTmpl := ParseTemplate(allowObj)
	want := map[string]string{
		"n-plug":    "p1",
		"n-plug2":   "p2",
		"n-short":   "p3",
		"n-port":    "p4",
		"n-port2":   "p5",
		"n-ipaddr":  "10.0.1.1",
		"n-ipaddr2": "10.0.1.2",
		"n-shorta":  "10.0.1.3",
		"n-ip":      "10.0.0.1",
		"n-ip2":     "10.0.0.2",
		"n-inst":    "inst-1",
		"n-inst2":   "inst-2",
		"n-inst3":   "inst-3",
		"n-vps":     "vps-9",
		"n-vps2":    "vps-10",
		"n-vps3":    "vps-11",
	}
	for nodeName, wantPlug := range want {
		if gotPlug, ok := allowTmpl.PlugForNode(nodeName); !ok || gotPlug != wantPlug {
			t.Fatalf("PlugForNode(%s) = (%q, %v), want (%q, true)", nodeName, gotPlug, ok, wantPlug)
		}
	}
}

func TestVirtualizorDefaultTLSVerifyAndCAFile(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("act") == "listvs" {
			_, _ = w.Write([]byte(`{"vs":{}}`))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	// Default (no insecure, no ca-file) must fail TLS verification on self-signed server.
	defLister, err := NewClientWithOptions(ProviderVirtualizor, map[string]string{
		"api-url":  srv.URL,
		"api-key":  "vk",
		"api-pass": "vp",
	}, ClientOptions{Timeout: DefaultCallTimeout, AllowLoopbackForTest: true})
	if err != nil {
		t.Fatalf("NewClient(virtualizor default): %v", err)
	}
	if _, err := ListInstances(t.Context(), defLister, 2*time.Second); err == nil {
		t.Fatal("expected default virtualizor client to reject self-signed TLS cert")
	}

	// Forwarding ca-file inside allowed CA dir verifies TLS against the supplied CA bundle.
	tmpDir := t.TempDir()
	caFile := filepath.Join(tmpDir, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	caLister, err := NewClientWithOptions(ProviderVirtualizor, map[string]string{
		"api-url":  srv.URL,
		"api-key":  "vk",
		"api-pass": "vp",
		"ca-file":  caFile,
	}, ClientOptions{Timeout: DefaultCallTimeout, AllowLoopbackForTest: true, AllowedCADirs: []string{tmpDir}})
	if err != nil {
		t.Fatalf("NewClient(virtualizor ca-file): %v", err)
	}
	if _, err := ListInstances(t.Context(), caLister, 2*time.Second); err != nil {
		t.Fatalf("ListInstances with ca-file failed: %v", err)
	}

	// Arbitrary ca-file outside DefaultAllowedCADirs must be rejected.
	if _, err := NewClient(ProviderVirtualizor, map[string]string{
		"api-url":  "https://panel.example.com",
		"api-key":  "vk",
		"api-pass": "vp",
		"ca-file":  caFile,
	}); !errors.Is(err, ErrInvalidCAFile) {
		t.Fatalf("arbitrary ca-file err = %v, want ErrInvalidCAFile", err)
	}
}

func TestFencecfgSecurityCrossNamespaceSecretAndSSRFBlocking(t *testing.T) {
	t.Parallel()

	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cluster-admin-secret"},
		Data:       map[string][]byte{"api-key": []byte("stolen")},
	})
	getter := ClientsetSecretGetter(cs)

	// Cross-namespace secretRef from tenant-a to kube-system must be rejected.
	obj := makeTemplateObj("tenant-a", "evil-tmpl", "fence_datahub", "", nil, map[string]any{"w1": "1"}, nil)
	obj.SetAnnotations(map[string]string{"passiontech.dev/fence-secret": "kube-system/cluster-admin-secret"})
	tmpl := ParseTemplate(obj)
	if _, err := ResolveCredentials(t.Context(), getter, &tmpl, nil); !errors.Is(err, ErrCrossNamespaceSecret) || !IsSecretConfigError(err) {
		t.Fatalf("cross-ns secret err = %v, want ErrCrossNamespaceSecret + IsSecretConfigError", err)
	}

	// Default NewClient blocks loopback/link-local SSRF targets.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()
	lister, err := NewClient(ProviderDatahub, map[string]string{
		"api-url": srv.URL,
		"api-key": "k",
	})
	if err != nil {
		t.Fatalf("NewClient(datahub): %v", err)
	}
	if _, err := ListInstances(t.Context(), lister, time.Second); err == nil {
		t.Fatal("default NewClient must block loopback SSRF target")
	}
}

func TestParseTemplateResolvesSharedSecretName(t *testing.T) {
	t.Parallel()

	obj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "fence-agents-remediation.medik8s.io/v1alpha1",
			"kind":       "FenceAgentsRemediationTemplate",
			"metadata": map[string]any{
				"namespace": "operators",
				"name":      "far-datahub-template",
			},
			"spec": map[string]any{
				"template": map[string]any{
					"spec": map[string]any{
						"agent":            "fence_datahub",
						"sharedSecretName": "fence-agents-credentials-datahub",
						"nodeparameters": map[string]any{
							"--plug": map[string]any{"worker-01": "10.0.0.1"},
						},
					},
				},
			},
		},
	}

	tmpl := ParseTemplate(obj)
	if len(tmpl.SecretRefs) != 1 || tmpl.SecretRefs[0] != (SecretRef{Namespace: "operators", Name: "fence-agents-credentials-datahub"}) {
		t.Fatalf("SecretRefs = %+v, want [operators/fence-agents-credentials-datahub]", tmpl.SecretRefs)
	}

	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "operators", Name: "fence-agents-credentials-datahub"},
		Data:       map[string][]byte{"api-key": []byte("secret-key")},
	})
	creds, err := ResolveCredentials(t.Context(), ClientsetSecretGetter(cs), &tmpl, nil)
	if err != nil {
		t.Fatalf("ResolveCredentials failed: %v", err)
	}
	if creds["api-key"] != "secret-key" {
		t.Fatalf("creds[api-key] = %q, want %q", creds["api-key"], "secret-key")
	}
}

func TestEffectiveSelectorForTemplateUsesNHCSelectors(t *testing.T) {
	t.Parallel()

	tmpl := ParseTemplate(makeTemplateObj("operators", "far-datahub-template", "fence_datahub", "dh-sec",
		nil, map[string]any{"dh-01": "10.0.0.1"}, nil))
	nhc := unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "remediation.medik8s.io/v1alpha1",
			"kind":       "NodeHealthCheck",
			"metadata":   map[string]any{"name": "nhc-datahub"},
			"spec": map[string]any{
				"selector": map[string]any{
					"matchExpressions": []any{
						map[string]any{
							"key":      "topology.kubernetes.io/zone",
							"operator": "In",
							"values":   []any{"datahub"},
						},
					},
				},
				"escalatingRemediations": []any{
					map[string]any{
						"order": 2,
						"remediationTemplate": map[string]any{
							"kind":      "FenceAgentsRemediationTemplate",
							"namespace": "operators",
							"name":      "far-datahub-template",
						},
					},
				},
			},
		},
	}

	nodes := []corev1.Node{
		*makeNode("dh-01", map[string]string{"topology.kubernetes.io/zone": "datahub"}),
		*makeNode("lanit-01", map[string]string{"topology.kubernetes.io/zone": "lanit"}),
	}
	eff := EffectiveSelectorForTemplate(&tmpl, []unstructured.Unstructured{nhc})
	matched := FilterNodesBySelector(nodes, eff)
	if len(matched) != 1 || matched[0].Name != "dh-01" {
		t.Fatalf("matched = %+v, want [dh-01] only", matched)
	}

	// Without any referencing NHC, falls back to template's own selector (Everything).
	fallback := FilterNodesBySelector(nodes, EffectiveSelectorForTemplate(&tmpl, nil))
	if len(fallback) != 2 {
		t.Fatalf("fallback matched %d nodes, want 2", len(fallback))
	}
}
