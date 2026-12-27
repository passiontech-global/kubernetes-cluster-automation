package k0smotron

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
)

func TestHTTPClientForClusterDisablesRedirects(t *testing.T) {
	d := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	c, _ := newHCPGuardianCheckWithSpec(d)
	cli, err := c.httpClientForCluster("kmc-a/a", &rest.Config{Host: "https://10.0.0.1:6443"})
	if err != nil {
		t.Fatalf("httpClientForCluster: %v", err)
	}
	if cli.CheckRedirect == nil {
		t.Fatal("expected CheckRedirect to be set on httpClientForCluster")
	}
	if got := cli.CheckRedirect(&http.Request{}, nil); !errors.Is(got, http.ErrUseLastResponse) {
		t.Fatalf("CheckRedirect returned %v, want http.ErrUseLastResponse", got)
	}
}

func TestFetchWorkloadNodesFromURLPaginatesWithRV0AndLimit(t *testing.T) {
	var seenQueries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenQueries = append(seenQueries, r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("continue") == "" {
			if r.URL.Query().Get("resourceVersion") != "0" || r.URL.Query().Get("limit") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"metadata":{"continue":"tok-2"},"items":[{"metadata":{"name":"n-1"}}]}`))
			return
		}
		if r.URL.Query().Get("resourceVersion") != "" {
			// K8s rejects continue + resourceVersion=0 together.
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"metadata":{},"items":[{"metadata":{"name":"n-2"}}]}`))
	}))
	defer srv.Close()

	nodes, err := fetchWorkloadNodesFromURL(context.Background(), srv.Client(), srv.URL+"/api/v1/nodes")
	if err != nil {
		t.Fatalf("fetchWorkloadNodesFromURL: %v", err)
	}
	if len(nodes) != 2 || nodes[0].Name != "n-1" || nodes[1].Name != "n-2" {
		t.Fatalf("got nodes %+v, want [n-1, n-2]", nodes)
	}
	if len(seenQueries) != 2 {
		t.Fatalf("expected 2 paginated requests, got %d (%v)", len(seenQueries), seenQueries)
	}
}

func TestHCPProbeRejectsUnsafeKubeconfigFields(t *testing.T) {
	t.Run("loadClusterKubeconfig rejects exec, auth-provider, tokenFile, CA/cert/key files, and proxy", func(t *testing.T) {
		badKubeconfigs := []struct {
			name string
			yaml string
		}{
			{
				name: "exec provider",
				yaml: `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: https://10.0.0.1:6443
contexts:
- name: ctx
  context:
    cluster: c
    user: u
current-context: ctx
users:
- name: u
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: /bin/sh
`,
			},
			{
				name: "auth provider",
				yaml: `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: https://10.0.0.1:6443
contexts:
- name: ctx
  context:
    cluster: c
    user: u
current-context: ctx
users:
- name: u
  user:
    auth-provider:
      name: gcp
`,
			},
			{
				name: "tokenFile",
				yaml: `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: https://10.0.0.1:6443
contexts:
- name: ctx
  context:
    cluster: c
    user: u
current-context: ctx
users:
- name: u
  user:
    tokenFile: /var/run/secrets/kubernetes.io/serviceaccount/token
`,
			},
			{
				name: "certificate-authority file",
				yaml: `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: https://10.0.0.1:6443
    certificate-authority: /etc/ssl/certs/ca.crt
contexts:
- name: ctx
  context:
    cluster: c
    user: u
current-context: ctx
users:
- name: u
  user:
    token: inline-tok
`,
			},
			{
				name: "client-certificate file",
				yaml: `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: https://10.0.0.1:6443
contexts:
- name: ctx
  context:
    cluster: c
    user: u
current-context: ctx
users:
- name: u
  user:
    client-certificate: /etc/ssl/client.crt
`,
			},
			{
				name: "client-key file",
				yaml: `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: https://10.0.0.1:6443
contexts:
- name: ctx
  context:
    cluster: c
    user: u
current-context: ctx
users:
- name: u
  user:
    client-key: /etc/ssl/client.key
`,
			},
			{
				name: "proxy-url",
				yaml: `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: https://10.0.0.1:6443
    proxy-url: http://169.254.169.254:8080
contexts:
- name: ctx
  context:
    cluster: c
    user: u
current-context: ctx
users:
- name: u
  user:
    token: inline-tok
`,
			},
		}
		for _, tc := range badKubeconfigs {
			t.Run(tc.name, func(t *testing.T) {
				sec := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Namespace: "kmc-a", Name: "a-kubeconfig"},
					Data:       map[string][]byte{"value": []byte(tc.yaml)},
				}
				d := probetest.NewDeps(fake.NewSimpleClientset(sec), probetest.OpDyn())
				c, _ := newHCPGuardianCheckWithSpec(d)
				if _, err := c.loadClusterKubeconfig(t.Context(), "kmc-a", "a", ""); err == nil {
					t.Fatalf("loadClusterKubeconfig accepted unsafe kubeconfig (%s)", tc.name)
				}
			})
		}
	})

	t.Run("httpClientForCluster defensively rejects unsafe rest.Config fields", func(t *testing.T) {
		d := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
		c, _ := newHCPGuardianCheckWithSpec(d)
		badCfgs := []*rest.Config{
			{Host: "https://10.0.0.1:6443", ExecProvider: &clientcmdapi.ExecConfig{Command: "/bin/sh"}},
			{Host: "https://10.0.0.1:6443", AuthProvider: &clientcmdapi.AuthProviderConfig{Name: "oidc"}},
			{Host: "https://10.0.0.1:6443", BearerTokenFile: "/etc/passwd"},
			{Host: "https://10.0.0.1:6443", TLSClientConfig: rest.TLSClientConfig{CAFile: "/etc/ssl/ca.crt"}},
			{Host: "https://10.0.0.1:6443", TLSClientConfig: rest.TLSClientConfig{CertFile: "/etc/ssl/c.crt"}},
			{Host: "https://10.0.0.1:6443", TLSClientConfig: rest.TLSClientConfig{KeyFile: "/etc/ssl/c.key"}},
			{Host: "https://10.0.0.1:6443", Proxy: func(*http.Request) (*url.URL, error) { return nil, nil }},
		}
		for i, cfg := range badCfgs {
			if _, err := c.httpClientForCluster("kmc-a/a", cfg); err == nil {
				t.Fatalf("case %d: httpClientForCluster accepted unsafe rest.Config", i)
			}
		}
	})
}
