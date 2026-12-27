package k0smotron

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"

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
