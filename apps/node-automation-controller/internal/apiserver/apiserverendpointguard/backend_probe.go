// backend_probe.go — the live-vs-cached resourceVersion probe
// machinery of apiserver-endpoint-guard: raw HTTPS to
// https://<ip>:6443 with the pod's SA credentials (bypasses the
// 10.96.0.1 Service path on purpose: probing "the cluster IP" would
// only measure whichever backend iptables picked), the shared
// keep-alive transport/client, and the consecutive-cycle wedge
// streaks each backend accumulates. The per-cycle verdicts that fold
// probe results into those streaks and decide quarantines live in
// backend_verdicts.go.
package apiserverendpointguard

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"k8s.io/client-go/rest"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// endpointGuardProbeBudget is the per-backend probe budget under
	// parallel probing — the probe issues up to three sequential
	// requests (live_rv, cache_rv, jwks) each bounded by the shared
	// client's endpointGuardProbeTO, so one hung backend can never
	// outlive the runCtx it used to share with healthy siblings.
	endpointGuardProbeBudget = 3 * endpointGuardProbeTO

	// endpointGuardTLSServerName pins TLS peer verification for raw-IP
	// backend dials to the Kubernetes service SAN present on every
	// apiserver serving certificate, preserving CA + SAN checks without
	// failing on raw backend IPs or leaking the SA bearer token.
	endpointGuardTLSServerName = "kubernetes.default.svc"

	// endpointGuardMaxBodyBytes bounds JSON probe responses (4 MiB).
	endpointGuardMaxBodyBytes = 4 << 20
	// endpointGuardMaxDrainBytes bounds deferred body drain for keep-alive
	// reuse on oversized or non-200 responses (64 KiB).
	endpointGuardMaxDrainBytes = 64 << 10
)

// apiProbeResult is one backend probe outcome: the quorum (etcd) list
// RV, the watch-cache list RV, the sorted JWKS kid set, or the
// transport/HTTP error.
type apiProbeResult struct {
	liveRV   int64
	cacheRV  int64
	jwksKIDs string // sorted,space-joined keys[].kid; "" when unfetchable
	err      error
}

// backendProbeState carries the consecutive-cycle streaks a single
// backend must accumulate before the guard acts — wedges are never a
// one-sample verdict (same convention as kubeletReaperProbes).
type backendProbeState struct {
	ip            string // the backend this streak state belongs to
	frozenStreak  int    // consecutive cycles cache_rv flat while live_rv grew
	okStreak      int    // consecutive healthy cycles (recovery latch)
	errStreak     int    // consecutive probe transport/5xx failures
	kidSkewStreak int    // consecutive cycles jwksKIDs != healthy majority
	lastLiveRV    int64
	lastCacheRV   int64
	lastKIDs      string // last fetched JWKS kid set ("" = unfetchable)
	haveLast      bool
}

// probe measures live_rv and cache_rv of one apiserver backend.
// The pair isolates the watch cache's own lag: live_rv is a
// consistent (quorum) list, cache_rv the same list at
// resourceVersion=0 served from the watch cache. BOTH reads are the
// CLUSTER-WIDE coordination.k8s.io/v1 Lease list: kube-system
// leader-election leases renew every ~10s and control-plane
// component leases every 2-5s, so the cache RV keeps advancing even
// when 100% of workers lose connectivity — the earlier
// kube-node-lease-only pairing froze cache_rv in exactly that
// scenario (worker kubelet lease writes are the ONLY writers there)
// while live_rv kept growing on unrelated writes, tripping a false
// watch-cache-wedged verdict and quarantining healthy backends.
// Unrelated write storms still cannot fake a wedge: a frozen
// cache_rv while live_rv grows remains the signature.
func (g *apiServerEndpointGuard) backendPort(ip string) string {
	if port := g.backendPorts[ip]; port != "" {
		return port
	}
	if g.defaultPort != "" {
		return g.defaultPort
	}
	return defaultEndpointGuardPort
}

func (g *apiServerEndpointGuard) probe(ctx context.Context, ip string) apiProbeResult {
	client, err := g.probeClient()
	if err != nil {
		return apiProbeResult{err: err}
	}
	port := g.backendPort(ip)
	liveRV, err := fetchListRVPort(ctx, client, ip, port,
		"/apis/coordination.k8s.io/v1/leases?limit=1")
	if err != nil {
		return apiProbeResult{err: fmt.Errorf("live rv: %w", err)}
	}
	// resourceVersion=0 namespaced to kube-system + limit=1: the
	// cache read returns ONE lease row instead of serializing the
	// whole cluster-wide lease table (~360–1,080 probes/hour made
	// that the guard's dominant apiserver cost). kube-system
	// leader-election leases renew every ~10s on the control
	// plane, so cache_rv keeps advancing through a total worker
	// outage — the property the earlier kube-node-lease pairing
	// lacked.
	cacheRV, err := fetchListRVPort(ctx, client, ip, port,
		"/apis/coordination.k8s.io/v1/namespaces/kube-system/leases?limit=1&resourceVersion=0")
	if err != nil {
		return apiProbeResult{err: fmt.Errorf("cache rv: %w", err)}
	}
	// jwks-kid-skew: the JWKS kid set is best-effort — a fetch failure
	// yields "" and simply skips that backend in the skew census
	// (inconclusive, never a wedge signal by itself).
	kids, _ := fetchJWKSKIDsPort(ctx, client, ip, port)
	return apiProbeResult{liveRV: liveRV, cacheRV: cacheRV, jwksKIDs: kids}
}

// probeClient returns the single probe http.Client (transport() +
// the probe timeout), built once on first use — including when tests
// inject rt directly. Sharing one client (and one drained-body
// policy, see fetchListRV) is what makes keep-alive actually work.
// The mutex covers the whole check-and-build: the backend probes run
// in parallel, so an unguarded first cycle would race every goroutine
// through the InClusterConfig+TransportFor build and keep one client
// plus N leaked transports. A failed build caches nothing, so a later
// probe still retries instead of latching a broken client.
func (g *apiServerEndpointGuard) probeClient() (*http.Client, error) {
	g.clientMu.Lock()
	defer g.clientMu.Unlock()
	if g.client != nil {
		return g.client, nil
	}
	rt, err := g.transport()
	if err != nil {
		return nil, err
	}
	g.client = &http.Client{Transport: rt, Timeout: endpointGuardProbeTO}
	return g.client, nil
}

// transport lazily builds the in-cluster RoundTripper (SA bearer token
// + cluster CA). rest.InClusterConfig fails outside a pod — the error
// surfaces per-probe and fails closed (every backend "wedged" => the
// last-healthy guard blocks all edits), so Setup never aborts boot.
func (g *apiServerEndpointGuard) transport() (http.RoundTripper, error) {
	if g.rt != nil {
		return g.rt, nil
	}
	cfgFn := g.inClusterConfigFn
	if cfgFn == nil {
		cfgFn = rest.InClusterConfig
	}
	cfg, err := cfgFn()
	if err != nil {
		return nil, err
	}
	rt, err := probeTransportFromConfig(cfg)
	if err != nil {
		return nil, err
	}
	g.rt = rt
	return rt, nil
}

// probeTransportFromConfig builds the backend-probe RoundTripper from cfg
// while preserving its cluster CA (CAFile/CAData) and client credentials.
// Probes dial raw backend IPs rather than 10.96.0.1, so ServerName is
// pinned to kubernetes.default.svc (present in every apiserver serving
// cert's SANs) with Insecure=false so an MITM cannot capture the SA JWT.
func probeTransportFromConfig(cfg *rest.Config) (http.RoundTripper, error) {
	if cfg == nil {
		return nil, errors.New("nil rest.Config")
	}
	c := *cfg
	c.TLSClientConfig.Insecure = false
	c.TLSClientConfig.ServerName = endpointGuardTLSServerName
	return rest.TransportFor(&c)
}

// fetchJSON is the ONE owner of the raw-backend GET skeleton: build
// the request, send it over the shared probe client, drain the body
// (bounded) before close (an unread body makes the connection
// unreusable, which silently defeated keep-alive on the shared
// transport — new TCP+TLS handshake per probe), treat any non-2xx as
// a wedge signal, and decode the JSON body (bounded) into out.
// fetchJSONPort builds the request against ip:port and sends it over the shared
// probe client with bounded body drain and strict JSON decoding.
func fetchJSONPort(ctx context.Context, client *http.Client, ip, port, path, accept string, out any) error {
	if port == "" {
		port = defaultEndpointGuardPort
	}
	rawURL := "https://" + net.JoinHostPort(ip, port) + path
	_, err := httpx.Get(ctx, client, rawURL, 0, func(resp *http.Response) (struct{}, error) {
		if resp.StatusCode != http.StatusOK {
			return struct{}{}, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		br := httpx.NewBoundedReader(resp.Body, endpointGuardMaxBodyBytes)
		if err := json.UnmarshalRead(br, out); err != nil {
			return struct{}{}, err
		}
		return struct{}{}, br.Err()
	}, func(req *http.Request) {
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
	})
	return err
}

// fetchListRV GETs a core-API list path on one backend and returns the
// list's metadata.resourceVersion. Any non-2xx is a wedge signal.
//
// The Accept header asks for a PartialObjectMetadataList: the probe
// only needs the list RV, and on resourceVersion=0 cache reads the
// apiserver IGNORES limit=1 — without it every probe decoded the FULL
// NodeList (hundreds of KB–MB per backend per cycle) just to reach
// .metadata.resourceVersion. The list-level RV sits in the same place
// on the metadata-only envelope, so the decoder below is unchanged.
func fetchListRV(ctx context.Context, client *http.Client, ip, path string) (int64, error) {
	return fetchListRVPort(ctx, client, ip, defaultEndpointGuardPort, path)
}

func fetchListRVPort(ctx context.Context, client *http.Client, ip, port, path string) (int64, error) {
	var body struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	if err := fetchJSONPort(ctx, client, ip, port, path,
		"application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1", &body); err != nil {
		return 0, err
	}
	return strconv.ParseInt(body.Metadata.ResourceVersion, 10, 64)
}

// fetchJWKSKIDs GETs /openid/v1/jwks on one backend and returns its
// keys[].kid set sorted and space-joined — identical sets compare
// equal as strings (jwks-kid-skew sa.pub/sa.key rotation-skew audit).
func fetchJWKSKIDs(ctx context.Context, client *http.Client, ip string) (string, error) {
	return fetchJWKSKIDsPort(ctx, client, ip, defaultEndpointGuardPort)
}

func fetchJWKSKIDsPort(ctx context.Context, client *http.Client, ip, port string) (string, error) {
	var body struct {
		Keys []struct {
			KID string `json:"kid"`
		} `json:"keys"`
	}
	if err := fetchJSONPort(ctx, client, ip, port, "/openid/v1/jwks", "", &body); err != nil {
		return "", err
	}
	kids := make([]string, 0, len(body.Keys))
	for _, k := range body.Keys {
		if k.KID != "" {
			kids = append(kids, k.KID)
		}
	}
	slices.Sort(kids)
	return strings.Join(kids, " "), nil
}
