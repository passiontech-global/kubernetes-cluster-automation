// hcp_konnectivity_probe.go — direct Pod-IP Konnectivity /nodes and /proxy/healthz
// HTTP probes and zone sample-node selection extracted from hcp_konnectivity.go.
package k0smotron

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/rest"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func (c *HCPGuardianCheck) fetchWorkloadNodes(ctx context.Context, clusterKey string, pods []*corev1.Pod, defaultPort string, cfg *rest.Config) ([]corev1.Node, error) {
	if c.workloadNodesFn != nil {
		return c.workloadNodesFn(ctx, clusterKey, cfg)
	}
	if cfg == nil {
		return nil, errors.New("nil cluster rest.Config")
	}
	client, err := c.httpClientForCluster(clusterKey, cfg)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, pod := range pods {
		if pod == nil || pod.Status.PodIP == "" {
			continue
		}
		port := podContainerPort(pod, defaultPort)
		reqURL := "https://" + net.JoinHostPort(pod.Status.PodIP, port) + "/api/v1/nodes"
		nodes, ferr := fetchWorkloadNodesFromURL(ctx, client, reqURL)
		if ferr == nil {
			return nodes, nil
		}
		lastErr = ferr
	}
	if lastErr == nil {
		return nil, errors.New("no running kmc pod with PodIP for /api/v1/nodes")
	}
	return nil, lastErr
}

const (
	konnNodeListPageSize = kube.DefaultListPageSize
	konnNodeListMaxPages = 100
)

func fetchWorkloadNodesFromURL(ctx context.Context, client *http.Client, reqURL string) ([]corev1.Node, error) {
	baseURL, err := url.Parse(reqURL)
	if err != nil {
		return nil, fmt.Errorf("parse nodes URL %q: %w", reqURL, err)
	}
	var all []corev1.Node
	continueToken := ""
	for page := 0; page < konnNodeListMaxPages; page++ {
		pageURL := *baseURL
		q := pageURL.Query()
		q.Set("limit", strconv.Itoa(konnNodeListPageSize))
		if continueToken == "" {
			q.Set("resourceVersion", "0")
			q.Del("continue")
		} else {
			q.Del("resourceVersion")
			q.Set("continue", continueToken)
		}
		pageURL.RawQuery = q.Encode()

		nl, err := fetchWorkloadNodesPage(ctx, client, pageURL.String())
		if err != nil {
			return nil, err
		}
		all = append(all, nl.Items...)
		continueToken = nl.Continue
		if continueToken == "" {
			return all, nil
		}
	}
	return nil, fmt.Errorf("exceeded max pagination pages (%d) listing %s", konnNodeListMaxPages, reqURL)
}

func fetchWorkloadNodesPage(ctx context.Context, client *http.Client, reqURL string) (*corev1.NodeList, error) {
	probeCtx, cancel := context.WithTimeout(ctx, konnProbeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, reqURL)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var nl corev1.NodeList
	if err := json.Unmarshal(body, &nl); err != nil {
		return nil, fmt.Errorf("decode NodeList: %w", err)
	}
	return &nl, nil
}

func (c *HCPGuardianCheck) runKonnProbe(ctx context.Context, clusterKey string, pod *corev1.Pod, port, sampleNode string, cfg *rest.Config) error {
	if c.konnProbeFn != nil {
		return c.konnProbeFn(ctx, pod, port, sampleNode, cfg)
	}
	return c.probePodKonnectivityNode(ctx, clusterKey, pod, port, sampleNode, cfg)
}

func (c *HCPGuardianCheck) effectiveKonnRetryBackoff() time.Duration {
	if c.konnRetryBackoff > 0 {
		return c.konnRetryBackoff
	}
	return konnProbeRetryBackoff
}

func (c *HCPGuardianCheck) probePodKonnectivityNode(ctx context.Context, clusterKey string, pod *corev1.Pod, port, sampleNode string, cfg *rest.Config) error {
	if pod == nil || pod.Status.PodIP == "" {
		return errors.New("pod has no PodIP")
	}
	client, err := c.httpClientForCluster(clusterKey, cfg)
	if err != nil {
		return err
	}
	endpoint := "https://" + net.JoinHostPort(pod.Status.PodIP, port) +
		"/api/v1/nodes/" + url.PathEscape(sampleNode) + "/proxy/healthz"

	err = c.probePodKonnectivityOnce(ctx, client, endpoint)
	if err == nil || ctx.Err() != nil {
		return err
	}
	timer := time.NewTimer(c.effectiveKonnRetryBackoff())
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	return c.probePodKonnectivityOnce(ctx, client, endpoint)
}

func (c *HCPGuardianCheck) probePodKonnectivityOnce(ctx context.Context, client *http.Client, endpoint string) error {
	probeCtx, cancel := context.WithTimeout(ctx, konnProbeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, konnErrorBodyMaxBytes))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	body := strings.TrimSpace(string(bodyBytes))
	if isKonnKubeletAuthReachable(resp.StatusCode, body) {
		return nil
	}
	if body == "" {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return fmt.Errorf("HTTP %d: %s", resp.StatusCode, body)
}

// isKonnKubeletAuthReachable reports whether a non-2xx /proxy/healthz response
// came from the remote kubelet rejecting unauthenticated requests (proving the
// Konnectivity tunnel reached the node) rather than a Konnectivity proxy/dial failure.
func isKonnKubeletAuthReachable(statusCode int, body string) bool {
	if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
		return true
	}
	if statusCode != http.StatusInternalServerError {
		return false
	}
	lower := strings.ToLower(body)
	for _, proxyErr := range []string{
		"error trying to reach service",
		"dial tcp",
		"dial cancelled",
		"dial_cls",
		"dial timeout",
		"dial error",
		"dial unix",
		"no agent",
	} {
		if strings.Contains(lower, proxyErr) {
			return false
		}
	}
	return strings.Contains(lower, "authorization error") || strings.Contains(lower, "unauthorized")
}

// selectKonnectivitySampleNodes selects up to 2 Ready, non-unreachable sample
// nodes per site/zone in deterministic order, excluding degraded nodes
// (pressure/overload/network faults or passiontech.dev/* remediation taints)
// whenever clean nodes exist in that zone. Zones with only degraded nodes
// deprioritize to fallback candidates (whose differential poisoning is skipped).
func selectKonnectivitySampleNodes(nodes []corev1.Node) []string {
	type zoneBucket struct {
		clean    []corev1.Node
		degraded []corev1.Node
	}
	byZone := map[string]*zoneBucket{}
	for i := range nodes {
		n := &nodes[i]
		if n.DeletionTimestamp != nil || !kube.NodeReady(n) || nodeHasUnreachableTaint(n) {
			continue
		}
		zone := nodeSiteOrZone(n)
		b := byZone[zone]
		if b == nil {
			b = &zoneBucket{}
			byZone[zone] = b
		}
		if isKonnectivityDegradedNode(n) {
			b.degraded = append(b.degraded, *n)
		} else {
			b.clean = append(b.clean, *n)
		}
	}
	if len(byZone) == 0 {
		return nil
	}
	zones := make([]string, 0, len(byZone))
	for z := range byZone {
		zones = append(zones, z)
	}
	slices.Sort(zones)

	sortCandidates := func(candidates []corev1.Node) {
		slices.SortFunc(candidates, func(a, b corev1.Node) int {
			aCP := kube.IsControlPlane(&a)
			bCP := kube.IsControlPlane(&b)
			if aCP != bCP {
				if aCP {
					return 1 // Prefer workers ahead of control-plane nodes.
				}
				return -1
			}
			return cmp.Compare(a.Name, b.Name)
		})
	}

	var out []string
	for _, z := range zones {
		b := byZone[z]
		candidates := b.clean
		if len(candidates) == 0 {
			candidates = b.degraded
		}
		sortCandidates(candidates)
		limit := min(konnMaxSamplesPerZone, len(candidates))
		for i := range limit {
			out = append(out, candidates[i].Name)
		}
	}
	return out
}

func isKonnectivityDegradedNode(n *corev1.Node) bool {
	if kube.HasRemediationOrFenceTaint(n) {
		return true
	}
	for _, t := range n.Spec.Taints {
		if strings.HasPrefix(t.Key, "passiontech.dev/") {
			return true
		}
	}
	for _, condType := range []corev1.NodeConditionType{
		nodecond.NetstackDropPressure,
		nodecond.ClusterNetworkProblem,
		nodecond.ClusterNetworkProblems,
		nodecond.NodeOverloaded,
		corev1.NodeNetworkUnavailable,
	} {
		if cond := kube.NodeCondition(n, condType); cond != nil && cond.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func nodeSiteOrZone(n *corev1.Node) string {
	for _, k := range []string{
		"topology.kubernetes.io/zone",
		"failure-domain.beta.kubernetes.io/zone",
		"topology.kubernetes.io/region",
		"passiontech.dev/site",
	} {
		if v := strings.TrimSpace(n.Labels[k]); v != "" {
			return v
		}
	}
	return "default"
}

func nodeHasUnreachableTaint(n *corev1.Node) bool {
	for _, t := range n.Spec.Taints {
		switch t.Key {
		case corev1.TaintNodeUnreachable,
			corev1.TaintNodeNotReady,
			kube.TaintApiserverUnreachable,
			kube.TaintNetworkPartitioned,
			kube.TaintKubeletUnresponsive:
			return true
		}
	}
	return false
}
