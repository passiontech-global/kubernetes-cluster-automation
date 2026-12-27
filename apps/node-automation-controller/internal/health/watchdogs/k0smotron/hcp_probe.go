// hcp_probe.go — in-memory kubeconfig loading, raw Pod-IP live_rv vs cache_rv
// watch-cache wedge detection + safe UID-delete (hard last-healthy fence),
// container OOM/restart checks, and bounded log-tail signature scanning.
package k0smotron

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/sync/errgroup"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const hcpTLSServerName = "kubernetes.default.svc"

type podProbeOutcome struct {
	pod     *corev1.Pod
	probed  bool
	healthy bool
	wedged  bool
	res     podRVProbeResult
}

func (c *HCPGuardianCheck) loadClusterKubeconfig(ctx context.Context, ns, clusterName, kcpName string) (*rest.Config, error) {
	if c.CS == nil {
		return nil, errors.New("nil clientset")
	}
	candidates := []string{clusterName + "-kubeconfig"}
	if kcpName != "" && kcpName != clusterName {
		candidates = append(candidates, kcpName+"-kubeconfig")
	}
	candidates = append(candidates, "kmc-"+clusterName+"-kubeconfig")
	var lastErr error
	for _, secName := range candidates {
		sec, err := c.GetSecret(ctx, ns, secName)
		if apierrors.IsNotFound(err) {
			lastErr = err
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("get secret %s/%s: %w", ns, secName, err)
		}
		var raw []byte
		for _, key := range []string{"value", "kubeconfig", "admin.conf"} {
			if b := sec.Data[key]; len(b) > 0 {
				raw = b
				break
			}
		}
		if len(raw) == 0 {
			return nil, fmt.Errorf("kubeconfig secret %s/%s has empty value/kubeconfig", ns, secName)
		}
		rawCfg, err := clientcmd.Load(raw)
		if err != nil {
			return nil, fmt.Errorf("parse kubeconfig %s/%s: %w", ns, secName, err)
		}
		for _, cl := range rawCfg.Clusters {
			if cl == nil {
				continue
			}
			if cl.CertificateAuthority != "" {
				return nil, fmt.Errorf("unsafe kubeconfig %s/%s: certificate-authority file is not permitted", ns, secName)
			}
			if cl.ProxyURL != "" {
				return nil, fmt.Errorf("unsafe kubeconfig %s/%s: proxy-url is not permitted", ns, secName)
			}
		}
		for _, ai := range rawCfg.AuthInfos {
			if ai == nil {
				continue
			}
			switch {
			case ai.Exec != nil:
				return nil, fmt.Errorf("unsafe kubeconfig %s/%s: exec provider is not permitted", ns, secName)
			case ai.AuthProvider != nil:
				return nil, fmt.Errorf("unsafe kubeconfig %s/%s: auth-provider is not permitted", ns, secName)
			case ai.TokenFile != "":
				return nil, fmt.Errorf("unsafe kubeconfig %s/%s: tokenFile is not permitted", ns, secName)
			case ai.ClientCertificate != "":
				return nil, fmt.Errorf("unsafe kubeconfig %s/%s: client-certificate file is not permitted", ns, secName)
			case ai.ClientKey != "":
				return nil, fmt.Errorf("unsafe kubeconfig %s/%s: client-key file is not permitted", ns, secName)
			}
		}
		cfg, err := clientcmd.NewDefaultClientConfig(*rawCfg, &clientcmd.ConfigOverrides{}).ClientConfig()
		if err != nil {
			return nil, fmt.Errorf("parse kubeconfig %s/%s: %w", ns, secName, err)
		}
		if err := validateClusterRESTConfig(cfg); err != nil {
			return nil, fmt.Errorf("unsafe kubeconfig %s/%s: %w", ns, secName, err)
		}
		// Tag ServerName so direct Pod-IP TLS verification succeeds against apiserver serving certs.
		if cfg.TLSClientConfig.ServerName == "" {
			cfg.TLSClientConfig.ServerName = hcpTLSServerName
		}
		// Cache-keying tag via BearerToken/ResourceVersion check stays in caller.
		cfg.UserAgent = CheckNameHCPGuardian + "/rv=" + sec.ResourceVersion
		return cfg, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no kubeconfig secret candidates")
	}
	return nil, lastErr
}

func validateClusterRESTConfig(cfg *rest.Config) error {
	if cfg == nil {
		return errors.New("nil kubeconfig")
	}
	switch {
	case cfg.ExecProvider != nil:
		return errors.New("kubeconfig exec provider is not permitted")
	case cfg.AuthProvider != nil:
		return errors.New("kubeconfig auth provider is not permitted")
	case cfg.BearerTokenFile != "":
		return errors.New("kubeconfig bearerTokenFile is not permitted")
	case cfg.TLSClientConfig.CAFile != "":
		return errors.New("kubeconfig certificate-authority file is not permitted")
	case cfg.TLSClientConfig.CertFile != "":
		return errors.New("kubeconfig client-certificate file is not permitted")
	case cfg.TLSClientConfig.KeyFile != "":
		return errors.New("kubeconfig client-key file is not permitted")
	case cfg.Proxy != nil:
		return errors.New("kubeconfig proxy is not permitted")
	}
	return nil
}

func (c *HCPGuardianCheck) httpClientForCluster(clusterKey string, cfg *rest.Config) (*http.Client, error) {
	if err := validateClusterRESTConfig(cfg); err != nil {
		return nil, err
	}
	c.clientMu.Lock()
	defer c.clientMu.Unlock()
	if c.clusterClient == nil {
		c.clusterClient = map[string]cachedClusterClient{}
	}
	if existing, ok := c.clusterClient[clusterKey]; ok {
		if existing.secretRV == cfg.UserAgent {
			return existing.client, nil
		}
	}
	cfgCopy := *cfg
	cfgCopy.TLSClientConfig.Insecure = false
	if cfgCopy.TLSClientConfig.ServerName == "" {
		cfgCopy.TLSClientConfig.ServerName = hcpTLSServerName
	}
	rt, err := rest.TransportFor(&cfgCopy)
	if err != nil {
		return nil, err
	}
	if prev, ok := c.clusterClient[clusterKey]; ok && prev.client != nil {
		prev.client.CloseIdleConnections()
	}
	cli := &http.Client{
		Transport: rt,
		Timeout:   hcpProbeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	c.clusterClient[clusterKey] = cachedClusterClient{secretRV: cfg.UserAgent, client: cli}
	return cli, nil
}

func (c *HCPGuardianCheck) probePodRV(ctx context.Context, pod *corev1.Pod, port string, cfg *rest.Config, clusterKey string) podRVProbeResult {
	if c.podProbeFn != nil {
		return c.podProbeFn(ctx, pod, port, cfg)
	}
	if pod.Status.PodIP == "" {
		return podRVProbeResult{err: errors.New("pod has no PodIP")}
	}
	client, err := c.httpClientForCluster(clusterKey, cfg)
	if err != nil {
		return podRVProbeResult{err: err}
	}
	liveRV, err := fetchHCPListRV(ctx, client, pod.Status.PodIP, port, "/apis/coordination.k8s.io/v1/leases?limit=1")
	if err != nil {
		return podRVProbeResult{err: fmt.Errorf("live rv: %w", err)}
	}
	cacheRV, err := fetchHCPListRV(ctx, client, pod.Status.PodIP, port, "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases?limit=1&resourceVersion=0")
	if err != nil {
		return podRVProbeResult{err: fmt.Errorf("cache rv: %w", err)}
	}
	return podRVProbeResult{liveRV: liveRV, cacheRV: cacheRV}
}

func fetchHCPListRV(ctx context.Context, client *http.Client, ip, port, path string) (int64, error) {
	if port == "" {
		port = defaultHCPPort
	}
	rawURL := "https://" + net.JoinHostPort(ip, port) + path
	var body struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	_, err := httpx.Get(ctx, client, rawURL, 0, func(resp *http.Response) (struct{}, error) {
		if resp.StatusCode != http.StatusOK {
			return struct{}{}, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		br := httpx.NewBoundedReader(resp.Body, hcpMaxBodyBytes)
		if err := json.UnmarshalRead(br, &body); err != nil {
			return struct{}{}, err
		}
		return struct{}{}, br.Err()
	}, func(req *http.Request) {
		req.Header.Set("Accept", "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1")
	})
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(body.Metadata.ResourceVersion, 10, 64)
}

func podContainerPort(pod *corev1.Pod, fallback string) string {
	for _, ctr := range pod.Spec.Containers {
		for _, cp := range ctr.Ports {
			if (cp.Name == "https" || cp.Name == "api" || cp.ContainerPort == 6443) && cp.ContainerPort > 0 {
				return strconv.Itoa(int(cp.ContainerPort))
			}
		}
	}
	if fallback != "" {
		return fallback
	}
	return defaultHCPPort
}

func (c *HCPGuardianCheck) probeClusterPods(
	ctx context.Context,
	log logr.Logger,
	clusterKey string,
	pods []*corev1.Pod,
	defaultPort string,
	restCfg *rest.Config,
	activeKeys map[string]bool,
	rvGapRep *probefw.SweepReport,
) []podProbeOutcome {
	outcomes := make([]podProbeOutcome, len(pods))
	type rvProbeSlot struct {
		probed bool
		res    podRVProbeResult
	}
	slots := make([]rvProbeSlot, len(pods))
	if restCfg != nil || c.podProbeFn != nil {
		eg, pctx := errgroup.WithContext(ctx)
		eg.SetLimit(defaultLogTailWorkers)
		for i, pod := range pods {
			if pod.Status.Phase != corev1.PodRunning || pod.DeletionTimestamp != nil || pod.Status.PodIP == "" {
				continue
			}
			port := podContainerPort(pod, defaultPort)
			eg.Go(func() error {
				slots[i] = rvProbeSlot{
					probed: true,
					res:    c.probePodRV(pctx, pod, port, restCfg, clusterKey),
				}
				return nil
			})
		}
		_ = eg.Wait()
	}

	for i, pod := range pods {
		key := clusterKey + "/" + pod.Name
		activeKeys[key] = true
		outcomes[i].pod = pod
		if !slots[i].probed {
			continue
		}
		if c.probeStates == nil {
			c.probeStates = map[string]*hcpPodProbeState{}
		}
		st := c.probeStates[key]
		if st == nil || st.uid != pod.UID {
			st = &hcpPodProbeState{uid: pod.UID}
			c.probeStates[key] = st
		}
		res := slots[i].res
		outcomes[i].probed = true
		outcomes[i].res = res
		if res.err != nil {
			log.V(1).Info("k0smotron HCP pod probe failed", "cluster", clusterKey, "pod", pod.Name, "error", res.err)
			rvGapRep.Set(hcpRVGapGauge, -1, key, []string{clusterKey, pod.Name})
			st.frozenStreak = 0
			st.haveLast = false
			continue
		}
		gap := float64(res.liveRV - res.cacheRV)
		rvGapRep.Set(hcpRVGapGauge, gap, key, []string{clusterKey, pod.Name})

		if st.haveLast && res.cacheRV == st.lastCacheRV && res.liveRV > st.lastLiveRV {
			st.frozenStreak++
		} else if res.cacheRV == st.lastCacheRV && res.liveRV > res.cacheRV {
			// Still lagging the quorum RV — keep existing streak rather than clearing prematurely.
		} else {
			st.frozenStreak = 0
		}
		st.lastLiveRV, st.lastCacheRV, st.haveLast = res.liveRV, res.cacheRV, true
		outcomes[i].wedged = st.frozenStreak >= c.wedgeCycles
		outcomes[i].healthy = !outcomes[i].wedged && kube.PodReadyCond(pod)
	}
	return outcomes
}

func (c *HCPGuardianCheck) reconcileWedgeHeals(
	ctx context.Context,
	log logr.Logger,
	clusterKey string,
	pods []*corev1.Pod,
	outcomes []podProbeOutcome,
	now time.Time,
	unhealthyRep *probefw.SweepReport,
	emitter *k8sevents.EventEmitter,
) {
	for i := range outcomes {
		o := &outcomes[i]
		if !o.wedged {
			continue
		}
		pod := o.pod
		key := clusterKey + "/" + pod.Name + "/" + reasonWatchCacheWedged
		detail := fmt.Sprintf("pod %s/%s watch-cache wedged >=%d cycles (live_rv=%d, cache_rv=%d)",
			pod.Namespace, pod.Name, c.wedgeCycles, o.res.liveRV, o.res.cacheRV)
		unhealthyRep.Emit(hcpUnhealthyGauge, key, []string{clusterKey, pod.Name, reasonWatchCacheWedged}, detail)

		emitter.Emit(ctx, key, k8sevents.WarningEvent{
			Namespace: pod.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  pod.Namespace,
				Name:       pod.Name,
				UID:        pod.UID,
			},
			Reason: eventReasonUnhealthy,
			Note:   detail,
		})

		// Hard fence: NEVER delete a wedged pod unless >=1 distinct sibling pod
		// for this cluster is Running, Ready, non-terminating, and verified healthy
		// by a successful non-wedged probe in this sweep.
		healthySiblings := 0
		for j := range outcomes {
			if i == j {
				continue
			}
			sib := outcomes[j].pod
			if sib.DeletionTimestamp != nil || sib.Status.Phase != corev1.PodRunning || !kube.PodReadyCond(sib) {
				continue
			}
			if !outcomes[j].probed || outcomes[j].res.err != nil || !outcomes[j].healthy {
				continue
			}
			healthySiblings++
		}
		if healthySiblings < 1 {
			log.Info("skip k0smotron HCP heal: hard fence forbids deleting last healthy replica",
				"cluster", clusterKey, "pod", pod.Name, "replicas", len(pods))
			c.escalateIssue(ctx, now, "wedged-hard-fence/"+pod.Namespace+"/"+pod.Name, "critical", reasonWatchCacheWedged,
				"Pod", pod.Namespace, pod.Name, detail,
				fmt.Sprintf("Wedged k0smotron HCP pod %s/%s blocked by hard fence (0 healthy siblings); inspect etcd/kine and manually recover", pod.Namespace, pod.Name))
			continue
		}
		if metav1.GetControllerOf(pod) == nil {
			log.Info("skip k0smotron HCP heal: pod has no controller ownerReference",
				"cluster", clusterKey, "pod", pod.Name)
			continue
		}
		if deleted := c.DeletePodHeal(ctx, log, probefw.PodHealOpts{
			Check:     CheckNameHCPGuardian,
			TargetKey: clusterKey,
			Pod:       pod,
			Cooldown:  c.healCooldown,
			Now:       now,
			Scope:     heal.ScopeAny,
		}); deleted {
			hcpPodHealsTotal.WithLabelValues(clusterKey, reasonWatchCacheWedged).Inc()
			emitter.Emit(ctx, key+"/healed", k8sevents.WarningEvent{
				Namespace: pod.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  pod.Namespace,
					Name:       pod.Name,
					UID:        pod.UID,
				},
				Reason: eventReasonWatchCacheHeal,
				Note:   fmt.Sprintf("UID-deleted wedged pod %s/%s (%d healthy sibling(s) active)", pod.Namespace, pod.Name, healthySiblings),
			})
		}
	}
}

func inspectPodContainers(pod *corev1.Pod, now time.Time) (oom, crashLoop bool, detail string) {
	allStatuses := make([]corev1.ContainerStatus, 0, len(pod.Status.InitContainerStatuses)+len(pod.Status.ContainerStatuses))
	allStatuses = append(allStatuses, pod.Status.InitContainerStatuses...)
	allStatuses = append(allStatuses, pod.Status.ContainerStatuses...)
	var crashDetail string
	for _, cs := range allStatuses {
		if cs.State.Terminated != nil && cs.State.Terminated.Reason == "OOMKilled" {
			return true, false, fmt.Sprintf("container %s currently OOMKilled", cs.Name)
		}
		if cs.LastTerminationState.Terminated != nil && cs.LastTerminationState.Terminated.Reason == "OOMKilled" {
			fin := cs.LastTerminationState.Terminated.FinishedAt.Time
			if fin.IsZero() || now.Sub(fin) <= restartStormWindow || (cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff") {
				return true, false, fmt.Sprintf("container %s OOMKilled (restarts=%d)", cs.Name, cs.RestartCount)
			}
		}
		if !crashLoop && cs.RestartCount >= restartStormMinCount {
			if cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" {
				crashLoop = true
				crashDetail = fmt.Sprintf("container %s CrashLoopBackOff (restarts=%d)", cs.Name, cs.RestartCount)
			} else if cs.LastTerminationState.Terminated != nil {
				fin := cs.LastTerminationState.Terminated.FinishedAt.Time
				if !fin.IsZero() && now.Sub(fin) <= restartStormWindow {
					crashLoop = true
					crashDetail = fmt.Sprintf("container %s restart storm (restarts=%d)", cs.Name, cs.RestartCount)
				}
			}
		}
	}
	if crashLoop {
		return false, true, crashDetail
	}
	return false, false, ""
}

type logScanTarget struct {
	clusterKey string
	pod        *corev1.Pod
}

type logReasonMatch struct {
	line  string
	ts    time.Time
	hasTS bool
}

type logScanResult struct {
	matches      map[string]logReasonMatch
	streamNewest time.Time
}

func (c *HCPGuardianCheck) scanHCPLogs(
	ctx context.Context,
	log logr.Logger,
	targets []logScanTarget,
	now time.Time,
	unhealthyRep *probefw.SweepReport,
	unhealthyEmitted *state.GaugeLedger[string],
	emitter *k8sevents.EventEmitter,
) {
	c.ensureKonnState()
	pods := make([]*corev1.Pod, len(targets))
	for i, t := range targets {
		pods[i] = t.pod
	}
	scans := kube.ScanPodLogs(ctx, pods, defaultLogTailWorkers, func(lctx context.Context, pod *corev1.Pod) (logScanResult, error) {
		var out logScanResult
		opts := kube.PodLogOpts{
			TailLines:    probefw.DefaultTailLines,
			SinceSeconds: defaultLogSinceSeconds,
			MaxBytes:     probefw.LogMaxBytes,
			Timeout:      probefw.LogTimeout,
			Timestamps:   true,
		}
		matchFn := func(line string) bool {
			r := matchHCPLogLine(line)
			if r == "" {
				return false
			}
			if out.matches == nil {
				out.matches = map[string]logReasonMatch{}
			}
			ts, hasTS := kube.PodLogLineTS(line)
			cur, exists := out.matches[r]
			switch {
			case !exists:
				out.matches[r] = logReasonMatch{line: line, ts: ts, hasTS: hasTS}
			case hasTS && (!cur.hasTS || !ts.Before(cur.ts)):
				out.matches[r] = logReasonMatch{line: line, ts: ts, hasTS: true}
			case !hasTS && !cur.hasTS:
				out.matches[r] = logReasonMatch{line: line}
			}
			return true
		}
		var (
			matched      bool
			newest       time.Time
			streamNewest time.Time
			err          error
		)
		if c.podLogFn != nil {
			matched, newest, streamNewest, err = c.podLogFn(lctx, pod, opts, matchFn)
		} else {
			matched, newest, streamNewest, err = kube.ReadPodLogTailTimed(lctx, c.CS, pod, opts, matchFn)
		}
		if err != nil {
			return out, err
		}
		if !matched {
			out.matches = nil
		} else if len(out.matches) == 1 && !newest.IsZero() {
			for r, m := range out.matches {
				if !m.hasTS {
					m.ts = newest
					m.hasTS = true
					out.matches[r] = m
				}
			}
		}
		out.streamNewest = streamNewest
		return out, nil
	})

	for i, scan := range scans {
		tgt := targets[i]
		if scan.Err != nil {
			log.V(1).Info("k0smotron HCP log scan inconclusive", "cluster", tgt.clusterKey, "pod", tgt.pod.Name, "error", scan.Err)
			unhealthyRep.CarryLedgerWhere(unhealthyEmitted, CheckNameHCPGuardian, func(_ string, lv []string) bool {
				return len(lv) >= 3 && lv[0] == tgt.clusterKey && lv[1] == tgt.pod.Name &&
					(lv[2] == reasonCCMLeaseLoss || lv[2] == reasonKineTTL)
			})
			continue
		}
		res := scan.Value
		prevCursor := c.logCursor[tgt.pod.UID]
		if !res.streamNewest.IsZero() && res.streamNewest.After(prevCursor) {
			c.logCursor[tgt.pod.UID] = res.streamNewest
		} else if res.streamNewest.IsZero() && now.After(prevCursor) {
			c.logCursor[tgt.pod.UID] = now
		}
		if len(res.matches) == 0 {
			continue
		}
		for _, reason := range slices.Sorted(maps.Keys(res.matches)) {
			m := res.matches[reason]
			// Freshness gate per reason: skip stale matches at or before our previous stream cursor.
			if !prevCursor.IsZero() && m.hasTS && !m.ts.IsZero() && !m.ts.After(prevCursor) {
				continue
			}
			key := tgt.clusterKey + "/" + tgt.pod.Name + "/" + reason
			detail := fmt.Sprintf("pod %s/%s log signature %s: %s",
				tgt.pod.Namespace, tgt.pod.Name, reason, m.line)
			if reason == reasonKonnDupBackend {
				obsTS := m.ts
				if !m.hasTS || obsTS.IsZero() {
					obsTS = now
				}
				if prev, ok := c.konnRemovedLogAt[tgt.pod.UID]; !ok || obsTS.After(prev) {
					c.konnRemovedLogAt[tgt.pod.UID] = obsTS
				}
			}
			unhealthyRep.Emit(hcpUnhealthyGauge, key, []string{tgt.clusterKey, tgt.pod.Name, reason}, detail)
			emitter.Emit(ctx, key, k8sevents.WarningEvent{
				Namespace: tgt.pod.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  tgt.pod.Namespace,
					Name:       tgt.pod.Name,
					UID:        tgt.pod.UID,
				},
				Reason: eventReasonUnhealthy,
				Note:   detail,
			})
		}
	}
}

func matchHCPLogLine(line string) string {
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "ccm-lease-loss"),
		strings.Contains(lower, "lost leader election") && strings.Contains(lower, "cloud-controller"),
		strings.Contains(lower, "failed to renew lease kube-system/cloud-controller-manager"):
		return reasonCCMLeaseLoss
	case strings.Contains(lower, "kine ttl"),
		strings.Contains(lower, "kine_ttl"),
		strings.Contains(lower, "required revision has been compacted"):
		return reasonKineTTL
	case strings.Contains(lower, "removed connection that is not the first connection"):
		return reasonKonnDupBackend
	case strings.Contains(lower, "dial cancelled (dial_cls) by frontend") &&
		strings.Contains(lower, `dialduration="30.`):
		return reasonKonnDialCancelled
	default:
		return ""
	}
}
