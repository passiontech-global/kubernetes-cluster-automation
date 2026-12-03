// spot_imds.go — 12B.6 cloud Spot/Preemptible IMDS termination poller.
//
// Strictly presence-gated: default true (opt-out with "false") via
// EnvSpotIMDSEnabled, and NEVER sends outbound HTTP on bare-metal nodes —
// it checks DMI vendor files first and only polls IMDS when a supported
// cloud vendor (AWS/GCP/Azure) is detected or explicitly configured via
// SpotIMDSProvider.
package nodereporter

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	spotIMDSTimeout          = 2 * time.Second
	spotIMDSMaxBodyBytes     = 64 << 10
	spotMaintenanceRefresh   = 2 * time.Minute
	spotAzureChassisAssetTag = "7783-7084-3265-9085-8269-3286-77"
)

var spotHTTPClient = &http.Client{
	Timeout: spotIMDSTimeout,
	Transport: func() *http.Transport {
		tr := httpx.PooledTransport(2, nil)
		tr.Proxy = nil
		return tr
	}(),
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func defaultSpotIMDSFetch(ctx context.Context, req *http.Request) (int, []byte, error) {
	cctx, cancel := context.WithTimeout(ctx, spotIMDSTimeout)
	defer cancel()
	req = req.Clone(cctx)
	resp, err := spotHTTPClient.Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		return 0, nil, err
	}
	defer httpx.DrainAndClose(resp.Body, spotIMDSMaxBodyBytes)
	body, _, rerr := httpx.ReadBounded(resp.Body, spotIMDSMaxBodyBytes)
	if rerr != nil {
		return resp.StatusCode, nil, rerr
	}
	return resp.StatusCode, body, nil
}

func (r *Reporter) resolveSpotProvider() string {
	if p := strings.ToLower(strings.TrimSpace(r.cfg.SpotIMDSProvider)); p != "" {
		switch p {
		case "aws", "gcp", "azure":
			return p
		default:
			return ""
		}
	}
	if r.spotProviderFound {
		return r.spotProvider
	}
	r.spotProviderFound = true
	r.spotProvider = detectCloudVendorFromDMI(r.cfg.SpotIMDSDMIDir)
	return r.spotProvider
}

func detectCloudVendorFromDMI(dmiDir string) string {
	if dmiDir == "" {
		return ""
	}
	readDMI := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dmiDir, name))
		if err != nil {
			return ""
		}
		return strings.ToLower(strings.TrimSpace(string(b)))
	}
	sysVendor := readDMI("sys_vendor")
	biosVendor := readDMI("bios_vendor")
	product := readDMI("product_name")
	boardVendor := readDMI("board_vendor")
	chassisTag := readDMI("chassis_asset_tag")

	joined := sysVendor + " " + biosVendor + " " + product + " " + boardVendor
	switch {
	case strings.Contains(joined, "amazon") || strings.Contains(joined, "ec2"):
		return "aws"
	case strings.Contains(joined, "google"):
		return "gcp"
	case chassisTag == spotAzureChassisAssetTag ||
		(strings.Contains(sysVendor, "microsoft") && (strings.Contains(product, "virtual machine") || strings.Contains(joined, "azure"))):
		return "azure"
	default:
		return ""
	}
}

func (r *Reporter) pollSpotIMDS(ctx context.Context) {
	if !r.cfg.SpotIMDSEnabled {
		return
	}
	provider := r.resolveSpotProvider()
	if provider == "" {
		// Bare-metal / unknown vendor: NEVER send outbound HTTP.
		return
	}

	imminent, detail, err := r.querySpotTermination(ctx, provider)
	if err != nil {
		logger().Debug("nodereporter: spot IMDS poll failed",
			"provider", provider, "error", err)
		return
	}
	if !imminent {
		r.spotTerminationGauge.Set(0)
		r.spotCoordUntil = time.Time{}
		if !r.spotConditionChecked || r.spotConditionTrue {
			if r.clearSpotMaintenance(ctx) {
				r.spotConditionChecked = true
				r.spotConditionTrue = false
			}
		}
		return
	}

	r.spotTerminationGauge.Set(1)
	note := fmt.Sprintf("cloud spot/preemptible termination notice (%s): %s", provider, detail)
	if eerr := r.emitEvent(ctx, "SpotTerminationNotice", note, corev1.EventTypeWarning); eerr != nil {
		logger().Warn("nodereporter: spot termination event emit failed", "error", eerr)
	}
	if r.stampSpotMaintenance(ctx, note) {
		r.spotConditionChecked = true
		r.spotConditionTrue = true
	}
}

func (r *Reporter) querySpotTermination(ctx context.Context, provider string) (imminent bool, detail string, err error) {
	base := strings.TrimRight(r.cfg.SpotIMDSEndpoint, "/")
	switch provider {
	case "aws":
		return r.queryAWSSpotIMDS(ctx, base)
	case "gcp":
		return r.queryGCPSpotIMDS(ctx, base)
	case "azure":
		return r.queryAzureSpotIMDS(ctx, base)
	default:
		return false, "", nil
	}
}

func (r *Reporter) queryAWSSpotIMDS(ctx context.Context, base string) (bool, string, error) {
	if base == "" {
		base = "http://169.254.169.254"
	}
	tokReq, err := http.NewRequestWithContext(ctx, http.MethodPut, base+"/latest/api/token", nil)
	if err != nil {
		return false, "", err
	}
	tokReq.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
	tokStatus, tokBody, err := r.cfg.spotIMDSFetchFn(ctx, tokReq)
	if err != nil {
		return false, "", err
	}
	token := strings.TrimSpace(string(tokBody))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/latest/meta-data/spot/instance-action", nil)
	if err != nil {
		return false, "", err
	}
	if tokStatus >= 200 && tokStatus < 300 && token != "" {
		req.Header.Set("X-aws-ec2-metadata-token", token)
	}
	code, body, err := r.cfg.spotIMDSFetchFn(ctx, req)
	if err != nil {
		return false, "", err
	}
	if code == http.StatusNotFound {
		return false, "", nil
	}
	if code < 200 || code >= 300 {
		return false, "", fmt.Errorf("aws imds status %d", code)
	}
	var payload struct {
		Action string `json:"action"`
		Time   string `json:"time"`
	}
	if err := json.Unmarshal(body, &payload); err == nil && payload.Action != "" {
		return true, fmt.Sprintf("action=%s time=%s", payload.Action, payload.Time), nil
	}
	return strings.TrimSpace(string(body)) != "", strings.TrimSpace(string(body)), nil
}

func (r *Reporter) queryGCPSpotIMDS(ctx context.Context, base string) (bool, string, error) {
	if base == "" {
		base = "http://metadata.google.internal"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/computeMetadata/v1/instance/preempted", nil)
	if err != nil {
		return false, "", err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	code, body, err := r.cfg.spotIMDSFetchFn(ctx, req)
	if err != nil {
		return false, "", err
	}
	if code == http.StatusNotFound {
		return false, "", nil
	}
	if code < 200 || code >= 300 {
		return false, "", fmt.Errorf("gcp imds status %d", code)
	}
	s := strings.TrimSpace(string(body))
	if strings.EqualFold(s, "TRUE") {
		return true, "preempted=TRUE", nil
	}
	return false, "", nil
}

func (r *Reporter) queryAzureSpotIMDS(ctx context.Context, base string) (bool, string, error) {
	if base == "" {
		base = "http://169.254.169.254"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/metadata/scheduledevents?api-version=2020-07-01", nil)
	if err != nil {
		return false, "", err
	}
	req.Header.Set("Metadata", "true")
	code, body, err := r.cfg.spotIMDSFetchFn(ctx, req)
	if err != nil {
		return false, "", err
	}
	if code == http.StatusNotFound {
		return false, "", nil
	}
	if code < 200 || code >= 300 {
		return false, "", fmt.Errorf("azure imds status %d", code)
	}
	var payload struct {
		Events []struct {
			EventType string `json:"EventType"`
			NotBefore string `json:"NotBefore"`
		} `json:"Events"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return false, "", err
	}
	for _, ev := range payload.Events {
		if strings.EqualFold(ev.EventType, "Preempt") || strings.EqualFold(ev.EventType, "Terminate") {
			return true, fmt.Sprintf("event=%s notBefore=%s", ev.EventType, ev.NotBefore), nil
		}
	}
	return false, "", nil
}

// stampSpotMaintenance signals spot termination via the RBAC-permitted
// nodes/status subresource (SpotTerminationPending=True) rather than
// patching metadata.annotations (the agent ClusterRole grants
// nodes/status patch and pods patch, never nodes metadata patch;
// node-automation-controller's spot-termination-coord-guard observes the
// condition and stamps AnnoClusterMaintenanceUntil).
func (r *Reporter) stampSpotMaintenance(ctx context.Context, note string) bool {
	now := r.cfg.Clock.Now()
	if !r.spotCoordUntil.IsZero() && now.Before(r.spotCoordUntil) {
		return true
	}
	transitionTime := metav1.NewTime(now)
	if existing, gerr := r.cfg.Client.CoreV1().Nodes().Get(ctx, r.cfg.NodeName,
		metav1.GetOptions{ResourceVersion: "0"}); gerr == nil {
		for _, c := range existing.Status.Conditions {
			if string(c.Type) == nodecond.SpotTerminationPending &&
				c.Status == corev1.ConditionTrue &&
				!c.LastTransitionTime.IsZero() {
				transitionTime = c.LastTransitionTime
				break
			}
		}
	}
	if !r.patchSpotCondition(ctx, corev1.ConditionTrue, "SpotTerminationNotice", note, now, transitionTime) {
		return false
	}
	r.spotCoordUntil = now.Add(spotMaintenanceRefresh)
	return true
}

// clearSpotMaintenance clears SpotTerminationPending back to False on
// nodes/status when IMDS reports no active termination notice so a cancelled
// preemption or surviving node never remains locked in maintenance.
func (r *Reporter) clearSpotMaintenance(ctx context.Context) bool {
	existing, gerr := r.cfg.Client.CoreV1().Nodes().Get(ctx, r.cfg.NodeName,
		metav1.GetOptions{ResourceVersion: "0"})
	if gerr != nil {
		logger().Warn("nodereporter: spot termination status clear GET failed",
			"node", r.cfg.NodeName, "error", gerr)
		return false
	}
	var cur *corev1.NodeCondition
	for i := range existing.Status.Conditions {
		if string(existing.Status.Conditions[i].Type) == nodecond.SpotTerminationPending {
			cur = &existing.Status.Conditions[i]
			break
		}
	}
	if cur == nil || cur.Status != corev1.ConditionTrue {
		return true
	}
	now := r.cfg.Clock.Now()
	// Status is transitioning True -> False, so LastTransitionTime advances to now.
	return r.patchSpotCondition(ctx, corev1.ConditionFalse, "NoSpotTerminationNotice",
		"no active spot/preemptible termination notice", now, metav1.NewTime(now))
}

func (r *Reporter) patchSpotCondition(ctx context.Context, status corev1.ConditionStatus, reason, note string, now time.Time, transitionTime metav1.Time) bool {
	patch, err := json.Marshal(map[string]any{
		"status": map[string]any{
			"conditions": []map[string]any{{
				"type":               nodecond.SpotTerminationPending,
				"status":             string(status),
				"reason":             reason,
				"message":            note,
				"lastHeartbeatTime":  now.UTC().Format(time.RFC3339),
				"lastTransitionTime": transitionTime.UTC().Format(time.RFC3339),
			}},
		},
	})
	if err != nil {
		return false
	}
	if _, err := r.cfg.Client.CoreV1().Nodes().Patch(ctx, r.cfg.NodeName,
		types.StrategicMergePatchType, patch, metav1.PatchOptions{}, "status"); err != nil {
		logger().Warn("nodereporter: spot termination status condition patch failed",
			"node", r.cfg.NodeName, "error", err)
		return false
	}
	return true
}
