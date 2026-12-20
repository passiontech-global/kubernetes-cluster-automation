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
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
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
	biosVersion := readDMI("bios_version")
	product := readDMI("product_name")
	productUUID := readDMI("product_uuid")
	boardVendor := readDMI("board_vendor")
	chassisTag := readDMI("chassis_asset_tag")

	joined := sysVendor + " " + biosVendor + " " + product + " " + boardVendor
	isAWS := sysVendor == "amazon ec2" ||
		strings.HasPrefix(sysVendor, "amazon") ||
		strings.HasPrefix(biosVendor, "amazon") ||
		strings.HasPrefix(boardVendor, "amazon") ||
		strings.Contains(biosVersion, "amazon") ||
		strings.HasPrefix(productUUID, "ec2")
	switch {
	case isAWS:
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
		r.spotObserved = false
		r.spotImminent = false
		r.spotNote = ""
		return
	}
	provider := r.resolveSpotProvider()
	if provider == "" {
		// Bare-metal / unknown vendor: NEVER send outbound HTTP.
		r.spotObserved = false
		r.spotImminent = false
		r.spotNote = ""
		return
	}

	imminent, detail, err := r.querySpotTermination(ctx, provider)
	if err != nil {
		logger().Debug("nodereporter: spot IMDS poll failed",
			"provider", provider, "error", err)
		return
	}
	r.spotObserved = true
	if !imminent {
		r.spotTerminationGauge.Set(0)
		r.spotCoordUntil = time.Time{}
		r.spotImminent = false
		r.spotNote = ""
		return
	}

	r.spotTerminationGauge.Set(1)
	note := fmt.Sprintf("cloud spot/preemptible termination notice (%s): %s", provider, detail)
	if eerr := r.emitEvent(ctx, "SpotTerminationNotice", note, corev1.EventTypeWarning); eerr != nil {
		logger().Warn("nodereporter: spot termination event emit failed", "error", eerr)
	}
	r.spotImminent = true
	r.spotNote = note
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

func (r *Reporter) resolveAzureVMName(ctx context.Context, base string) string {
	if r.azureVMNameLoaded {
		if r.azureVMName != "" {
			return r.azureVMName
		}
		return strings.TrimSpace(r.cfg.NodeName)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/metadata/instance/compute/name?api-version=2021-02-01&format=text", nil)
	if err == nil {
		req.Header.Set("Metadata", "true")
		code, body, ferr := r.cfg.spotIMDSFetchFn(ctx, req)
		if ferr == nil {
			if code >= 200 && code < 300 {
				if name := strings.TrimSpace(string(body)); name != "" {
					r.azureVMName = name
					r.azureVMNameLoaded = true
					return name
				}
			} else if code == http.StatusNotFound {
				r.azureVMNameLoaded = true
			}
		}
	}
	return strings.TrimSpace(r.cfg.NodeName)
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
			EventType string   `json:"EventType"`
			NotBefore string   `json:"NotBefore"`
			Resources []string `json:"Resources"`
		} `json:"Events"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return false, "", err
	}
	var localVM string
	var localVMResolved bool
	for _, ev := range payload.Events {
		if !strings.EqualFold(ev.EventType, "Preempt") && !strings.EqualFold(ev.EventType, "Terminate") {
			continue
		}
		if len(ev.Resources) > 0 {
			if !localVMResolved {
				localVM = r.resolveAzureVMName(ctx, base)
				localVMResolved = true
			}
			if localVM == "" || !slices.ContainsFunc(ev.Resources, func(res string) bool {
				return strings.EqualFold(strings.TrimSpace(res), localVM)
			}) {
				continue
			}
		}
		return true, fmt.Sprintf("event=%s notBefore=%s", ev.EventType, ev.NotBefore), nil
	}
	return false, "", nil
}

// SpotTerminationPending state is reconciled directly inside syncConditions
// via Reporter.spotObserved / spotImminent / spotNote / spotCoordUntil so IMDS
// transitions ride the single Node GET + status PATCH pass per cycle.
