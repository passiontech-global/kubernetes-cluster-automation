// probe.go — strictly read-only fenceprobe client construction, instance
// listing, error classification, and node power-status probing.
package fencecfg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
)

var (
	// ErrAmbiguousInstance indicates a plug matched multiple provider instances.
	ErrAmbiguousInstance = errors.New("fencecfg: ambiguous provider instance")
	// ErrInstanceNotFound indicates the plug did not match any provider instance.
	ErrInstanceNotFound = errors.New("fencecfg: provider instance not found")
	// ErrPowerUnknown indicates the provider returned an unknown or transitional power state.
	ErrPowerUnknown = errors.New("fencecfg: unknown power state")
	// ErrAuthFailed indicates provider credentials were rejected (401/403).
	ErrAuthFailed = errors.New("fencecfg: provider authentication failed")
	// ErrProviderUnreachable indicates a transient provider network, timeout, or API error.
	ErrProviderUnreachable = errors.New("fencecfg: provider unreachable")
	// ErrInvalidCAFile indicates ca-file points outside allowed mounted CA directories.
	ErrInvalidCAFile = errors.New("fencecfg: invalid ca-file path")
)

// ClientOptions controls provider client construction security guards.
type ClientOptions struct {
	Timeout time.Duration
	// AllowLoopbackForTest disables BlockLoopbackLinkLocal for httptest servers.
	// Production callers must leave this false.
	AllowLoopbackForTest bool
	// AllowedCADirs overrides DefaultAllowedCADirs when non-empty.
	AllowedCADirs []string
}

// ClientFactory constructs a read-only fenceprobe.StatusLister for a provider
// and resolved parameters.
type ClientFactory func(provider string, params map[string]string) (fenceprobe.StatusLister, error)

// InstanceResolver is an optional read-only extension implemented by concrete
// fenceprobe clients (ContaboClient, DatahubClient, VirtualizorClient).
type InstanceResolver interface {
	ResolveInstance(ctx context.Context, plug string) (fenceprobe.Instance, error)
}

// PowerByIDGetter is an optional read-only extension implemented by
// VirtualizorClient to query live power state by resolved instance ID.
type PowerByIDGetter interface {
	GetPowerStatusByID(ctx context.Context, id string) (fenceprobe.PowerState, error)
}

// ProbeResult describes the read-only power-status probe outcome for one node.
type ProbeResult struct {
	Provider   string
	Plug       string
	Instance   *fenceprobe.Instance
	PowerState fenceprobe.PowerState
}

// NewClient constructs a strictly read-only fenceprobe.StatusLister using
// DefaultCallTimeout.
func NewClient(provider string, params map[string]string) (fenceprobe.StatusLister, error) {
	return NewClientWithTimeout(provider, params, DefaultCallTimeout)
}

// NewClientWithTimeout constructs a strictly read-only fenceprobe.StatusLister
// for provider with the given per-call timeout, enforcing SSRF loopback/link-local
// blocking and allowed CA directory checks.
func NewClientWithTimeout(provider string, params map[string]string, timeout time.Duration) (fenceprobe.StatusLister, error) {
	return NewClientWithOptions(provider, params, ClientOptions{Timeout: timeout})
}

// NewClientWithOptions constructs a strictly read-only fenceprobe.StatusLister
// for provider using opts.
func NewClientWithOptions(provider string, params map[string]string, opts ClientOptions) (fenceprobe.StatusLister, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultCallTimeout
	}
	blockLoopback := !opts.AllowLoopbackForTest
	switch provider {
	case ProviderContabo:
		c, err := fenceprobe.NewContaboClient(fenceprobe.ContaboConfig{
			APIURL:                 params["api-url"],
			AuthURL:                params["auth-url"],
			ClientID:               params["client-id"],
			ClientSecret:           params["client-secret"],
			Username:               params["username"],
			Password:               params["password"],
			Timeout:                timeout,
			BlockLoopbackLinkLocal: blockLoopback,
		})
		if err != nil {
			return nil, err
		}
		return c, nil
	case ProviderDatahub:
		c, err := fenceprobe.NewDatahubClient(fenceprobe.DatahubConfig{
			APIURL:                 params["api-url"],
			APIKey:                 params["api-key"],
			Timeout:                timeout,
			BlockLoopbackLinkLocal: blockLoopback,
		})
		if err != nil {
			return nil, err
		}
		return c, nil
	case ProviderVirtualizor:
		caFile, err := ValidateCAFilePath(params["ca-file"], opts.AllowedCADirs...)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidCAFile, err)
		}
		c, err := fenceprobe.NewVirtualizorClient(fenceprobe.VirtualizorConfig{
			APIURL:                 params["api-url"],
			APIKey:                 params["api-key"],
			APIPass:                params["api-pass"],
			Insecure:               params["insecure"],
			CAFile:                 caFile,
			Timeout:                timeout,
			BlockLoopbackLinkLocal: blockLoopback,
		})
		if err != nil {
			return nil, err
		}
		return c, nil
	default:
		return nil, fmt.Errorf("unsupported fence provider %q", provider)
	}
}

// CloseClient closes idle HTTP connections when lister implements io.Closer.
func CloseClient(lister any) {
	if c, ok := lister.(io.Closer); ok {
		_ = c.Close()
	}
}

// ListInstances invokes lister.ListInstances under a bounded timeout and closes
// lister if it implements io.Closer.
func ListInstances(ctx context.Context, lister fenceprobe.StatusLister, timeout time.Duration) ([]fenceprobe.Instance, error) {
	if lister == nil {
		return nil, errors.New("fencecfg: nil StatusLister")
	}
	defer CloseClient(lister)
	if timeout <= 0 {
		timeout = DefaultCallTimeout
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return lister.ListInstances(callCtx)
}

// HasMatchingInstance reports whether any instance in instances matches plug.
func HasMatchingInstance(instances []fenceprobe.Instance, plug string) bool {
	for i := range instances {
		if instances[i].MatchesPlug(plug) {
			return true
		}
	}
	return false
}

// ProbeNodePower resolves plug via lister (using ResolveInstance +
// GetPowerStatusByID when available, otherwise StatusLister.GetPowerStatus)
// and returns a ProbeResult cleanly distinguishing PowerOn, PowerOff,
// PowerUnknown, ErrAmbiguousInstance, ErrInstanceNotFound, ErrAuthFailed, and
// ErrProviderUnreachable.
//
// The caller owns lister and is responsible for calling CloseClient(lister)
// when finished (unlike ListInstances, which closes lister before returning).
func ProbeNodePower(
	ctx context.Context,
	lister fenceprobe.StatusLister,
	provider, plug string,
	timeout time.Duration,
) (ProbeResult, error) {
	res := ProbeResult{
		Provider:   provider,
		Plug:       plug,
		PowerState: fenceprobe.PowerUnknown,
	}
	if lister == nil {
		return res, fmt.Errorf("%w: nil StatusLister", ErrProviderUnreachable)
	}
	if timeout <= 0 {
		timeout = DefaultCallTimeout
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if resolver, ok := lister.(InstanceResolver); ok {
		inst, err := resolver.ResolveInstance(callCtx, plug)
		if err != nil {
			return res, wrapProbeError(err)
		}
		res.Instance = &inst
		if byID, ok := lister.(PowerByIDGetter); ok && inst.ID != "" {
			st, err := byID.GetPowerStatusByID(callCtx, inst.ID)
			if err != nil {
				return finishPowerCheck(res, st, err)
			}
			return finishPowerCheck(res, st, nil)
		}
		if inst.Status != fenceprobe.PowerOn && inst.Status != fenceprobe.PowerOff {
			res.PowerState = fenceprobe.PowerUnknown
			return res, fmt.Errorf("%w: %s instance %q power state is %s", ErrPowerUnknown, provider, plug, inst.Status)
		}
		res.PowerState = inst.Status
		return res, nil
	}

	st, err := lister.GetPowerStatus(callCtx, plug)
	return finishPowerCheck(res, st, err)
}

func finishPowerCheck(res ProbeResult, st fenceprobe.PowerState, err error) (ProbeResult, error) {
	if err != nil {
		if errors.Is(err, ErrPowerUnknown) || isPowerUnknownMessage(err) {
			res.PowerState = fenceprobe.PowerUnknown
			return res, fmt.Errorf("%w: %w", ErrPowerUnknown, err)
		}
		return res, wrapProbeError(err)
	}
	if st != fenceprobe.PowerOn && st != fenceprobe.PowerOff {
		res.PowerState = fenceprobe.PowerUnknown
		return res, fmt.Errorf("%w: %s instance %q power state is %s", ErrPowerUnknown, res.Provider, res.Plug, st)
	}
	res.PowerState = st
	return res, nil
}

// ProbeNodeFromTemplates matches node against templates, resolves referenced
// credential Secrets, constructs a read-only provider client via factory
// (defaulting to NewClientWithTimeout using timeout), and probes the node's
// live power status.
func ProbeNodeFromTemplates(
	ctx context.Context,
	getSecret SecretGetter,
	cache map[SecretRef]*corev1.Secret,
	factory ClientFactory,
	templates []Template,
	node *corev1.Node,
	timeout time.Duration,
) (NodeMatch, ProbeResult, error) {
	match, err := MatchNode(templates, node)
	if err != nil {
		return match, ProbeResult{PowerState: fenceprobe.PowerUnknown}, err
	}
	params, err := ResolveCredentials(ctx, getSecret, &match.Template, cache)
	if err != nil {
		return match, ProbeResult{Provider: match.Provider, Plug: match.Plug, PowerState: fenceprobe.PowerUnknown}, err
	}
	if factory == nil {
		factory = func(provider string, p map[string]string) (fenceprobe.StatusLister, error) {
			return NewClientWithTimeout(provider, p, timeout)
		}
	}
	lister, err := factory(match.Provider, params)
	if err != nil {
		return match, ProbeResult{Provider: match.Provider, Plug: match.Plug, PowerState: fenceprobe.PowerUnknown}, wrapProbeError(err)
	}
	defer CloseClient(lister)
	res, err := ProbeNodePower(ctx, lister, match.Provider, match.Plug, timeout)
	return match, res, err
}

// ClassifyError maps a provider setup or API error to ReasonAuthFailed or
// ReasonProviderUnreachable.
func ClassifyError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrAuthFailed) {
		return ReasonAuthFailed
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"http 401",
		"http 403",
		"unauthorized",
		"unauthenticated",
		"invalid_client",
		"invalid_grant",
		"invalid api",
		"invalid credentials",
		"authentication failed",
		"access denied",
		"wrong api key",
		"invalid apikey",
		"invalid apipass",
	} {
		if strings.Contains(msg, needle) {
			return ReasonAuthFailed
		}
	}
	if strings.Contains(msg, "virtualizor error") &&
		(strings.Contains(msg, "key") || strings.Contains(msg, "pass") ||
			strings.Contains(msg, "auth") || strings.Contains(msg, "denied")) {
		return ReasonAuthFailed
	}
	return ReasonProviderUnreachable
}

func isPowerUnknownMessage(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "power state is ") ||
		strings.Contains(msg, "unrecognized virtualizor power status")
}

func wrapProbeError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrAmbiguousInstance) ||
		errors.Is(err, ErrInstanceNotFound) ||
		errors.Is(err, ErrAuthFailed) ||
		errors.Is(err, ErrPowerUnknown) ||
		errors.Is(err, ErrProviderUnreachable) {
		return err
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.As(err, &netErr) {
		return fmt.Errorf("%w: %w", ErrProviderUnreachable, err)
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "ambiguous plug "):
		return fmt.Errorf("%w: %w", ErrAmbiguousInstance, err)
	case ClassifyError(err) == ReasonAuthFailed:
		return fmt.Errorf("%w: %w", ErrAuthFailed, err)
	case !strings.Contains(msg, "token request") && (strings.Contains(msg, "not found") || strings.Contains(msg, "http 404")):
		return fmt.Errorf("%w: %w", ErrInstanceNotFound, err)
	default:
		return fmt.Errorf("%w: %w", ErrProviderUnreachable, err)
	}
}
