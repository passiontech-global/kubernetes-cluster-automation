// credentials.go — read-only Secret credential resolution and validation for
// FenceAgentsRemediationTemplate providers.
package fencecfg

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

var (
	// ErrNoClientset indicates Secret resolution was needed without a Secret reader/clientset.
	ErrNoClientset = errors.New("fencecfg: no clientset for Secret lookup")
	// ErrSecretNotFound indicates a referenced Secret returned 404 NotFound.
	ErrSecretNotFound = errors.New("fencecfg: credential Secret not found")
	// ErrSecretForbidden indicates a referenced Secret returned 403 Forbidden.
	ErrSecretForbidden = errors.New("fencecfg: credential Secret forbidden")
	// ErrCrossNamespaceSecret indicates a template attempted to reference a
	// Secret outside its own namespace (and outside any explicit admin allowlist).
	ErrCrossNamespaceSecret = errors.New("fencecfg: cross-namespace credential Secret reference rejected")
	// ErrSecretEmpty indicates a referenced Secret had no data keys.
	ErrSecretEmpty = errors.New("fencecfg: credential Secret empty")
	// ErrMissingCredentials indicates required provider credentials were missing after resolution.
	ErrMissingCredentials = errors.New("fencecfg: missing required credentials")
)

// SecretGetter fetches a namespaced Secret (e.g. probefw.Deps.GetSecret or
// ClientsetSecretGetter(cs)).
type SecretGetter func(ctx context.Context, namespace, name string) (*corev1.Secret, error)

// ClientsetSecretGetter adapts a kubernetes.Interface into a read-only SecretGetter.
func ClientsetSecretGetter(cs kubernetes.Interface) SecretGetter {
	if cs == nil {
		return nil
	}
	return func(ctx context.Context, namespace, name string) (*corev1.Secret, error) {
		return cs.CoreV1().Secrets(namespace).Get(ctx, name, metav1.GetOptions{})
	}
}

// IsSecretConfigError reports whether err represents a deterministic Secret or
// credential configuration problem (404/403/empty/missing required keys/no reader)
// rather than a transient Kubernetes API error.
func IsSecretConfigError(err error) bool {
	return errors.Is(err, ErrSecretNotFound) ||
		errors.Is(err, ErrSecretForbidden) ||
		errors.Is(err, ErrCrossNamespaceSecret) ||
		errors.Is(err, ErrSecretEmpty) ||
		errors.Is(err, ErrMissingCredentials) ||
		errors.Is(err, ErrNoClientset)
}

// ResolveCredentials merges tmpl.SharedParams with normalized data from all
// referenced Secrets (cached per sweep when cache is non-nil) and validates
// required provider parameters. Cross-namespace Secret references are rejected
// with ErrCrossNamespaceSecret (use ResolveCredentialsWithAllowedNamespaces to
// opt specific admin namespaces in). On 403/404/cross-ns/empty/missing creds
// it returns an error matching IsSecretConfigError(err); transient API errors
// are returned directly without wrapping those sentinels.
func ResolveCredentials(
	ctx context.Context,
	getSecret SecretGetter,
	tmpl *Template,
	cache map[SecretRef]*corev1.Secret,
) (map[string]string, error) {
	return ResolveCredentialsWithAllowedNamespaces(ctx, getSecret, tmpl, cache, nil)
}

// ResolveCredentialsWithAllowedNamespaces is ResolveCredentials with an
// optional set of admin namespaces permitted for cross-namespace Secret refs.
func ResolveCredentialsWithAllowedNamespaces(
	ctx context.Context,
	getSecret SecretGetter,
	tmpl *Template,
	cache map[SecretRef]*corev1.Secret,
	allowedSecretNamespaces map[string]bool,
) (map[string]string, error) {
	if tmpl == nil {
		return nil, fmt.Errorf("%w: nil template", ErrTemplateNotFound)
	}
	params := make(map[string]string, len(tmpl.SharedParams))
	maps.Copy(params, tmpl.SharedParams)

	tmplNS := tmpl.Namespace
	if tmplNS == "" && tmpl.Obj != nil {
		tmplNS = tmpl.Obj.GetNamespace()
	}
	for _, ref := range tmpl.SecretRefs {
		if tmplNS != "" && ref.Namespace != "" && ref.Namespace != tmplNS && !allowedSecretNamespaces[ref.Namespace] {
			return nil, fmt.Errorf("%w: template %s (%s) in namespace %q cannot reference Secret %s/%s",
				ErrCrossNamespaceSecret, tmpl.Key, tmpl.Provider, tmplNS, ref.Namespace, ref.Name)
		}
	}

	if getSecret != nil {
		for _, ref := range tmpl.SecretRefs {
			var sec *corev1.Secret
			var cached bool
			if cache != nil {
				sec, cached = cache[ref]
			}
			if !cached {
				fetched, err := getSecret(ctx, ref.Namespace, ref.Name)
				if err != nil {
					if apierrors.IsNotFound(err) {
						return nil, fmt.Errorf("%w: template %s (%s) references missing Secret %s/%s", ErrSecretNotFound, tmpl.Key, tmpl.Provider, ref.Namespace, ref.Name)
					}
					if apierrors.IsForbidden(err) {
						return nil, fmt.Errorf("%w: template %s (%s) cannot read Secret %s/%s (403 Forbidden)", ErrSecretForbidden, tmpl.Key, tmpl.Provider, ref.Namespace, ref.Name)
					}
					return nil, fmt.Errorf("get secret %s/%s: %w", ref.Namespace, ref.Name, err)
				}
				sec = fetched
				if cache != nil {
					cache[ref] = sec
				}
			}
			if sec == nil || len(sec.Data) == 0 {
				return nil, fmt.Errorf("%w: template %s (%s) references empty Secret %s/%s", ErrSecretEmpty, tmpl.Key, tmpl.Provider, ref.Namespace, ref.Name)
			}
			secKeys := make([]string, 0, len(sec.Data))
			for rawK := range sec.Data {
				secKeys = append(secKeys, rawK)
			}
			slices.Sort(secKeys)
			for _, rawK := range secKeys {
				normK := NormalizeParamKey(rawK)
				val := strings.TrimSpace(string(sec.Data[rawK]))
				if normK != "" && val != "" {
					params[normK] = val
				}
			}
		}
	} else if len(tmpl.SecretRefs) > 0 {
		return nil, fmt.Errorf("%w: template %s (%s) references Secret %s/%s without clientset", ErrNoClientset, tmpl.Key, tmpl.Provider, tmpl.SecretRefs[0].Namespace, tmpl.SecretRefs[0].Name)
	}

	if missingKeys := MissingRequiredCreds(tmpl.Provider, params); len(missingKeys) > 0 {
		return nil, fmt.Errorf("%w: template %s (%s) missing required credential parameters: %s", ErrMissingCredentials, tmpl.Key, tmpl.Provider, strings.Join(missingKeys, ", "))
	}
	return params, nil
}

// MissingRequiredCreds returns the required normalized parameter keys missing
// from params for provider.
func MissingRequiredCreds(provider string, params map[string]string) []string {
	var req []string
	switch provider {
	case ProviderContabo:
		req = []string{"client-id", "client-secret", "username", "password"}
	case ProviderDatahub:
		req = []string{"api-key"}
	case ProviderVirtualizor:
		req = []string{"api-url", "api-key", "api-pass"}
	}
	var missing []string
	for _, k := range req {
		if strings.TrimSpace(params[k]) == "" {
			missing = append(missing, k)
		}
	}
	return missing
}
