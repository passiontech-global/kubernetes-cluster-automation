// live_socket_secrets.go — mounted kubernetes.io/tls Secret extraction and
// X.509 identity matching (CN, DNS SANs, IP SANs) for Check 5
// (live_socket_audit.go). Split from live_socket_targets.go.
package certdriftauditor

import (
	"crypto/x509"
	"net"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// certIPStrings renders IP SANs into the same textual form the served
// certificate's ip.String() match uses. Both TLS-Secret census paths
// (Check B's reused list and the standalone fallback list) must fill
// ipNames or an IP-only served cert can never find its Secret.
func certIPStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

// servesName reports whether this Secret's certificate was issued for
// the probe's SNI name (or the bare Service name). Used to pick the
// Secret that actually serves a port when a Pod mounts several.
func (m tlsSecretMeta) servesName(svcName, serverName string) bool {
	for _, n := range append([]string{m.commonName}, m.dnsNames...) {
		if n == "" {
			continue
		}
		if n == serverName || n == svcName || n == svcName+"." || strings.HasPrefix(n, svcName+".") {
			return true
		}
	}
	return false
}

// podTLSSecretNames lists every Secret source referenced by the Pod's
// volumes (direct or projected). Volumes are shared by the app and init
// containers; the explicit InitContainers pass also resolves a TLS
// Secret an init sidecar mounts by name, so a cert staged before the main
// container starts is never missed by the live-socket census.
func podTLSSecretNames(pod *corev1.Pod) []string {
	var out []string
	secretByVolume := map[string]string{}
	addSecret := func(name string) {
		if name != "" {
			out = append(out, name)
		}
	}
	for i := range pod.Spec.Volumes {
		v := &pod.Spec.Volumes[i]
		if v.Secret != nil {
			addSecret(v.Secret.SecretName)
			secretByVolume[v.Name] = v.Secret.SecretName
		}
		if v.Projected != nil {
			for j := range v.Projected.Sources {
				if src := v.Projected.Sources[j].Secret; src != nil {
					addSecret(src.Name)
					secretByVolume[v.Name] = src.Name
				}
			}
		}
	}
	for i := range pod.Spec.InitContainers {
		for j := range pod.Spec.InitContainers[i].VolumeMounts {
			if name, ok := secretByVolume[pod.Spec.InitContainers[i].VolumeMounts[j].Name]; ok {
				addSecret(name)
			}
		}
	}
	return out
}

// mountedTLSSecrets is the multi-Secret successor to
// firstMountedTLSSecret: it returns every TLS Secret mounted (directly
// or via a projected volume) into the Pod, not just the first one.
func mountedTLSSecrets(pod *corev1.Pod, secrets map[secretMetricKey]tlsSecretMeta) []tlsSecretMeta {
	var out []tlsSecretMeta
	seen := map[string]bool{}
	for _, name := range podTLSSecretNames(pod) {
		if seen[name] {
			continue
		}
		if meta, ok := secrets[secretMetricKey{pod.Namespace, name}]; ok {
			seen[name] = true
			out = append(out, meta)
		}
	}
	return out
}

func podMountsTLSSecret(pod *corev1.Pod, secrets map[secretMetricKey]tlsSecretMeta) bool {
	for _, name := range podTLSSecretNames(pod) {
		if _, ok := secrets[secretMetricKey{pod.Namespace, name}]; ok {
			return true
		}
	}
	return false
}

// pickServingSecret selects the mounted Secret whose Subject/SAN names
// the Service. It never guesses: a Pod that mounts only a client mTLS
// Secret for an unrelated upstream must not be assumed to serve it.
// The bool distinguishes a real match from "no Secret named this port".
func pickServingSecret(mounted []tlsSecretMeta, svcName, serverName string) (tlsSecretMeta, bool) {
	for _, m := range mounted {
		if m.servesName(svcName, serverName) {
			return m, true
		}
	}
	return tlsSecretMeta{}, false
}

// matchServedSecret identifies the mounted Secret that actually serves a
// port by comparing the certificate presented on the socket with each
// mounted Secret's Subject CN / DNS+IP SANs. A name match with a different
// serial means the Secret rotated but the Pod still serves the old cert —
// genuine drift. When no mounted Secret bears the served identity, a
// TLS-port-only Service is skipped rather than restarted on a guess.
func matchServedSecret(mounted []tlsSecretMeta, served *x509.Certificate) (tlsSecretMeta, bool) {
	if served == nil {
		return tlsSecretMeta{}, false
	}
	names := make(map[string]bool, len(served.DNSNames)+len(served.IPAddresses)+1)
	if served.Subject.CommonName != "" {
		names[served.Subject.CommonName] = true
	}
	for _, n := range served.DNSNames {
		names[n] = true
	}
	for _, ip := range served.IPAddresses {
		names[ip.String()] = true
	}
	for _, m := range mounted {
		// An empty CN is NOT an identity — without the guard, a served
		// cert with an empty SAN/CN set would match every mounted Secret
		// that has no CN and restart the wrong workload.
		if m.commonName != "" && names[m.commonName] {
			return m, true
		}
		for _, n := range m.dnsNames {
			if names[n] {
				return m, true
			}
		}
		for _, ip := range m.ipNames {
			if names[ip] {
				return m, true
			}
		}
	}
	return tlsSecretMeta{}, false
}

func anyMountedSecretServesSerial(mounted []tlsSecretMeta, serialHex string) bool {
	for _, m := range mounted {
		if m.serialHex == serialHex {
			return true
		}
	}
	return false
}
