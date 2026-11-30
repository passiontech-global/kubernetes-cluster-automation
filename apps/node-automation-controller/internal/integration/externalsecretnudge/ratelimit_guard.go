// ratelimit_guard.go — ExternalSecrets thundering-herd provider 429
// anti-storm guard and ultra-short refreshInterval audit (#13).
//
// Detects synchronized 429 / rate limit / ThrottlingException errors across
// >=5 ExternalSecrets sharing the same SecretStore/ClusterSecretStore (or on
// the store's own status conditions), suppresses force-sync nudges for any
// ExternalSecret backed by a rate-limited store, emits GaugeLedger-managed
// node_automation_eso_store_ratelimited{store_kind,store} and 1h-rate-limited
// Warning Events (ExternalSecretStoreRateLimited), and flags ExternalSecrets
// configured with refreshInterval < 1m (thundering-herd risk).
package externalsecretnudge

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	esoRateLimitMinES     = esStormMinFailing // >= 5 ESs sharing a store
	esoRateLimitCooldown  = time.Hour
	esoMinRefreshInterval = time.Minute
)

var (
	esoStoreRateLimitedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_eso_store_ratelimited",
		Help: "1 while a SecretStore or ClusterSecretStore is experiencing 429 rate-limit / throttling pressure.",
	}, []string{"store_kind", "store"})

	esoShortRefreshIntervalGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_externalsecret_short_refresh_interval",
		Help: "1 while an ExternalSecret sets a periodic refreshInterval shorter than 1m (thundering-herd risk).",
	}, []string{"namespace", "name"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(esoStoreRateLimitedGauge, esoShortRefreshIntervalGauge)
}

type esoStoreInfo struct {
	kind              string
	namespace         string
	name              string
	apiVersion        string
	uid               types.UID
	statusRateLimited bool
	statusReason      string
}

func (s esoStoreInfo) labelStore() string {
	if s.namespace != "" {
		return s.namespace + "/" + s.name
	}
	return s.name
}

func parseStoreKey(key string) (kind, ns, name string) {
	parts := strings.SplitN(key, "/", 3)
	if len(parts) != 3 {
		return "", "", key
	}
	return parts[0], parts[1], parts[2]
}

func storeConditionRateLimited(u *unstructured.Unstructured) (bool, string) {
	conds, ok := kube.NestedSlice(u.Object, "status", "conditions")
	if !ok {
		return false, ""
	}
	for _, item := range conds {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		status, _ := m["status"].(string)
		if status == "True" {
			continue
		}
		reason, _ := m["reason"].(string)
		msg, _ := m["message"].(string)
		if hasESORateLimitError(reason + " " + msg) {
			if msg != "" {
				return true, msg
			}
			return true, reason
		}
	}
	return false, ""
}

func hasESORateLimitError(msg string) bool {
	if msg == "" {
		return false
	}
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "rate limit") ||
		strings.Contains(lower, "ratelimit") ||
		strings.Contains(lower, "too many requests") ||
		strings.Contains(lower, "toomanyrequests") ||
		strings.Contains(lower, "throttlingexception") {
		return true
	}
	return contains429Token(lower)
}

func contains429Token(lower string) bool {
	for idx := 0; ; {
		pos := strings.Index(lower[idx:], "429")
		if pos < 0 {
			return false
		}
		abs := idx + pos
		prevDigit := abs > 0 && lower[abs-1] >= '0' && lower[abs-1] <= '9'
		nextIdx := abs + 3
		nextDigit := nextIdx < len(lower) && lower[nextIdx] >= '0' && lower[nextIdx] <= '9'
		if !prevDigit && !nextDigit {
			return true
		}
		idx = nextIdx
	}
}

func esDistinctStoreKeys(es *unstructured.Unstructured) []string {
	seen := map[string]bool{}
	var keys []string
	esStoreRefs(es, func(name, kind string) {
		var key string
		switch kind {
		case "ClusterSecretStore":
			key = "ClusterSecretStore//" + name
		case "", "SecretStore":
			key = "SecretStore/" + es.GetNamespace() + "/" + name
		default:
			return
		}
		if !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	})
	return keys
}

func esUsesAnyStore(es *unstructured.Unstructured, stores map[string]bool) bool {
	if len(stores) == 0 {
		return false
	}
	for _, key := range esDistinctStoreKeys(es) {
		if stores[key] {
			return true
		}
	}
	return false
}

func (n *externalSecretNudge) auditRateLimitsAndShortRefresh(
	ctx context.Context,
	list *unstructured.UnstructuredList,
	now time.Time,
) map[string]bool {
	log := logf.FromContext(ctx)
	n.storeRateLimitEvents.PruneExpired(now, 2*esoRateLimitCooldown)
	n.shortRefreshEvents.PruneExpired(now, 2*esoRateLimitCooldown)
	n.storeRateLimitEmitted.Begin()
	n.shortRefreshEmitted.Begin()

	es429Counts := map[string]int{}
	for i := range list.Items {
		es := &list.Items[i]
		ns, name := es.GetNamespace(), es.GetName()

		if rawRI, ok := kube.NestedString(es.Object, "spec", "refreshInterval"); ok && rawRI != "" {
			if dur, err := time.ParseDuration(strings.TrimSpace(rawRI)); err == nil &&
				dur > 0 && dur < esoMinRefreshInterval {
				key := ns + "/" + name
				n.shortRefreshEmitted.Set(esoShortRefreshIntervalGauge, 1, key, ns, name)
				log.Info("WARN: ExternalSecret has ultra-short refreshInterval (<1m) — thundering-herd risk",
					"es", key, "refreshInterval", rawRI)
				if n.cs != nil {
					cdKey := "shortrefresh/" + key
					if !n.shortRefreshEvents.CooledDown(cdKey, esoRateLimitCooldown, now) {
						if err := kube.EmitWarningEvent(ctx, n.cs, kube.WarningEvent{
							Name:      kube.TruncatedEventName("es-short-refresh."+name, cdKey, now),
							Namespace: ns,
							Regarding: corev1.ObjectReference{
								APIVersion: cmp.Or(es.GetAPIVersion(), "external-secrets.io/v1"),
								Kind:       "ExternalSecret",
								Namespace:  ns,
								Name:       name,
								UID:        es.GetUID(),
							},
							Reason:            "ExternalSecretShortRefreshInterval",
							Note:              fmt.Sprintf("ExternalSecret %s/%s configures ultra-short refreshInterval %q (< 1m), risking provider 429 thundering herds", ns, name, rawRI),
							ReportingInstance: n.queue,
							Now:               now,
						}); err != nil {
							log.V(1).Info("short refreshInterval Warning Event emit failed", "es", key, "error", err)
						} else {
							n.shortRefreshEvents.Stamp(cdKey, now)
						}
					}
				}
			}
		}

		c, ok := kube.ConditionOf(es.Object, "Ready")
		if !ok || c.Status != "False" {
			continue
		}
		if !hasESORateLimitError(c.Reason + " " + c.Message) {
			continue
		}
		for _, sk := range esDistinctStoreKeys(es) {
			es429Counts[sk]++
		}
	}

	rateLimited := map[string]bool{}
	for sk, info := range n.passStores {
		if info.statusRateLimited {
			rateLimited[sk] = true
		}
	}
	for sk, count := range es429Counts {
		if count >= esoRateLimitMinES {
			rateLimited[sk] = true
		}
	}

	keys := make([]string, 0, len(rateLimited))
	for sk := range rateLimited {
		keys = append(keys, sk)
	}
	slices.Sort(keys)

	for _, sk := range keys {
		info, hasInfo := n.passStores[sk]
		if !hasInfo {
			kind, ns, name := parseStoreKey(sk)
			info = esoStoreInfo{
				kind:       kind,
				namespace:  ns,
				name:       name,
				apiVersion: "external-secrets.io/v1",
			}
		}
		storeLabel := info.labelStore()
		n.storeRateLimitEmitted.Set(esoStoreRateLimitedGauge, 1, sk, info.kind, storeLabel)
		log.Info("RATE-LIMIT-GUARD: suppressing force-sync nudges for rate-limited store",
			"storeKind", info.kind, "store", storeLabel,
			"es429Count", es429Counts[sk], "storeStatus429", info.statusRateLimited)

		if n.cs == nil {
			continue
		}
		cdKey := "storertl/" + sk
		if n.storeRateLimitEvents.CooledDown(cdKey, esoRateLimitCooldown, now) {
			continue
		}
		evNS := info.namespace
		if evNS == "" {
			evNS = "default"
		}
		note := fmt.Sprintf("%s %q is under provider 429 rate-limit pressure (%d ExternalSecret(s) reporting 429/throttling, storeStatus429=%v); suppressing force-sync nudges",
			info.kind, storeLabel, es429Counts[sk], info.statusRateLimited)
		if err := kube.EmitWarningEvent(ctx, n.cs, kube.WarningEvent{
			Name:      kube.TruncatedEventName("eso-store-ratelimit."+info.name, cdKey, now),
			Namespace: evNS,
			Regarding: corev1.ObjectReference{
				APIVersion: cmp.Or(info.apiVersion, "external-secrets.io/v1"),
				Kind:       info.kind,
				Namespace:  info.namespace,
				Name:       info.name,
				UID:        info.uid,
			},
			Reason:            "ExternalSecretStoreRateLimited",
			Note:              note,
			ReportingInstance: n.queue,
			Now:               now,
		}); err != nil {
			log.V(1).Info("store rate-limit Warning Event emit failed", "store", storeLabel, "error", err)
			continue
		}
		n.storeRateLimitEvents.Stamp(cdKey, now)
	}

	n.storeRateLimitEmitted.Prune(esoStoreRateLimitedGauge.DeleteLabelValues)
	n.shortRefreshEmitted.Prune(esoShortRefreshIntervalGauge.DeleteLabelValues)
	return rateLimited
}
