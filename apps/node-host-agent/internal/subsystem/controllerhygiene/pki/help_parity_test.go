// help_parity_test.go — H-19 cross-subsystem # HELP parity: hostmetrics
// (node-watchdog.prom, canonical) and controllerhygiene/pki
// (node-agent-*-fp.prom) both write node_k0s_sa_pub_fingerprint_hash and
// node_k0s_front_proxy_ca_fingerprint_hash into the same node_exporter
// TextfileDir. The textfile collector fails the whole scrape when two
// .prom files disagree on a family's HELP, so the strings must stay
// byte-identical.
package pki_test

import (
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/pki"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/hostmetrics"
)

func TestTextfileHelpParityWithHostmetrics(t *testing.T) {
	cases := []struct {
		metric, pkiHelp, canonical string
	}{
		{pki.SAPubMetric, pki.SAPubHashHelp, hostmetrics.SAPubHashHelp},
		{pki.FrontProxyCAMetric, pki.FrontProxyCAHashHelp, hostmetrics.FrontProxyCAHashHelp},
	}
	for _, tc := range cases {
		if tc.canonical == "" {
			t.Fatalf("%s: canonical hostmetrics HELP is empty", tc.metric)
		}
		if tc.pkiHelp != tc.canonical {
			t.Fatalf("%s # HELP drift breaks node_exporter textfile scrape:\n pki:         %q\n hostmetrics: %q",
				tc.metric, tc.pkiHelp, tc.canonical)
		}
	}
}
