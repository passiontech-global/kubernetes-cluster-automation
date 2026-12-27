package scylla

import "testing"

func TestScyllaLabelValueIgnoresOpenMetricsExemplar(t *testing.T) {
	line := `scylla_reactor_utilization{shard="3",cluster="main"} 0.99 # {trace_id="deadbeef",shard="wrong"} 1.0 1700000000`
	val, ok := scyllaLabelValue(line, "shard")
	if !ok || val != "3" {
		t.Fatalf("scyllaLabelValue with OpenMetrics exemplar = (%q, %v), want (\"3\", true)", val, ok)
	}
	if _, ok := scyllaLabelValue(line, "trace_id"); ok {
		t.Fatal("exemplar label trace_id must not be parsed as a metric label")
	}
}
