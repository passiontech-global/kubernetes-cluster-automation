// prom_sweep.go — PromSweep: unified PromEndpointCtx + concurrent
// errgroup PromQL execution + clean unconfigured skip + circuit-open /
// partial-error carry-forward for Prometheus-backed health checks.
package probefw

import (
	"cmp"
	"context"
	"errors"
	"fmt"

	"golang.org/x/sync/errgroup"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

const defaultPromSweepLimit = 8

// PromSweepQuery describes one instant PromQL query executed by PromSweep.
type PromSweepQuery struct {
	Name     string
	Query    string
	Optional bool // when true, query errors are recorded on the slot without failing the sweep
}

// PromQueryResult holds one query's samples and error from PromSweep.
type PromQueryResult struct {
	Name    string
	Query   string
	Samples []promq.Sample
	Err     error
}

// PromSweepOpts configures PromSweep.
type PromSweepOpts struct {
	Queries []PromSweepQuery
	Limit   int // <=0 defaults to min(len(Queries), 8)

	// Report, Ledger, and CarryPred configure automatic carry-forward when
	// Report is non-nil:
	//   - Unconfigured endpoint: CarryLedgerWhere(Ledger, ..., CarryPred) without InfraErr (clean skip).
	//   - Circuit open: CarryAsInfra when CarryPred == nil, else CarryLedgerWhere + InfraErr.
	//   - Required query error(s): CarryLedgerWhere + InfraErr when CarryPred != nil,
	//     else CarryAsInfra.
	Report    *SweepReport
	Ledger    *state.GaugeLedger[string]
	CarryPred func(key string, lv []string) bool

	UnconfiguredReason string
	CircuitOpenReason  string
	QueryErrorReason   string
}

// PromSweepResult is the outcome of PromSweep.
type PromSweepResult struct {
	Endpoint     string
	Unconfigured bool
	CircuitOpen  bool
	Partial      bool // true when at least one required query succeeded alongside at least one failure
	Err          error
	Results      []PromQueryResult
	byName       map[string]int
}

// OK reports whether an endpoint resolved and all required queries succeeded.
func (r PromSweepResult) OK() bool {
	return !r.Unconfigured && !r.CircuitOpen && r.Err == nil
}

// Skipped reports whether PromSweep aborted before querying (unconfigured or circuit-open).
func (r PromSweepResult) Skipped() bool {
	return r.Unconfigured || r.CircuitOpen
}

// Degraded reports whether Prometheus was configured for this sweep but
// could not be queried cleanly (circuit open or required query failure).
// Strictly false when Unconfigured.
func (r PromSweepResult) Degraded() bool {
	return !r.Unconfigured && (r.CircuitOpen || r.Err != nil)
}

// At returns the query result at index i (zero value if out of bounds).
func (r PromSweepResult) At(i int) PromQueryResult {
	if i < 0 || i >= len(r.Results) {
		return PromQueryResult{}
	}
	return r.Results[i]
}

// ByName returns the query result whose PromSweepQuery.Name matches name.
func (r PromSweepResult) ByName(name string) (PromQueryResult, bool) {
	if r.byName == nil {
		return PromQueryResult{}, false
	}
	idx, ok := r.byName[name]
	if !ok {
		return PromQueryResult{}, false
	}
	return r.Results[idx], true
}

// PromSweep resolves the Prometheus/VictoriaMetrics endpoint via
// d.PromEndpointCtx(ctx) and executes opts.Queries concurrently via
// errgroup.
//
// Outcome handling (when opts.Report != nil):
//   - Unconfigured endpoint: clean skip (carries held Ledger tuples without InfraErr).
//   - Circuit open (errPromCircuitOpen): CarryAsInfra (or CarryLedgerWhere + InfraErr
//     when CarryPred != nil).
//   - Required query failure(s): CarryLedgerWhere + InfraErr when CarryPred != nil
//     (partial-source carry), else CarryAsInfra.
func PromSweep(ctx context.Context, d *Deps, opts PromSweepOpts) PromSweepResult {
	if d == nil {
		if opts.Report != nil && opts.Ledger != nil {
			opts.Report.CarryLedgerWhere(opts.Ledger,
				cmp.Or(opts.UnconfiguredReason, "prometheus unconfigured"),
				opts.CarryPred)
		}
		return PromSweepResult{Unconfigured: true}
	}

	ep, epErr := d.PromEndpointCtx(ctx)
	if epErr != nil {
		if errors.Is(epErr, errPromCircuitOpen) {
			reason := cmp.Or(opts.CircuitOpenReason, "prometheus circuit open")
			carryWithInfra(opts.Report, opts.Ledger, reason, opts.CarryPred, epErr)
			return PromSweepResult{
				CircuitOpen: true,
				Err:         epErr,
			}
		}
		if errors.Is(epErr, errNoPromEndpoint) ||
			(!d.Cfg.HTTPContent.AutoDetect && !d.Cfg.HTTPContent.URLExplicit && d.promEndpointOverride == "") {
			if opts.Report != nil && opts.Ledger != nil {
				reason := cmp.Or(opts.UnconfiguredReason, "prometheus unconfigured")
				opts.Report.CarryLedgerWhere(opts.Ledger, reason, opts.CarryPred)
			}
			return PromSweepResult{
				Unconfigured: true,
			}
		}
		reason := cmp.Or(opts.QueryErrorReason, "prometheus unavailable")
		carryWithInfra(opts.Report, opts.Ledger, reason, opts.CarryPred, epErr)
		return PromSweepResult{
			Err: epErr,
		}
	}

	results := make([]PromQueryResult, len(opts.Queries))
	var byName map[string]int
	if len(opts.Queries) > 0 {
		byName = make(map[string]int, len(opts.Queries))
		for i, q := range opts.Queries {
			if q.Name != "" {
				byName[q.Name] = i
			}
			results[i] = PromQueryResult{Name: q.Name, Query: q.Query}
		}

		limit := opts.Limit
		if limit <= 0 {
			limit = min(len(opts.Queries), defaultPromSweepLimit)
		}
		var eg errgroup.Group
		eg.SetLimit(limit)
		for i, q := range opts.Queries {
			eg.Go(func() error {
				defer func() {
					if r := recover(); r != nil {
						results[i].Err = fmt.Errorf("prom query %q panicked: %v", q.Name, r)
					}
				}()
				samples, err := d.PromQuery(ctx, q.Query)
				results[i].Samples = samples
				results[i].Err = err
				return nil
			})
		}
		_ = eg.Wait()
	}

	var reqErrs []error
	anySucceeded := false
	reqCircuitOpen := false
	anyOptSucceeded := false
	anyOptCircuitOpen := false
	optCount := 0
	for i, q := range opts.Queries {
		if q.Optional {
			optCount++
			if results[i].Err == nil {
				anyOptSucceeded = true
			} else if errors.Is(results[i].Err, errPromCircuitOpen) {
				anyOptCircuitOpen = true
			}
			continue
		}
		if err := results[i].Err; err != nil {
			if errors.Is(err, errPromCircuitOpen) {
				reqCircuitOpen = true
			}
			label := cmp.Or(q.Name, fmt.Sprintf("query[%d]", i))
			reqErrs = append(reqErrs, fmt.Errorf("%s: %w", label, err))
		} else {
			anySucceeded = true
		}
	}

	reqCount := len(opts.Queries) - optCount
	circuitTripped := reqCircuitOpen || (reqCount == 0 && optCount > 0 && !anyOptSucceeded && anyOptCircuitOpen)

	joined := errors.Join(reqErrs...)
	if joined != nil {
		reason := cmp.Or(opts.QueryErrorReason, "prometheus unavailable")
		carryWithInfra(opts.Report, opts.Ledger, reason, opts.CarryPred, joined)
		return PromSweepResult{
			Endpoint:    ep,
			CircuitOpen: circuitTripped,
			Partial:     anySucceeded,
			Err:         joined,
			Results:     results,
			byName:      byName,
		}
	}
	if circuitTripped {
		reason := cmp.Or(opts.CircuitOpenReason, "prometheus circuit open")
		carryWithInfra(opts.Report, opts.Ledger, reason, opts.CarryPred, errPromCircuitOpen)
		return PromSweepResult{
			Endpoint:    ep,
			CircuitOpen: true,
			Err:         errPromCircuitOpen,
			Results:     results,
			byName:      byName,
		}
	}

	return PromSweepResult{
		Endpoint: ep,
		Results:  results,
		byName:   byName,
	}
}

func carryWithInfra(rep *SweepReport, ledger *state.GaugeLedger[string],
	reason string, pred func(string, []string) bool, err error) {
	if rep == nil {
		return
	}
	if ledger == nil {
		rep.InfraErr(err)
		return
	}
	if pred != nil {
		rep.CarryLedgerWhere(ledger, reason, pred)
		rep.InfraErr(err)
		return
	}
	rep.CarryAsInfra(ledger, reason, err)
}
