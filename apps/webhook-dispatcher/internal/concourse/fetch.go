// fetch.go — pipeline/config index fetch and ATC instance_vars query
// encoding (split out of match.go to keep files <= 600 LOC).
package concourse

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// pipelineKey identifies a pipeline instance across index refreshes.
type pipelineKey struct {
	name      string
	varsQuery string
}

// fetchIndexWorkers bounds how many pipeline resource listings run
// concurrently — a large team shouldn't fan one GET per pipeline at
// the ATC all at once, but a serial listing is what made index
// rebuilds slow enough to matter.
const fetchIndexWorkers = 8

// fetchIndex lists the team's pipelines, then each pipeline's
// resources, keeping only resources whose source points at a repo.
// prev is the caller's snapshot of the current index, taken under
// c.mu before the fetch started; it is only read here. The
// per-pipeline listings run on at most min(fetchIndexWorkers,
// len(pipelines)) workers; results stay in pipeline order so the
// index is deterministic.
func (c *Client) fetchIndex(ctx context.Context,
	prev []Resource) ([]Resource, error) {
	index, _, err := c.fetchIndexWithState(ctx, prev, nil, time.Time{}, false)
	return index, err
}

func (c *Client) fetchIndexWithState(ctx context.Context,
	prev []Resource, prevUpdated map[pipelineKey]int64,
	prevFetchedAt time.Time, forced bool) ([]Resource, map[pipelineKey]int64, error) {
	start := c.clock()
	var pipelines []struct {
		Name         string         `json:"name"`
		Archived     bool           `json:"archived"`
		InstanceVars map[string]any `json:"instance_vars"`
		LastUpdated  int64          `json:"last_updated"`
	}
	if err := c.getJSON(ctx, c.apiPath("pipelines"), &pipelines); err != nil {
		return nil, nil, err
	}
	// Archived pipelines are gone for check purposes — reading their
	// config would index dead entries (and their /config calls can
	// 404 or hang on the archived flag). Drop them up front.
	live := pipelines[:0]
	for _, p := range pipelines {
		if !p.Archived {
			live = append(live, p)
		}
	}
	pipelines = live

	// Snapshot the previous index per (pipeline, varsQuery): a
	// transient per-pipeline listing failure below must carry its
	// last-known resources into the new index rather than silently
	// unregistering them — err stays nil, so a partial result would
	// otherwise overwrite c.index with a silently smaller view. The
	// varsQuery half of the key matters: a set_pipeline step can
	// re-instance a pipeline under DIFFERENT vars while keeping the
	// name — carrying the old instance's resources over would index
	// entries the new instance does not have. (Copied from c.index
	// under c.mu by the caller before this fetch started, so no
	// lock is needed here.)
	// Lazily index the previous snapshot per (pipeline, varsQuery)
	// only if an unchanged pipeline reuses cached resources or a
	// per-pipeline config fetch fails. Full/forced refreshes with all
	// listings succeeding pay zero map/slice allocation.
	var prevOnce sync.Once
	var prevByPipeline map[pipelineKey][]Resource
	getPrevByPipeline := func() map[pipelineKey][]Resource {
		prevOnce.Do(func() {
			if len(prev) == 0 {
				return
			}
			prevByPipeline = make(map[pipelineKey][]Resource)
			for _, r := range prev {
				k := pipelineKey{name: r.Pipeline, varsQuery: r.InstanceVarsQuery}
				prevByPipeline[k] = append(prevByPipeline[k], r)
			}
		})
		return prevByPipeline
	}

	results := make([][]Resource, len(pipelines))
	// varsQuery[i] is the pipeline's instance_vars rendered as the
	// ATC dot-notation query fragment — instanced pipelines only
	// resolve /config and check webhooks under ?vars.<key>=, so
	// the same fragment rides every Resource and both call sites.
	// Empty for non-instanced pipelines.
	varsQuery := make([]string, len(pipelines))
	keys := make([]pipelineKey, len(pipelines))
	nextUpdated := make([]int64, len(pipelines))
	toFetch := make([]int, 0, len(pipelines))
	for i, p := range pipelines {
		// When not forced and the ATC reports a positive last_updated
		// matching our cached snapshot for this (name, instance_vars)
		// that strictly predates the previous fetch's 1-second
		// granularity window, reuse its parsed resources without
		// re-GETting /config. Only compute instanceVarsQuery here when
		// the cache-hit predicate can actually match; misses defer it
		// to the parallel fetch worker pool.
		if !forced && p.LastUpdated > 0 && !prevFetchedAt.IsZero() &&
			p.LastUpdated < prevFetchedAt.Unix()-1 && len(prevUpdated) > 0 {
			vq := instanceVarsQuery(p.InstanceVars)
			k := pipelineKey{name: p.Name, varsQuery: vq}
			if prevTS, ok := prevUpdated[k]; ok && prevTS == p.LastUpdated {
				varsQuery[i] = vq
				keys[i] = k
				results[i] = getPrevByPipeline()[k]
				nextUpdated[i] = p.LastUpdated
				continue
			}
			varsQuery[i] = vq
			keys[i] = k
		}
		toFetch = append(toFetch, i)
	}
	// lost[i] records a pipeline whose listing failed with nothing in
	// the previous index to carry over — the refreshed index would be
	// silently missing its resources, so the fetch must fail instead
	// of caching an incomplete view (see below). failed[i] and
	// succeeded[i] track toFetch outcomes (404-deleted pipelines are
	// neither failure nor success): when at least one toFetch listing
	// fails and zero toFetch listings succeed, the refresh learned
	// nothing, and returning carried-over prev data as a success
	// would stamp fetchedAt and mask a 100% /config outage behind
	// skipped unchanged pipelines.
	lost := make([]string, len(pipelines))
	failed := make([]bool, len(pipelines))
	succeeded := make([]bool, len(pipelines))
	// Bounded worker pool: spawn at most min(fetchIndexWorkers,
	// len(toFetch)) goroutines — unchanged pipelines already resolved
	// from prevByPipeline above, and one per pipeline is wasted on
	// small teams. Each worker pulls a pipeline index off jobs and
	// writes its result slot; results stay indexed by pipeline, so
	// order and dedup are unchanged.
	if len(toFetch) > 0 {
		workers := min(fetchIndexWorkers, len(toFetch))
		jobs := make(chan int, workers)
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				for i := range jobs {
					p := pipelines[i]
					if keys[i].name == "" {
						varsQuery[i] = instanceVarsQuery(p.InstanceVars)
						keys[i] = pipelineKey{name: p.Name, varsQuery: varsQuery[i]}
					}
					res, err := c.fetchPipelineConfig(ctx, p.Name, varsQuery[i])
					if err != nil {
						var se *statusError
						if errors.As(err, &se) && se.status == http.StatusNotFound {
							// The pipeline was deleted between the pipeline
							// listing and this fetch — it has no resources.
							// Carrying prevByPipeline entries over would keep
							// ghost resources of a dead pipeline in the index.
							// Must NOT return: with >workers pipelines a batch
							// of failures would retire every worker and the
							// jobs feed below would deadlock.
							continue
						}
						// One unreadable pipeline must not lose the whole
						// index — and must not lose its own resources either:
						// retain the previous index's entries for it (the
						// pipeline still exists — only its listing failed).
						// Pipelines truly gone drop out via the pipeline list
						// itself, not through this path. The carry-over key
						// includes the vars fragment — resources of a
						// re-instanced pipeline under different vars must
						// not leak into the new instance's index.
						carryKey := keys[i]
						carried := getPrevByPipeline()[carryKey]
						results[i] = append(results[i], carried...)
						failed[i] = true
						prevTS, hadPrior := prevUpdated[carryKey]
						if hadPrior {
							nextUpdated[i] = prevTS
						}
						if len(carried) == 0 && !hadPrior {
							// Nothing to carry over and no prior scan —
							// the new index would silently lack this
							// pipeline's resources.
							lost[i] = p.Name
						}
						logger().Warn("pipeline resource listing failed — keeping last-known resources",
							"concourse_url", c.safeBaseURL(), "team", c.cfg.Team,
							"pipeline", p.Name, "error", err)
						continue
					}
					succeeded[i] = true
					nextUpdated[i] = p.LastUpdated
					results[i] = res
				}
			})
		}
		for _, i := range toFetch {
			jobs <- i
		}
		close(jobs)
		wg.Wait()
	}

	// A pipeline whose listing failed with no last-known resources to
	// carry means the index is incomplete: caching it would stamp
	// fetchedAt and answer 202/nothing-matched for the TTL window,
	// dropping build triggers. Fail the fetch instead — the callers
	// then serve the stale index (or 502 on a cold start) and retry.
	var missing []string
	for _, name := range lost {
		if name != "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return nil, nil, fmt.Errorf(
			"resource listings failed with no prior data: %s",
			strings.Join(missing, ","))
	}

	// Every fetched pipeline listing failed: the fetch produced nothing
	// new (only skipped/404/carried-over entries). Returning them as a
	// success would stamp fetchedAt on a 100% /config outage masked by
	// skipped unchanged pipelines — the stale index would be served as
	// "fresh" for the whole TTL. Fail when len(toFetch) > 0, at least
	// one toFetch pipeline failed, and zero toFetch pipelines succeeded.
	if len(toFetch) > 0 {
		anyFailed := false
		anySucceeded := false
		for _, i := range toFetch {
			if failed[i] {
				anyFailed = true
			}
			if succeeded[i] {
				anySucceeded = true
			}
		}
		if anyFailed && !anySucceeded {
			return nil, nil, fmt.Errorf(
				"all %d fetched pipeline resource listings failed", len(toFetch))
		}
	}

	total := 0
	for _, rs := range results {
		total += len(rs)
	}
	// Pre-size and keep non-nil: a healthy empty index must still
	// count as "fetched" for the TTL check and the stale fallback.
	index := make([]Resource, 0, total)
	for _, rs := range results {
		index = append(index, rs...)
	}
	var updatedMap map[pipelineKey]int64
	for i, ts := range nextUpdated {
		if ts > 0 {
			if updatedMap == nil {
				updatedMap = make(map[pipelineKey]int64, len(pipelines))
			}
			updatedMap[keys[i]] = ts
		}
	}
	logger().Info("resource index refreshed",
		"concourse_url", c.safeBaseURL(), "team", c.cfg.Team,
		"pipelines", len(pipelines), "pipelines_fetched", len(toFetch),
		"resources", len(index),
		"duration", c.clock().Sub(start).Round(time.Millisecond))
	return index, updatedMap, nil
}

// fetchPipelineConfig fetches and normalizes one pipeline's repo-backed
// resources. Worker panics are recovered here so they turn into per-pipeline
// listing errors without crashing the process or retiring the worker.
func (c *Client) fetchPipelineConfig(ctx context.Context, pipeline, varsQ string) (res []Resource, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("pipeline %s resource listing panicked: %v", pipeline, r)
		}
	}()
	// Concourse's /pipelines/<p>/resources endpoint omits
	// resource source configs (uri/repository); only
	// /pipelines/<p>/config carries .config.resources[].source.
	var cfg struct {
		Config struct {
			Resources []struct {
				Name   string `json:"name"`
				Type   string `json:"type"`
				Source source `json:"source"`
			} `json:"resources"`
		} `json:"config"`
	}
	path := "pipelines/" + url.PathEscape(pipeline) + "/config"
	if varsQ != "" {
		path += "?" + varsQ
	}
	if err := c.getJSON(ctx, c.apiPath(path), &cfg); err != nil {
		return nil, err
	}
	for _, r := range cfg.Config.Resources {
		repo := NormalizeRepo(sourceRepo(r.Source))
		if repo == "" {
			continue
		}
		res = append(res, Resource{
			Pipeline:          pipeline,
			Name:              r.Name,
			Type:              r.Type,
			Repo:              repo,
			InstanceVarsQuery: varsQ,
		})
	}
	return res, nil
}

// instanceVarsQuery renders a pipeline's instance_vars as the ATC
// dot-notation query fragment, mirroring Concourse's own encoder
// (atc/pipeline.go QueryParams over vars.StaticVariables.Flatten):
// nested maps are FLATTENED into dot-joined leaf paths — the ATC
// parses vars.a.b back into {"a":{"b":...}}, so a nested instance_vars
// must never be sent as one JSON blob — and every path segment that
// contains a dot (or any of ",.:/ ") is %q-quoted so a literal
// "release.line" key stays one segment instead of reading as nesting.
// One vars.<key>=<json-val> param per leaf, keys sorted by rendered
// ref so two fetches of the same vars produce byte-identical
// fragments (cache-friendly, diff-friendly logs). "" for
// non-instanced pipelines; empty maps flatten to zero pairs (the var
// vanishes, matching Flatten); a leaf whose value fails to marshal
// is skipped rather than failing the whole listing.
func instanceVarsQuery(vars map[string]any) string {
	if len(vars) == 0 {
		return ""
	}
	pairs := flattenInstanceVars(vars)
	slices.SortFunc(pairs, func(a, b instanceVarPair) int {
		return strings.Compare(a.ref, b.ref)
	})
	var b strings.Builder
	for _, p := range pairs {
		v, err := json.Marshal(p.value, json.Deterministic(true))
		if err != nil {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.QueryEscape("vars." + p.ref))
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(string(v)))
	}
	return b.String()
}

// instanceVarPair is one flattened leaf: the dot-notation ref the
// ATC parses (segments already quoting-applied) plus its JSON value.
type instanceVarPair struct {
	ref   string
	value any
}

// flattenInstanceVars walks the instance_vars tree the way
// vars.StaticVariables.Flatten does: only map[string]any nodes
// recurse — every other value (including lists and nil) is a leaf.
// An empty map contributes zero pairs.
func flattenInstanceVars(vars map[string]any) []instanceVarPair {
	pairs := make([]instanceVarPair, 0, len(vars))
	for k, v := range vars {
		appendFlattenedVar(&pairs, instanceVarSegment(k), v)
	}
	return pairs
}

func appendFlattenedVar(dst *[]instanceVarPair, prefix string, value any) {
	if m, ok := value.(map[string]any); ok {
		for k, v := range m {
			appendFlattenedVar(dst, prefix+"."+instanceVarSegment(k), v)
		}
		return
	}
	*dst = append(*dst, instanceVarPair{ref: prefix, value: value})
}

// instanceVarSegment quotes a path segment like Concourse's
// refSegmentString: empty segments or segments containing a separator
// char (",.:/ \"\\") are wrapped in Go quoting so the ATC's dot-notation
// parser keeps them as ONE unambiguous field.
func instanceVarSegment(seg string) string {
	if seg == "" || strings.ContainsAny(seg, ",.:/ \"\\") {
		return strconv.Quote(seg)
	}
	return seg
}
