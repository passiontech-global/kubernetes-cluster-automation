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

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/poolx"
)

// pipelineKey identifies a pipeline instance across index refreshes.
type pipelineKey struct {
	team      string
	name      string
	varsQuery string
}

type pipelineEntry struct {
	Name         string         `json:"name"`
	Archived     bool           `json:"archived"`
	InstanceVars map[string]any `json:"instance_vars"`
	LastUpdated  int64          `json:"last_updated"`
}

type teamFetchState struct {
	team        string
	listErr     error
	pipelines   []pipelineEntry
	results     [][]Resource
	varsQuery   []string
	keys        []pipelineKey
	nextUpdated []int64
	toFetch     []int
	lost        []string
	failed      []bool
	succeeded   []bool
}

type configFetchJob struct {
	teamIdx int
	pipeIdx int
}

// fetchIndexWorkers bounds how many pipeline resource listings run
// concurrently — a large team shouldn't fan one GET per pipeline at
// the ATC all at once, but a serial listing is what made index
// rebuilds slow enough to matter.
const fetchIndexWorkers = 8

// fetchIndex lists every configured team's pipelines, then each
// pipeline's resources, keeping only resources whose source points at
// a repo. prev is the caller's snapshot of the current index, taken
// under c.mu before the fetch started; it is only read here. The
// per-pipeline listings run on at most min(fetchIndexWorkers,
// len(jobs)) workers; results stay in configured-team and pipeline
// order so the index is deterministic.
func (c *Client) fetchIndex(ctx context.Context,
	prev []Resource) ([]Resource, error) {
	index, _, _, err := c.fetchIndexWithState(ctx, prev, nil, time.Time{}, false)
	return index, err
}

func (c *Client) resourceTeam(r Resource) string {
	if r.Team != "" {
		return r.Team
	}
	return c.Team()
}

func (c *Client) fetchTeamPipelines(ctx context.Context, team string) (live []pipelineEntry, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("team %s pipeline listing panicked: %v", team, r)
		}
	}()
	var pipelines []pipelineEntry
	if err := c.getJSON(ctx, c.teamAPIPath(team, "pipelines"), &pipelines); err != nil {
		return nil, err
	}
	// Archived pipelines are gone for check purposes — reading their
	// config would index dead entries (and their /config calls can
	// 404 or hang on the archived flag). Drop them up front.
	live = pipelines[:0]
	for _, p := range pipelines {
		if !p.Archived {
			live = append(live, p)
		}
	}
	return live, nil
}

func (c *Client) fetchIndexWithState(ctx context.Context,
	prev []Resource, prevUpdated map[pipelineKey]int64,
	prevFetchedAt time.Time, forced bool) ([]Resource, map[pipelineKey]int64, int, error) {
	start := c.clock()
	states := make([]teamFetchState, len(c.teams))
	for i, team := range c.teams {
		states[i].team = team
	}
	if len(states) == 1 {
		states[0].pipelines, states[0].listErr = c.fetchTeamPipelines(ctx, states[0].team)
	} else {
		teamIdxs := make([]int, len(states))
		for i := range states {
			teamIdxs[i] = i
		}
		listErrs := poolx.RunBounded(ctx, fetchIndexWorkers, teamIdxs, func(workerCtx context.Context, ti int) error {
			pipelines, err := c.fetchTeamPipelines(workerCtx, states[ti].team)
			if err != nil {
				return err
			}
			states[ti].pipelines = pipelines
			return nil
		})
		for ti, err := range listErrs {
			states[ti].listErr = err
		}
	}

	// Lazily index the previous snapshot per (team, pipeline, varsQuery)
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
				k := pipelineKey{
					team:      c.resourceTeam(r),
					name:      r.Pipeline,
					varsQuery: r.InstanceVarsQuery,
				}
				prevByPipeline[k] = append(prevByPipeline[k], r)
			}
		})
		return prevByPipeline
	}

	var allJobs []configFetchJob
	for ti := range states {
		st := &states[ti]
		if st.listErr != nil {
			continue
		}
		n := len(st.pipelines)
		st.results = make([][]Resource, n)
		st.varsQuery = make([]string, n)
		st.keys = make([]pipelineKey, n)
		st.nextUpdated = make([]int64, n)
		st.lost = make([]string, n)
		st.failed = make([]bool, n)
		st.succeeded = make([]bool, n)
		st.toFetch = make([]int, 0, n)
		for pi, p := range st.pipelines {
			// When not forced and the ATC reports a positive last_updated
			// matching our cached snapshot for this (team, name, instance_vars)
			// that strictly predates the previous fetch's 1-second
			// granularity window, reuse its parsed resources without
			// re-GETting /config.
			if !forced && p.LastUpdated > 0 && !prevFetchedAt.IsZero() &&
				p.LastUpdated < prevFetchedAt.Unix()-1 && len(prevUpdated) > 0 {
				vq := instanceVarsQuery(p.InstanceVars)
				k := pipelineKey{team: st.team, name: p.Name, varsQuery: vq}
				if prevTS, ok := prevUpdated[k]; ok && prevTS == p.LastUpdated {
					st.varsQuery[pi] = vq
					st.keys[pi] = k
					st.results[pi] = getPrevByPipeline()[k]
					st.nextUpdated[pi] = p.LastUpdated
					continue
				}
				st.varsQuery[pi] = vq
				st.keys[pi] = k
			}
			st.toFetch = append(st.toFetch, pi)
			allJobs = append(allJobs, configFetchJob{teamIdx: ti, pipeIdx: pi})
		}
	}

	// Single shared bounded worker pool across all healthy teams so
	// concurrent /config GETs stay bounded by fetchIndexWorkers even
	// when indexing multiple teams.
	if len(allJobs) > 0 {
		errs := poolx.RunBounded(ctx, fetchIndexWorkers, allJobs, func(workerCtx context.Context, job configFetchJob) error {
			st := &states[job.teamIdx]
			pi := job.pipeIdx
			p := st.pipelines[pi]
			if st.keys[pi].name == "" {
				st.varsQuery[pi] = instanceVarsQuery(p.InstanceVars)
				st.keys[pi] = pipelineKey{team: st.team, name: p.Name, varsQuery: st.varsQuery[pi]}
			}
			res, err := c.fetchPipelineConfig(workerCtx, st.team, p.Name, st.varsQuery[pi])
			if err != nil {
				return err
			}
			st.succeeded[pi] = true
			st.nextUpdated[pi] = p.LastUpdated
			st.results[pi] = res
			return nil
		})
		for pos, job := range allJobs {
			err := errs[pos]
			if err == nil {
				continue
			}
			var se *statusError
			if errors.As(err, &se) && se.status == http.StatusNotFound {
				// The pipeline was deleted between the pipeline
				// listing and this fetch — it has no resources.
				continue
			}
			st := &states[job.teamIdx]
			pi := job.pipeIdx
			p := st.pipelines[pi]
			if st.keys[pi].name == "" {
				st.varsQuery[pi] = instanceVarsQuery(p.InstanceVars)
				st.keys[pi] = pipelineKey{team: st.team, name: p.Name, varsQuery: st.varsQuery[pi]}
			}
			carryKey := st.keys[pi]
			carried := getPrevByPipeline()[carryKey]
			st.results[pi] = append(st.results[pi], carried...)
			st.failed[pi] = true
			prevTS, hadPrior := prevUpdated[carryKey]
			if hadPrior {
				st.nextUpdated[pi] = prevTS
			}
			if len(carried) == 0 && !hadPrior {
				st.lost[pi] = p.Name
			}
			logger().Warn("pipeline resource listing failed — keeping last-known resources",
				"concourse_url", c.safeBaseURL(), "team", st.team,
				"pipeline", p.Name, "error", err)
		}
	}

	// Evaluate per-team health independently so a failing team (e.g. a
	// team not created yet or returning 403/404/5xx transiently) never
	// blocks healthy teams from refreshing; fail the entire sync only
	// when ALL configured teams fail.
	teamErrs := make([]error, len(states))
	failedTeams := 0
	for ti := range states {
		if err := evaluateTeamFetch(&states[ti]); err != nil {
			teamErrs[ti] = err
			failedTeams++
		}
	}
	if failedTeams == len(states) {
		if len(states) == 1 {
			return nil, nil, 0, teamErrs[0]
		}
		wrapped := make([]error, 0, len(states))
		for ti, err := range teamErrs {
			wrapped = append(wrapped, fmt.Errorf("team %s: %w", states[ti].team, err))
		}
		return nil, nil, 0, fmt.Errorf("all %d teams failed index fetch: %w",
			len(states), errors.Join(wrapped...))
	}

	var prevByTeam map[string][]Resource
	if failedTeams > 0 && len(prev) > 0 {
		prevByTeam = make(map[string][]Resource)
		for _, r := range prev {
			t := c.resourceTeam(r)
			prevByTeam[t] = append(prevByTeam[t], r)
		}
	}

	total := 0
	totalPipelines := 0
	for ti := range states {
		st := &states[ti]
		if teamErrs[ti] != nil {
			total += len(prevByTeam[st.team])
			continue
		}
		totalPipelines += len(st.pipelines)
		for _, rs := range st.results {
			total += len(rs)
		}
	}

	// Pre-size and keep non-nil: a healthy empty index must still
	// count as "fetched" for the TTL check and the stale fallback.
	index := make([]Resource, 0, total)
	var updatedMap map[pipelineKey]int64
	for ti := range states {
		st := &states[ti]
		if teamErrs[ti] != nil {
			carried := prevByTeam[st.team]
			index = append(index, carried...)
			for k, ts := range prevUpdated {
				if ts > 0 && (k.team == st.team || (k.team == "" && st.team == c.Team())) {
					if updatedMap == nil {
						updatedMap = make(map[pipelineKey]int64)
					}
					updatedMap[pipelineKey{team: st.team, name: k.name, varsQuery: k.varsQuery}] = ts
				}
			}
			logger().Warn("team resource index fetch failed — keeping last-known resources",
				"concourse_url", c.safeBaseURL(), "team", st.team,
				"carried_resources", len(carried), "error", teamErrs[ti])
			continue
		}
		for _, rs := range st.results {
			index = append(index, rs...)
		}
		for pi, ts := range st.nextUpdated {
			if ts > 0 {
				if updatedMap == nil {
					updatedMap = make(map[pipelineKey]int64, totalPipelines)
				}
				updatedMap[st.keys[pi]] = ts
			}
		}
	}

	logger().Info("resource index refreshed",
		"concourse_url", c.safeBaseURL(), "teams", c.teams,
		"teams_failed", failedTeams,
		"pipelines", totalPipelines, "pipelines_fetched", len(allJobs),
		"resources", len(index),
		"duration", c.clock().Sub(start).Round(time.Millisecond))
	return index, updatedMap, failedTeams, nil
}

// evaluateTeamFetch validates one team's fetch outcome: a team fails if
// its /pipelines listing failed, if any pipeline failed with no prior
// data to carry over, or if all of its toFetch /config listings failed.
func evaluateTeamFetch(st *teamFetchState) error {
	if st.listErr != nil {
		return st.listErr
	}
	var missing []string
	for _, name := range st.lost {
		if name != "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf(
			"resource listings failed with no prior data: %s",
			strings.Join(missing, ","))
	}
	if len(st.toFetch) > 0 {
		anyFailed := false
		anySucceeded := false
		for _, pi := range st.toFetch {
			if st.failed[pi] {
				anyFailed = true
			}
			if st.succeeded[pi] {
				anySucceeded = true
			}
		}
		if anyFailed && !anySucceeded {
			return fmt.Errorf(
				"all %d fetched pipeline resource listings failed", len(st.toFetch))
		}
	}
	return nil
}

// fetchPipelineConfig fetches and normalizes one pipeline's repo-backed
// resources. Worker panics are recovered here so they turn into per-pipeline
// listing errors without crashing the process or retiring the worker.
func (c *Client) fetchPipelineConfig(ctx context.Context, team, pipeline, varsQ string) (res []Resource, err error) {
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
	if err := c.getJSON(ctx, c.teamAPIPath(team, path), &cfg); err != nil {
		return nil, err
	}
	for _, r := range cfg.Config.Resources {
		repo := NormalizeRepo(sourceRepo(r.Source))
		if repo == "" {
			continue
		}
		res = append(res, Resource{
			Team:              team,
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
