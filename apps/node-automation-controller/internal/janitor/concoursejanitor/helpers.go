// helpers.go — the janitor's small helpers: the ATC credential read
// and baseline-annotation patch plus the bash-style ${VAR:-?}
// formatting fallbacks (split out of concourse_janitor.go — see its
// header for the module contract).
package concoursejanitor

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/concourseauth"
)

// atcCredentials reads the break-glass local user from the configured
// ATC credentials Secret (default concourse/concourse-web key
// local-users): first line is "user:password" (or comma-separated list),
// parsed via shared concourseauth.ParseLocalUsers so colon-containing
// passwords and multi-entry lines behave identically across Concourse
// clients.
func (j *concourseWorkdirJanitor) atcCredentials(ctx context.Context) (string, string, error) {
	cctx, cancel := context.WithTimeout(ctx, j.cfg.reqTimeout)
	defer cancel()
	ns := j.secretNamespace()
	name := j.secretName()
	sec, err := j.cs.CoreV1().Secrets(ns).Get(cctx, name, metav1.GetOptions{})
	if err != nil {
		return "", "", err
	}
	line, _, _ := strings.Cut(string(sec.Data[cjSecretKey]), "\n")
	// Trim a possible CRLF — a stray \r inside the password would 401
	// every login.
	line = strings.TrimRight(line, "\r\n")
	user, pass, _, err := concourseauth.ParseLocalUsers(line)
	if err != nil {
		return "", "", fmt.Errorf("secret %s/%s key %s has no \"user:password\" first line: %w",
			ns, name, cjSecretKey, err)
	}
	return user, pass, nil
}

// atcWorkerMatchesPod reports whether an ATC worker name belongs to podName,
// supporting both exact names (concourse-worker-0) and UID-suffixed names
// (concourse-worker-0-<uid>). Requiring the trailing "-" prevents
// concourse-worker-1 from matching concourse-worker-10 or its UID suffix.
func atcWorkerMatchesPod(workerName, podName string) bool {
	return workerName == podName || strings.HasPrefix(workerName, podName+"-")
}

// matchATCWorkerRef selects the ATC worker record belonging to podName:
// exact match first, otherwise UID-suffixed matches sorted by name
// (preferring "running" if multiple incarnations overlap).
func matchATCWorkerRef(workers []workerRef, podName string) (workerRef, bool) {
	var prefixMatches []workerRef
	for _, w := range workers {
		if w.Name == podName {
			return w, true
		}
		if strings.HasPrefix(w.Name, podName+"-") {
			prefixMatches = append(prefixMatches, w)
		}
	}
	if len(prefixMatches) == 0 {
		return workerRef{}, false
	}
	slices.SortFunc(prefixMatches, func(a, b workerRef) int {
		return cmp.Compare(a.Name, b.Name)
	})
	for _, w := range prefixMatches {
		if w.State == "running" {
			return w, true
		}
	}
	return prefixMatches[0], true
}

// hasRunningATCWorker reports whether podName has a registered ATC worker
// (exact or UID-suffixed) currently in state "running". Unregistered or
// empty-state booting workers return false.
func hasRunningATCWorker(atcStates map[string]string, podName string) bool {
	for wName, st := range atcStates {
		if atcWorkerMatchesPod(wName, podName) && st == "running" {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Small formatting helpers (bash's ${VAR:-?} fallback).
// ---------------------------------------------------------------------------

func strOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// intOr prints the number or "?" — used for both GiB and % fields
// (bash's ${VAR:-?} fallback).
func intOr(v int64, ok bool) string {
	if !ok {
		return "?"
	}
	return strconv.FormatInt(v, 10)
}
