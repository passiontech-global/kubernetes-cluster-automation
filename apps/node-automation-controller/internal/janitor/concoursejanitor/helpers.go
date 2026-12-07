// helpers.go — the janitor's small helpers: the ATC credential read
// and baseline-annotation patch plus the bash-style ${VAR:-?}
// formatting fallbacks (split out of concourse_janitor.go — see its
// header for the module contract).
package concoursejanitor

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/concourseauth"
)

// atcCredentials reads the break-glass local user from the
// concourse-web/local-users Secret (ES-managed): first line is
// "user:password" (or comma-separated list), parsed via shared
// concourseauth.ParseLocalUsers so colon-containing passwords and
// multi-entry lines behave identically across Concourse clients.
func (j *concourseWorkdirJanitor) atcCredentials(ctx context.Context) (string, string, error) {
	cctx, cancel := context.WithTimeout(ctx, j.cfg.reqTimeout)
	defer cancel()
	sec, err := j.cs.CoreV1().Secrets(cjNamespace).Get(cctx, cjSecretName, metav1.GetOptions{})
	if err != nil {
		return "", "", err
	}
	line, _, _ := strings.Cut(string(sec.Data[cjSecretKey]), "\n")
	// Trim a possible CRLF — a stray \r inside the password would 401
	// every login and silently degrade the whole module to
	// delete-only mode.
	line = strings.TrimRight(line, "\r\n")
	user, pass, _, err := concourseauth.ParseLocalUsers(line)
	if err != nil {
		return "", "", fmt.Errorf("secret %s key %s has no \"user:password\" first line: %w",
			cjSecretName, cjSecretKey, err)
	}
	return user, pass, nil
}

// annotateBaseline merge-patches baseline-nodefs-gib=<nodefsGiB> onto
// the pod (kubectl annotate --overwrite). The annotation is what the
// next run subtracts from nodefs to get the work-dir usage.
func (j *concourseWorkdirJanitor) annotateBaseline(ctx context.Context, pod *corev1.Pod, nodefsGiB int64) (bool, error) {
	cctx, cancel := context.WithTimeout(ctx, j.cfg.reqTimeout)
	defer cancel()
	patch, err := kube.MergePatchAnnos(map[string]any{
		cjBaselineAnno: strconv.FormatInt(nodefsGiB, 10),
	})
	if err != nil {
		return false, err
	}
	return heal.PatchObject(cctx, heal.MutationOpts{
		CS:     j.cs,
		Obj:    pod,
		Action: "annotate-concourse-baseline",
	}, func(c context.Context) error {
		_, perr := j.cs.CoreV1().Pods(cjNamespace).Patch(c, pod.Name,
			types.MergePatchType, patch, metav1.PatchOptions{})
		return perr
	})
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
