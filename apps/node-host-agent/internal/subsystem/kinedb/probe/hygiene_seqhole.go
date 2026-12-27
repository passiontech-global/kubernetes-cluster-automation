// hygiene_seqhole.go — W17-P0-3: Kine HA PostgreSQL TTL-reaper sequence-hole
// burn & transaction rollback rate telemetry (k3s-io/kine#754).
//
// In HA k0s/kine clusters sharing one PostgreSQL Kine database, competing TTL
// reapers hit unique-constraint rollbacks on kine_name_prev_revision_uindex.
// Because PostgreSQL nextval() is non-transactional, every rolled-back conflict
// burns a kine_id_seq ID and leaves an integer hole that can stall Kine's
// sqllog.poll() watch stream.
//
// Consumes the already-batched pg_stat_database (xact_commit, xact_rollback),
// pg_stat_user_tables (n_tup_ins), and pg_sequences (last_value, max_value)
// rows from probeBatch with zero extra round trips, persists delta watermarks
// and the consecutive burn streak under GuardStateDir, and flags
// KineSequenceHoleBurnStorm once burn ratio > 2.0 (delta(last_value) >
// 2 * delta(n_tup_ins)) AND delta(last_value) >= 1000 for >= 3 cycles.
package probe

import (
	"context"
	"fmt"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdeps"
)

const (
	seqHoleNoiseFloor     int64 = 1000 // ignore quiet clusters below 1000 seq IDs/cycle
	seqHoleBurnMultiplier int64 = 2    // delta(last_value) > 2 * delta(n_tup_ins) => >50% burned IDs
	seqHoleStormStreak    int64 = 3    // consecutive cycles before flagging KineSequenceHoleBurnStorm

	xactCommitFile         = "last-xact-commit"
	xactRollbackFile       = "last-xact-rollback"
	seqHoleLastValFile     = "last-seq-last-value"
	seqHoleTupInsFile      = "last-seq-tup-ins"
	seqHoleStreakFile      = "consecutive-seq-hole-burn"
	seqHoleStormState      = "kine-sequence-hole-burn-storm"
	seqHoleEventReason     = "KineSequenceHoleBurnStorm"
	seqHoleEventBudgetFile = "last-kine-seqhole-storm-event"
	seqHoleEventCooldown   = 5 * time.Minute
	seqHoleEventTimeout    = 10 * time.Second
)

func (p *Probe) hygieneSeqHoleWithBatch(ctx context.Context, pg, user, pass string,
	h *hygieneResult, batch *probeBatch, backendEnv int64, note func(string)) {
	var xactLine, tupinsLine, seqcliffLine string
	switch {
	case batch != nil && batch.err == nil && (batch.xactSeen || batch.tupinsSeen || batch.hasTags):
		xactLine = batch.xactLine
		tupinsLine = batch.tupinsLine
		seqcliffLine = batch.seqcliffLine
	case batch == nil || batch.canFallback(ctx, backendEnv):
		tblQ := kdeps.SQLQuote(p.d.Cfg.Table)
		seqNameExpr := kdeps.SeqNameExpr(p.d.Cfg.Table)
		sql := "SELECT COALESCE(MAX(xact_commit),0), COALESCE(MAX(xact_rollback),0) " +
			"FROM pg_stat_database WHERE datname = current_database(); " +
			"SELECT COALESCE(MAX(n_tup_ins),0) FROM pg_stat_user_tables " +
			"WHERE schemaname = current_schema() AND relname=" + tblQ + "; " +
			"SELECT COALESCE(MAX(last_value),0), COALESCE(MAX(max_value),0), " +
			"COALESCE(MAX(data_type::text),'') FROM pg_sequences " +
			"WHERE schemaname = current_schema() AND sequencename = " + seqNameExpr + ";"
		out, err := p.d.PsqlQuery(ctx, pg, user, pass, kdeps.AppNameProbe, sql)
		if err != nil {
			note(fmt.Sprintf("seq-hole-fail: %v", err))
			return
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if len(lines) > 0 {
			xactLine = lines[0]
		}
		if len(lines) > 1 {
			tupinsLine = lines[1]
		}
		if len(lines) > 2 {
			seqcliffLine = lines[2]
		}
	default:
		note(fmt.Sprintf("seq-hole-fail: %v", batch.err))
		return
	}

	p.evalXactRollback(xactLine, h, note)
	p.evalSeqHoleBurn(ctx, seqcliffLine, tupinsLine, h, note)
}

func (p *Probe) evalXactRollback(xactLine string, h *hygieneResult, note func(string)) {
	xactLine = strings.TrimSpace(xactLine)
	if xactLine == "" {
		return
	}
	commit, rollback, err := kdeps.ParsePair(xactLine)
	if err != nil {
		note(fmt.Sprintf("xact-stats-unparsed: %v", err))
		return
	}
	dir := p.d.Cfg.GuardStateDir
	prevCommit, cErr := kdeps.ReadIntFile(filepath.Join(dir, xactCommitFile))
	prevRollback, rErr := kdeps.ReadIntFile(filepath.Join(dir, xactRollbackFile))

	rate := 0.0
	if cErr == nil && rErr == nil {
		dCommit := commit - prevCommit
		dRollback := rollback - prevRollback
		if dCommit >= 0 && dRollback >= 0 {
			if total := dCommit + dRollback; total > 0 {
				rate = math.Min(1, math.Max(0, float64(dRollback)/float64(total)))
			}
		}
	}
	if !p.d.Cfg.ReadOnly {
		kdeps.WriteIntFile(filepath.Join(dir, xactCommitFile), commit)
		kdeps.WriteIntFile(filepath.Join(dir, xactRollbackFile), rollback)
	}
	h.xactRollbackRate = rate
	h.xactSeen = true
	p.d.M.XactRollbackRate.Set(rate)
}

func (p *Probe) evalSeqHoleBurn(ctx context.Context, seqcliffLine, tupinsLine string, h *hygieneResult, note func(string)) {
	seqcliffLine = strings.TrimSpace(seqcliffLine)
	tupinsLine = strings.TrimSpace(tupinsLine)
	if seqcliffLine == "" || tupinsLine == "" {
		return
	}
	parts := strings.Split(seqcliffLine, "|")
	if len(parts) < 2 {
		return
	}
	lastVal, lerr := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	maxVal, merr := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	if lerr != nil || merr != nil || maxVal <= 0 || lastVal < 0 {
		// Sequence missing or unowned (0|0|'') — degrade cleanly without fabricating.
		return
	}
	tupIns, ierr := strconv.ParseInt(tupinsLine, 10, 64)
	if ierr != nil {
		note(fmt.Sprintf("seq-hole-tupins-unparsed: %v", ierr))
		return
	}
	if tupIns < 0 {
		return
	}

	dir := p.d.Cfg.GuardStateDir
	prevLast, plErr := kdeps.ReadIntFile(filepath.Join(dir, seqHoleLastValFile))
	prevIns, piErr := kdeps.ReadIntFile(filepath.Join(dir, seqHoleTupInsFile))

	ratio := 0.0
	burning := false
	resetOrFirst := plErr != nil || piErr != nil
	var dLast, dIns int64
	if !resetOrFirst {
		dLast = lastVal - prevLast
		dIns = tupIns - prevIns
		if dLast < 0 || dIns < 0 {
			resetOrFirst = true
		} else if dLast >= seqHoleNoiseFloor {
			ratio = float64(dLast) / float64(max(dIns, 1))
			burning = dLast > seqHoleBurnMultiplier*dIns
		}
	}

	if !p.d.Cfg.ReadOnly {
		kdeps.WriteIntFile(filepath.Join(dir, seqHoleLastValFile), lastVal)
		kdeps.WriteIntFile(filepath.Join(dir, seqHoleTupInsFile), tupIns)
		streakPath := filepath.Join(dir, seqHoleStreakFile)
		if resetOrFirst || !burning {
			kdeps.WriteIntFile(streakPath, 0)
			if p.d.State.Exists(seqHoleStormState) {
				p.d.State.Exit(seqHoleStormState, nil)
				logger().Info("kinedb: kine sequence-hole burn storm cleared",
					"table", p.d.Cfg.Table, "burn_ratio", ratio)
			}
		} else {
			prevStreak, _ := kdeps.ReadIntFile(streakPath)
			if prevStreak < 0 {
				prevStreak = 0
			}
			streak := prevStreak + 1
			kdeps.WriteIntFile(streakPath, streak)
			h.seqHoleStreak = streak
			if streak >= seqHoleStormStreak {
				h.seqHoleStorm = true
				summary := fmt.Sprintf(
					"%s: burn_ratio=%.2f delta_last_value=%d delta_n_tup_ins=%d streak=%d rollback_rate=%.3f",
					seqHoleEventReason, ratio, dLast, dIns, streak, h.xactRollbackRate)
				note(summary)
				p.d.State.Enter(seqHoleStormState, fmt.Sprintf(
					"burn_ratio=%.2f streak=%d dLast=%d dIns=%d", ratio, streak, dLast, dIns))
				logger().Warn("kinedb: KineSequenceHoleBurnStorm detected — HA TTL-reaper sequence burn",
					"table", p.d.Cfg.Table,
					"burn_ratio", ratio,
					"delta_last_value", dLast,
					"delta_n_tup_ins", dIns,
					"streak", streak,
					"xact_rollback_rate", h.xactRollbackRate)
				p.emitSeqHoleStormEvent(ctx, summary)
				if p.d.Cfg.Escalate != nil {
					p.d.Cfg.Escalate.ReportLatch(
						"kinedb",
						seqHoleEventReason,
						p.d.Cfg.NodeName,
						summary,
						"Inspect HA k0scontroller/kine TTL-reaper contention (k3s-io/kine#754) and apiserver watch-cache wedge status; bounce wedged k0scontroller 1-at-a-time if watch poll is stalled.",
					)
				}
			}
		}
	}

	h.seqHoleBurnRatio = ratio
	h.seqHoleSeen = true
	p.d.M.SeqHoleBurnRatio.Set(ratio)
}

func (p *Probe) kubeClient() kubernetes.Interface {
	if p.d.Cfg.Client != nil {
		return p.d.Cfg.Client
	}
	if p.d.Cfg.KubeClientFn == nil {
		return nil
	}
	cs, err := p.d.Cfg.KubeClientFn()
	if err != nil || cs == nil {
		return nil
	}
	p.d.Cfg.Client = cs
	return cs
}

func (p *Probe) emitSeqHoleStormEvent(ctx context.Context, summary string) {
	cs := p.kubeClient()
	if cs == nil {
		return
	}
	if !p.d.State.RateTrySpend(seqHoleEventBudgetFile, seqHoleEventCooldown) {
		return
	}
	ns := strings.TrimSpace(p.d.Cfg.EventNamespace)
	if ns == "" {
		ns = "default"
	}
	nodeName := strings.TrimSpace(p.d.Cfg.NodeName)
	if nodeName == "" {
		nodeName = "kinedb"
	}
	now := p.d.Cfg.Clock.Now()
	ectx, cancel := context.WithTimeout(ctx, seqHoleEventTimeout)
	defer cancel()
	ev := &eventsv1.Event{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s.kine-seqhole.%x", sanitizeK8sEventToken(nodeName), now.UnixNano()),
			Namespace: ns,
		},
		EventTime:           metav1.NewMicroTime(now),
		ReportingController: "node-host-agent",
		ReportingInstance:   nodeName,
		Action:              seqHoleEventReason,
		Reason:              seqHoleEventReason,
		Type:                corev1.EventTypeWarning,
		Note:                summary,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Node",
			Name:       nodeName,
		},
	}
	if _, err := cs.EventsV1().Events(ns).Create(ectx, ev, metav1.CreateOptions{}); err != nil {
		logger().Warn("kinedb: failed to emit KineSequenceHoleBurnStorm k8s event",
			"namespace", ns, "error", err)
	}
}

func sanitizeK8sEventToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	b.Grow(len(s))
	prevDash := false
	for i := range len(s) {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			b.WriteByte(ch)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "kinedb"
	}
	return res
}
