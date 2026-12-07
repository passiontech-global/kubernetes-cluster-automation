// budgets.go — epoch files and the rate-limit budgets (last-*):
// Epoch reads, atomic WriteEpochFile, and the RateOK/RateSpend/
// RateTrySpend lib.sh rate_ok/rate_spend parity layer. Latch
// lifecycle is store.go; the suspect-log budgets that reuse the
// same last-* convention are suspect.go.

package hoststate

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

// budgetFutureSkew is the future margin a last-* stamp may carry
// before rateOKInLocked treats it as corrupt and re-stamps it: NTP
// corrections of real skews dwarf 60s, and a stamp a few seconds
// ahead of Now (concurrent readers, coarse clocks) is benign noise.
const budgetFutureSkew = time.Minute

// --- epoch files ---

// Epoch reads an epoch file — absent/garbage → 0 (rate_ok parity:
// non-numeric content collapses to 0). The RAM fallback entry (a
// write that hit ENOSPC/EROFS) counts as max(disk, ram) so state
// written while the disk was full stays visible in-process.
func (s *Store) Epoch(path string) int64 {
	var v int64
	if data, err := os.ReadFile(path); err == nil {
		if n, perr := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64); perr == nil {
			v = n
		}
	}
	if s == nil || s.shared == nil {
		return v
	}
	s.shared.ramMu.RLock()
	ram := s.shared.ramEpochs[filepath.Clean(path)]
	s.shared.ramMu.RUnlock()
	if ram > v {
		v = ram
	}
	return v
}

// WriteEpochFile writes "<epoch>\n" via the hostutil atomic
// tmp+rename contract and reports whether the file landed. The
// leading dot keeps the tmp name out of hostmetrics' state-* scan.
func (s *Store) WriteEpochFile(path string, epoch int64) bool {
	return s.writeEpochFileWith(path, epoch, false)
}

// WriteEpochFileNoSync is WriteEpochFile minus the durability fsyncs
// (tmp+rename atomicity and ENOSPC/EROFS RAM fallback preserved).
// Reserved for ephemeral per-cycle stamps (last-rvc, last-prvc).
func (s *Store) WriteEpochFileNoSync(path string, epoch int64) bool {
	return s.writeEpochFileWith(path, epoch, true)
}

func (s *Store) writeEpochFileWith(path string, epoch int64, noSync bool) bool {
	if s == nil || s.shared == nil {
		return false
	}
	var err error
	if noSync {
		err = writeEpochFileNoSync(path, epoch)
	} else {
		err = writeEpochFile(path, epoch)
	}
	if err != nil {
		// ENOSPC/EROFS: the disk cannot take the write but the
		// state still has to work in-process — park the epoch in
		// the RAM fallback table so Epoch/Exists keep answering.
		// Process restart loses it (same as before), but the
		// running agent's latches/counters/budgets do not flap.
		if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EROFS) {
			key := filepath.Clean(path)
			s.shared.ramMu.Lock()
			if s.shared.ramEpochs == nil {
				s.shared.ramEpochs = map[string]int64{}
			}
			s.shared.ramEpochs[key] = epoch
			s.shared.ramMu.Unlock()
			s.log().Warn("state file write failed — RAM fallback armed",
				"path", path, "error", err)
			return true
		}
		s.log().Warn("state file write failed",
			"path", path, "error", err)
		return false
	}
	// Disk write landed — the RAM entry (if any) is stale and
	// must not shadow newer disk state via the max() read.
	key := filepath.Clean(path)
	s.shared.ramMu.Lock()
	delete(s.shared.ramEpochs, key)
	s.shared.ramMu.Unlock()
	return true
}

// writeEpochFile is the error-returning core — InitHeartbeatFiles
// propagates failures instead of warn-and-continue.
func writeEpochFile(path string, epoch int64) error {
	return fsx.WriteFileAtomic(path,
		strconv.FormatInt(epoch, 10)+"\n")
}

// writeEpochFileNoSync is writeEpochFile minus the durability
// fsyncs — same tmp+rename atomicity. Reserved for the per-cycle
// liveness stamps (last-run): the watchdog-stalled alert reads the
// VALUE, and a crash losing the newest stamp just reads as a few
// seconds staler — the next cycle rewrites it. Latch creation and
// rate budgets keep the durable writeEpochFile: a lost budget
// silently re-opens a cooldown, a lost latch clears a live fault.
func writeEpochFileNoSync(path string, epoch int64) error {
	return fsx.WriteFileAtomicNoSync(path,
		strconv.FormatInt(epoch, 10)+"\n")
}

// --- rate-limit budgets (last-*) ---

// RateOK reports whether the budget file <dir>/<name> is absent,
// unparseable, or older than interval — lib.sh rate_ok parity
// (garbage → 0 → ok). dir="" means s.Dir.
func (s *Store) RateOK(name string, interval time.Duration) bool {
	if s == nil || s.shared == nil {
		return true
	}
	return s.RateOKIn(s.Dir, name, interval)
}

// rateSpendKey is the lastSpent map key — dir+name under a NUL
// separator no path component can contain.
func rateSpendKey(dir, name string) string { return dir + "\x00" + name }

// RateOKIn is RateOK with an explicit dir — controllerhygiene's
// rateOK(dir, name, interval) parity for budgets outside Dir.
// A clock step-back (NTP correction, manual set) must not open the
// gate: a stamp from the future makes age negative, and "negative
// age >= interval" passes every interval — a silent budget bypass.
// Clamp to 0: a future stamp is simply not expired yet. This is the
// ONLY now-last comparison in the package, so RateTrySpend's check
// branch (and everything built on RateOK) inherits the clamp.
//
// The verdict is max(disk epoch, RAM lastSpent): a spend whose
// disk write failed (ENOSPC/EROFS) still counts — the RAM mirror
// is what stops the restart storm a dead state dir would otherwise
// cause. Runs under s.shared.mu so a racing RateSpendIn cannot
// slip a spend between the read and the caller's act.
func (s *Store) RateOKIn(dir, name string, interval time.Duration) bool {
	if s == nil || s.shared == nil {
		return true
	}
	s.shared.mu.Lock()
	defer s.shared.mu.Unlock()
	return s.rateOKInLocked(dir, name, interval)
}

// rateOKInLocked is RateOKIn's body — the caller HOLDS s.shared.mu.
func (s *Store) rateOKInLocked(dir, name string, interval time.Duration) bool {
	if dir == "" {
		dir = s.Dir
	}
	// Clean BOTH sides of the spend key: callers spell the same dir
	// differently across cycles ("x/" vs "x", "a/b/../b"), and the
	// RAM lastSpent key is dir+name verbatim — an uncleaned spelling
	// would miss the RAM mirror and re-open a just-spent budget
	// (filepath.Join alone cleans the FILE path, not the key).
	dir = filepath.Clean(dir)
	last := s.Epoch(filepath.Join(dir, name))
	if ram := s.shared.lastSpent[rateSpendKey(dir, name)]; ram > last {
		last = ram
	}
	now := s.Now().Unix()
	// A stamp more than a minute into the future is corrupt data, not
	// a pending cooldown. The clamp below only stops it from OPENING
	// the gate — it still KEEPS the gate shut for as long as the
	// skew: a VM that boots with the RTC holding local time writes
	// last-* stamps hours ahead, NTP steps the kernel back, and the
	// budget sits "not expired yet" until wall time crawls past the
	// stamp (cicd vmi2940967 2026-11-19: one boot-skewed writable-
	// layer spend starved its 15-minute scan for 2h+ while the
	// snapshot farm held ~1GB of slab). Heal instead: re-stamp now
	// (disk + RAM mirror, best-effort like rateSpendInLocked) and
	// read the budget as freshly spent — gate stays closed for one
	// interval, the file self-corrects, no multi-hour starvation.
	// The clamp below remains for the sub-minute future noise.
	if last > now+int64(budgetFutureSkew.Seconds()) {
		now = s.Now().Unix()
		if s.shared.lastSpent == nil {
			s.shared.lastSpent = map[string]int64{}
		}
		s.shared.lastSpent[rateSpendKey(dir, name)] = now
		s.WriteEpochFile(filepath.Join(dir, name), now)
		last = now
	}
	age := now - last
	if age < 0 {
		age = 0
	}
	return age >= int64(interval.Seconds())
}

// RateSpend stamps the budget file with the current epoch —
// lib.sh rate_spend parity, atomically (a torn write parses as
// garbage in RateOK and silently bypasses the cooldown — hostconfig's
// note). The spend is recorded on the action ATTEMPT, so a failing
// remediation cannot spam retries every cycle.
func (s *Store) RateSpend(name string) {
	if s == nil || s.shared == nil {
		return
	}
	s.RateSpendIn(s.Dir, name)
}

// RateSpendIn is RateSpend with an explicit dir.
func (s *Store) RateSpendIn(dir, name string) {
	if s == nil || s.shared == nil {
		return
	}
	s.shared.mu.Lock()
	defer s.shared.mu.Unlock()
	s.rateSpendInLocked(dir, name)
}

// rateSpendInLocked is RateSpendIn's body — the caller HOLDS
// s.shared.mu. The RAM lastSpent stamp lands BEFORE the disk write:
// an ENOSPC/EROFS WriteEpochFile failure must still consume the
// budget, or RateOKIn keeps passing and the gated action storms.
// The dir is Cleaned to the same spelling rateOKInLocked keys with —
// a differently-spelled dir would write a mirror the checker never
// sees.
func (s *Store) rateSpendInLocked(dir, name string) {
	if dir == "" {
		dir = s.Dir
	}
	dir = filepath.Clean(dir)
	now := s.Now().Unix()
	if s.shared.lastSpent == nil {
		s.shared.lastSpent = map[string]int64{}
	}
	s.shared.lastSpent[rateSpendKey(dir, name)] = now
	s.WriteEpochFile(filepath.Join(dir, name), now)
}

// ClearBudget removes a rate-budget file AND its RAM lastSpent
// mirror — required wherever a budget file is deleted outside
// RateSpend: the mirror would otherwise keep the cooldown alive
// after the file is gone (RateOKIn verdicts on max(disk, ram)).
// Best-effort like ClearSuspect: an absent file is already clear.
func (s *Store) ClearBudget(name string) {
	if s == nil || s.shared == nil {
		return
	}
	s.shared.mu.Lock()
	s.clearBudgetLocked(name)
	s.shared.mu.Unlock()
}

func (s *Store) clearBudgetLocked(name string) {
	if err := os.Remove(filepath.Join(s.Dir, name)); err != nil &&
		!os.IsNotExist(err) {
		s.log().Debug("hoststate: failed to clear budget file",
			"name", name, "error", err)
	}
	delete(s.shared.lastSpent, rateSpendKey(filepath.Clean(s.Dir), name))
	s.shared.ramMu.Lock()
	delete(s.shared.ramEpochs, filepath.Join(s.Dir, name))
	s.shared.ramMu.Unlock()
}

func (s *Store) clearBudgetIfExpiredLocked(name string, cutoff int64) {
	cleanDir := filepath.Clean(s.Dir)
	epoch := s.Epoch(filepath.Join(s.Dir, name))
	if ram := s.shared.lastSpent[rateSpendKey(cleanDir, name)]; ram > epoch {
		epoch = ram
	}
	if epoch > cutoff {
		return
	}
	s.clearBudgetLocked(name)
}

// RateTrySpend is the atomic check+spend used for the budgets two
// goroutines compete on (feeder remediate vs Cycle — "last-restart"
// above all): without the mutex a feeder "ok" and a Cycle check "ok"
// could both pass in the same window and double-spend a restart. The
// spend lands BEFORE the caller acts — a failed action still
// consumed the budget (lib.sh rate_spend parity).
func (s *Store) RateTrySpend(name string, interval time.Duration) bool {
	if s == nil || s.shared == nil {
		return false
	}
	s.shared.mu.Lock()
	defer s.shared.mu.Unlock()
	if !s.rateOKInLocked(s.Dir, name, interval) {
		return false
	}
	s.rateSpendInLocked(s.Dir, name)
	return true
}

// ConfirmMarker implements the two-pass confirmation marker pattern
// (`<prefix>-seen-<id>`): on first sight it creates the marker file
// via RateSpend and returns (true, false); on subsequent cycles it
// returns (false, true) once minAge has elapsed, or (false, false)
// while still cooling down.
func (s *Store) ConfirmMarker(marker string, minAge time.Duration) (firstSeen, confirmed bool) {
	if s == nil || s.shared == nil {
		return false, false
	}
	// Epoch (not os.Stat) so a marker whose disk write hit
	// ENOSPC/EROFS still counts as seen — the RAM fallback table is
	// part of the same state contract, and os.Stat alone would
	// report first-seen again and double-spend the marker.
	if s.Epoch(filepath.Join(s.Dir, marker)) == 0 {
		s.RateSpend(marker)
		return true, false
	}
	return false, s.RateOK(marker, minAge)
}

func (s *Store) collectMarkerCandidates(prefix string) map[string]struct{} {
	cleanDir := filepath.Clean(s.Dir)
	candidates := map[string]struct{}{}
	if ents, err := os.ReadDir(s.Dir); err == nil {
		for _, ent := range ents {
			if ent.IsDir() {
				continue
			}
			name := ent.Name()
			if strings.HasPrefix(name, prefix) {
				candidates[name] = struct{}{}
			}
		}
	}
	spendPrefix := rateSpendKey(cleanDir, prefix)
	s.shared.mu.Lock()
	for k := range s.shared.lastSpent {
		if id, ok := strings.CutPrefix(k, spendPrefix); ok {
			candidates[prefix+id] = struct{}{}
		}
	}
	s.shared.mu.Unlock()

	s.shared.ramMu.RLock()
	for k := range s.shared.ramEpochs {
		if filepath.Dir(k) == cleanDir {
			base := filepath.Base(k)
			if base != "." && base != ".." && strings.HasPrefix(base, prefix) {
				candidates[base] = struct{}{}
			}
		}
	}
	s.shared.ramMu.RUnlock()
	return candidates
}

// PruneMarkers clears any `<prefix>*` marker files (and RAM-only
// lastSpent / ramEpochs entries) whose extracted id fails keep(id).
func (s *Store) PruneMarkers(prefix string, keep func(id string) bool) {
	if s == nil || s.shared == nil {
		return
	}
	for base := range s.collectMarkerCandidates(prefix) {
		id := strings.TrimPrefix(base, prefix)
		if keep != nil && keep(id) {
			continue
		}
		s.ClearBudget(base)
	}
}

// PruneExpiredBudgets removes `<prefix>*` budget files (and RAM
// lastSpent / ramEpochs entries) whose recorded spend timestamp is
// older than maxAge, bounding dynamic per-IP/per-target budgets.
// Re-verifies expiration under s.shared.mu before deleting so concurrent
// RateSpend/RateTrySpend calls are never wiped by a stale candidate scan.
func (s *Store) PruneExpiredBudgets(prefix string, maxAge time.Duration) {
	if s == nil || s.shared == nil || maxAge <= 0 {
		return
	}
	cutoff := s.Now().Unix() - int64(maxAge.Seconds())
	for base := range s.collectMarkerCandidates(prefix) {
		s.shared.mu.Lock()
		s.clearBudgetIfExpiredLocked(base, cutoff)
		s.shared.mu.Unlock()
	}
}
