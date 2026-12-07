// reboot_nonce.go — persisted at-most-once reboot request nonce ledger
// inside WatchdogStateDir (non-state-* file so janitor never reaps it).
package hoststate

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	rebootNonceFile         = "reboot-exec-nonces"
	maxRecordedRebootNonces = 64
)

// HasRebootNonce reports whether nonce has already been claimed/executed on
// this host (consulting both in-RAM mirror and WatchdogStateDir/reboot-exec-nonces).
func (s *Store) HasRebootNonce(nonce string) bool {
	nonce = strings.TrimSpace(nonce)
	if s == nil || s.shared == nil || nonce == "" {
		return false
	}
	s.shared.mu.Lock()
	defer s.shared.mu.Unlock()
	if s.shared.rebootNonces[nonce] {
		return true
	}
	if s.Dir == "" {
		return false
	}
	lines, err := readRebootNoncesLocked(filepath.Join(s.Dir, rebootNonceFile))
	if err != nil {
		return false
	}
	return slices.Contains(lines, nonce)
}

// ClaimRebootNonce atomically checks and records nonce before reboot execution
// so each nonce executes at most once across restarts. Returns (true, nil) if
// newly claimed, (false, nil) if already executed, or (false, err) on invalid
// input or unexpected persistence failure.
func (s *Store) ClaimRebootNonce(nonce string) (bool, error) {
	nonce = strings.TrimSpace(nonce)
	if nonce == "" || strings.ContainsAny(nonce, "\r\n") {
		return false, errors.New("hoststate: invalid reboot nonce")
	}
	if s == nil || s.shared == nil {
		return false, errors.New("hoststate: nil store")
	}

	s.shared.mu.Lock()
	defer s.shared.mu.Unlock()

	if s.shared.rebootNonces[nonce] {
		return false, nil
	}

	var existing []string
	if s.Dir != "" {
		path := filepath.Join(s.Dir, rebootNonceFile)
		var err error
		existing, err = readRebootNoncesLocked(path)
		if err != nil && !os.IsNotExist(err) {
			return false, err
		}
		if slices.Contains(existing, nonce) {
			if s.shared.rebootNonces == nil {
				s.shared.rebootNonces = map[string]bool{}
			}
			s.shared.rebootNonces[nonce] = true
			return false, nil
		}
	}

	if s.shared.rebootNonces == nil {
		s.shared.rebootNonces = map[string]bool{}
	}
	s.shared.rebootNonces[nonce] = true

	if s.Dir == "" {
		return true, nil
	}

	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EROFS) {
			s.log().Warn("reboot nonce state dir create failed — RAM fallback armed",
				"dir", s.Dir, "error", err)
			return true, nil
		}
		delete(s.shared.rebootNonces, nonce)
		return false, err
	}

	updated := append(existing, nonce)
	if len(updated) > maxRecordedRebootNonces {
		updated = updated[len(updated)-maxRecordedRebootNonces:]
	}
	path := filepath.Join(s.Dir, rebootNonceFile)
	if err := fsx.WriteFileAtomic(path, strings.Join(updated, "\n")+"\n"); err != nil {
		if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EROFS) {
			s.log().Warn("reboot nonce file write failed — RAM fallback armed",
				"path", path, "error", err)
			return true, nil
		}
		delete(s.shared.rebootNonces, nonce)
		return false, err
	}
	return true, nil
}

func readRebootNoncesLocked(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out, nil
}
