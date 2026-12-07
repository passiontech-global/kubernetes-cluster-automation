// prune_gobuild_parse.go — pure classification, index/JSON metadata parsing,
// and directory-walk collection for Go build caches ("go-build" / "go-build-*").
// Split out of prune_gobuild.go.
package concoursecache

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
)

// goBuildIndexLen is the exact record size of a Go build-cache index
// ("-a") entry — cmd/go/internal/cache writes
// "v1 <64-hex actionID> <64-hex outputID> <20-wide size> <20-wide mtime>\n"
// (entrySize = 175). Anything else is a miss to the go command too.
const goBuildIndexLen = 175

// gocacheMaxAcBytes bounds gocacheprog L1 ac/<hex> JSON metadata reads
// (matches max_ac_bytes in ci-tool's gocacheprog_get_pool.zig).
const gocacheMaxAcBytes = 64 * 1024

const (
	goBuildKindPlain uint8 = iota
	goBuildKindIndex       // standard go-build *-a
	goBuildKindData        // standard go-build *-d
	goBuildKindAC          // gocacheprog L1 ac/<hex> or ac/<xx>/<hex>
	goBuildKindCAS         // gocacheprog L1 cas/<hex> or cas/<xx>/<hex>
)

// goBuildBatchDirLimit caps cached O_NOFOLLOW directory FDs per batch to
// stay well below Linux default RLIMIT_NOFILE (1024) even across many
// go-build* directories.
const goBuildBatchDirLimit = 64

type gocacheAcEntry struct {
	path    string
	cf      cacheFile
	inGrace bool
}

type goBuildDirState struct {
	bucket         string
	root           *os.Root
	sz             uint64
	graceBytes     int64
	protectedBytes int64
	hasExpiredData bool
	dataFiles      []cacheFile
	indexFiles     []string
	acFiles        []gocacheAcEntry
	casFiles       []cacheFile
	casPresent     map[string]struct{}
	ageDeleted     int
	ageFailed      int
	ageFreed       int64
	ageErr         error
}

type goBuildCandidate struct {
	dirIdx int
	cf     cacheFile
}

func isValidLowerHex(s string) bool {
	if len(s) < 2 || len(s) > 128 || len(s)%2 != 0 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func classifyGoBuildRel(rel, name string) uint8 {
	if strings.HasPrefix(rel, "ac/") {
		if isGocacheShardedOrFlat("ac", rel, name) {
			return goBuildKindAC
		}
		return goBuildKindPlain
	}
	if strings.HasPrefix(rel, "cas/") {
		if isGocacheShardedOrFlat("cas", rel, name) {
			return goBuildKindCAS
		}
		return goBuildKindPlain
	}
	if strings.HasSuffix(name, "-a") {
		return goBuildKindIndex
	}
	if strings.HasSuffix(name, "-d") {
		return goBuildKindData
	}
	return goBuildKindPlain
}

func isGocacheShardedOrFlat(prefix, rel, base string) bool {
	if !isValidLowerHex(base) {
		return false
	}
	rest, ok := strings.CutPrefix(rel, prefix+"/")
	if !ok {
		return false
	}
	// Flat: <prefix>/<hex>
	if rest == base {
		return true
	}
	// 2-hex sharded: <prefix>/<xx>/<hex>
	shard, tail, hasSlash := strings.Cut(rest, "/")
	return hasSlash && tail == base && len(shard) == 2 && shard == base[:2]
}

// goBuildReferencedOutputBatch parses a "-a" index record opened with
// O_RDONLY|O_NOFOLLOW|O_NONBLOCK + Fstat S_IFREG check via batch,
// and returns the root-relative "-d" output path it references.
// Callers must distinguish err != nil (EMFILE/EACCES/EIO — fail closed) from
// ok == false (malformed/short index record).
func goBuildReferencedOutputBatch(batch *dirFDBatch, indexRel string) (string, bool, error) {
	var dpath string
	var ok bool
	err := batch.openNoFollowFile(indexRel, func(fd int, st *unix.Stat_t) error {
		var perr error
		dpath, ok, perr = parseGoBuildIndexFD(fd, st)
		return perr
	})
	if err != nil {
		return "", false, err
	}
	return dpath, ok, nil
}

func readBoundedFD(fd int, maxBytes int) ([]byte, bool, error) {
	buf := make([]byte, 0, min(maxBytes, 512))
	var tmp [4096]byte
	for len(buf) <= maxBytes {
		r, rerr := unix.Read(fd, tmp[:])
		if r > 0 {
			buf = append(buf, tmp[:r]...)
			if len(buf) > maxBytes {
				return nil, false, nil
			}
			continue
		}
		if errors.Is(rerr, unix.EINTR) {
			continue
		}
		if rerr != nil {
			return nil, false, rerr
		}
		break
	}
	return buf, true, nil
}

func parseGoBuildIndexFD(fd int, st *unix.Stat_t) (string, bool, error) {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", false, nil
	}
	defer hostexec.DropPageCacheFD(fd)
	var buf [goBuildIndexLen + 1]byte
	n := 0
	for n < len(buf) {
		r, rerr := unix.Read(fd, buf[n:])
		if r > 0 {
			n += r
			continue
		}
		if errors.Is(rerr, unix.EINTR) {
			continue
		}
		if rerr != nil {
			return "", false, rerr
		}
		break
	}
	if n != goBuildIndexLen {
		return "", false, nil
	}
	rec := buf[:goBuildIndexLen]
	if rec[0] != 'v' || rec[1] != '1' || rec[2] != ' ' ||
		rec[67] != ' ' || rec[132] != ' ' || rec[153] != ' ' ||
		rec[174] != '\n' {
		return "", false, nil
	}
	oid := rec[68:132]
	for _, c := range oid {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", false, nil
		}
	}
	return path.Join(string(oid[0:2]), string(oid)+"-d"), true, nil
}

func gocacheAcCasIDBatch(batch *dirFDBatch, acRel string) (string, bool, error) {
	var casHex string
	var ok bool
	err := batch.openNoFollowFile(acRel, func(fd int, st *unix.Stat_t) error {
		var perr error
		casHex, ok, perr = parseGocacheAcCasIDFD(fd, st)
		return perr
	})
	if err != nil {
		return "", false, err
	}
	return casHex, ok, nil
}

func parseGocacheAcCasIDFD(fd int, st *unix.Stat_t) (string, bool, error) {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", false, nil
	}
	defer hostexec.DropPageCacheFD(fd)
	raw, ok, err := readBoundedFD(fd, gocacheMaxAcBytes)
	if err != nil {
		return "", false, err
	}
	if !ok || len(raw) == 0 {
		return "", false, nil
	}
	var meta struct {
		OutputID string `json:"output_id"`
		CasID    string `json:"cas_id"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return "", false, nil
	}
	id := meta.CasID
	if id == "" {
		id = meta.OutputID
	}
	if !isValidLowerHex(id) {
		return "", false, nil
	}
	return id, true, nil
}

func (p *Pruner) walkGoBuildDir(ctx context.Context, dirRoot *os.Root, bucket string, cfg Config, now time.Time, globalCandidates *[]goBuildCandidate, dirIdx int, log *slog.Logger) (*goBuildDirState, bool) {
	batch := newDirFDBatch(dirRoot, goBuildBatchDirLimit)
	defer batch.close()
	ds := &goBuildDirState{
		bucket: bucket,
		root:   dirRoot,
	}

	graceAge := cfg.GoBuildGraceAge
	if graceAge <= 0 {
		graceAge = ccGoBuildGraceAge
	}
	var visited int
	_ = fs.WalkDir(dirRoot.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		heartbeatTick(ctx, &visited)
		if err != nil {
			log.Debug("go-build prune: unreadable entry skipped",
				"path", rel, "error", err)
			return nil
		}
		info, err := d.Info()
		if err != nil {
			log.Debug("go-build prune: unreadable entry skipped",
				"path", rel, "error", err)
			return nil
		}
		blocks := entryBlocks(info)
		if !d.IsDir() && d.Type().IsRegular() {
			kind := classifyGoBuildRel(rel, d.Name())
			if now.Sub(info.ModTime()) < graceAge {
				switch kind {
				case goBuildKindIndex:
					ds.indexFiles = append(ds.indexFiles, rel)
				case goBuildKindAC:
					ds.acFiles = append(ds.acFiles, gocacheAcEntry{path: rel, inGrace: true})
				case goBuildKindCAS:
					if ds.casPresent == nil {
						ds.casPresent = make(map[string]struct{})
					}
					ds.casPresent[d.Name()] = struct{}{}
				}
				ds.graceBytes += int64(blocks)
				ds.sz += blocks
				return nil
			}

			cf := cacheFile{path: rel, size: int64(blocks), modTime: info.ModTime()}
			switch kind {
			case goBuildKindIndex:
				if now.Sub(info.ModTime()) > cfg.GoBuildMaxAge {
					if rerr := batch.unlink(rel, 0); rerr == nil {
						ds.ageDeleted++
						ds.ageFreed += int64(blocks)
						return nil
					} else {
						ds.ageFailed++
						ds.ageErr = rerr
					}
				}
				ds.indexFiles = append(ds.indexFiles, rel)
				*globalCandidates = append(*globalCandidates, goBuildCandidate{dirIdx: dirIdx, cf: cf})
			case goBuildKindData:
				if now.Sub(info.ModTime()) > cfg.GoBuildMaxAge {
					ds.hasExpiredData = true
				}
				ds.dataFiles = append(ds.dataFiles, cf)
			case goBuildKindAC:
				if now.Sub(info.ModTime()) > cfg.GoBuildMaxAge {
					if rerr := batch.unlink(rel, 0); rerr == nil {
						ds.ageDeleted++
						ds.ageFreed += int64(blocks)
						return nil
					} else {
						ds.ageFailed++
						ds.ageErr = rerr
					}
				}
				ds.acFiles = append(ds.acFiles, gocacheAcEntry{path: rel, cf: cf, inGrace: false})
			case goBuildKindCAS:
				if ds.casPresent == nil {
					ds.casPresent = make(map[string]struct{})
				}
				ds.casPresent[d.Name()] = struct{}{}
				if now.Sub(info.ModTime()) > cfg.GoBuildMaxAge {
					ds.hasExpiredData = true
				}
				ds.casFiles = append(ds.casFiles, cf)
			default:
				if now.Sub(info.ModTime()) > cfg.GoBuildMaxAge {
					if rerr := batch.unlink(rel, 0); rerr == nil {
						ds.ageDeleted++
						ds.ageFreed += int64(blocks)
						return nil
					} else {
						ds.ageFailed++
						ds.ageErr = rerr
					}
				}
				*globalCandidates = append(*globalCandidates, goBuildCandidate{dirIdx: dirIdx, cf: cf})
			}
		}
		ds.sz += blocks
		return nil
	})

	if ctx.Err() != nil {
		return ds, false
	}
	return ds, true
}
