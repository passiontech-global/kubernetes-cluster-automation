// retention.go — Cloudflare R2 backup retention pruning: keeps the
// newest minCount valid backups AND everything younger than retentionDays.
package kinebackup

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/s3v4"
)

// PruneConfig controls R2 retention pruning.
type PruneConfig struct {
	Prefix            string
	Cluster           string
	RetentionDays     int
	RetentionMinCount int
	UploadedKey       string
	UploadedSize      int64
	Now               time.Time
}

// PruneResult summarizes a retention prune pass.
type PruneResult struct {
	PruneOK       int
	RetainedCount *int
	PrunedCount   int
	DeletedKeys   []string
	Error         string
}

type validBackupObj struct {
	key    string
	size   int64
	lmUnix int64
	lmRaw  string
}

// PruneR2Backups enforces retention on R2 backups matching
// `<prefix>kine-<cluster>-YYYYMMDDTHHMMSSZ.dump(.age)?`.
// Writer credentials are used first for ListObjectsV2, falling back to reader
// credentials on HTTP 403.
func PruneR2Backups(
	ctx context.Context,
	writer *s3v4.Client,
	reader *s3v4.Client,
	cfg PruneConfig,
) PruneResult {
	if cfg.RetentionDays <= 0 {
		return PruneResult{PruneOK: 1}
	}
	minCount := max(0, cfg.RetentionMinCount)
	nowUnix := cfg.Now.Unix()
	if cfg.Now.IsZero() {
		nowUnix = time.Now().UTC().Unix()
	}

	rawObjects, err := writer.ListObjectsV2(ctx, cfg.Prefix, 1000)
	if err != nil {
		var httpErr *s3v4.HTTPError
		if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusForbidden &&
			reader != nil && (reader.AccessKey != writer.AccessKey || reader.SecretKey != writer.SecretKey) {
			rawObjects, err = reader.ListObjectsV2(ctx, cfg.Prefix, 1000)
		}
		if err != nil {
			return PruneResult{PruneOK: 0, Error: err.Error()}
		}
	}

	pat := fmt.Sprintf(`^%skine-%s-\d{8}T\d{6}Z\.dump(?:\.age)?$`,
		regexp.QuoteMeta(cfg.Prefix), regexp.QuoteMeta(cfg.Cluster))
	keyRE, err := regexp.Compile(pat)
	if err != nil {
		return PruneResult{PruneOK: 0, Error: err.Error()}
	}

	var valid []validBackupObj
	hasUploaded := false
	for _, obj := range rawObjects {
		if obj.Key == "" || strings.HasSuffix(obj.Key, "/") || obj.LastModifiedRaw == "" || obj.LastModifiedUnix <= 0 {
			continue
		}
		if obj.Size <= 0 || !keyRE.MatchString(obj.Key) {
			continue
		}
		if obj.Key == cfg.UploadedKey {
			hasUploaded = true
		}
		valid = append(valid, validBackupObj{
			key:    obj.Key,
			size:   obj.Size,
			lmUnix: obj.LastModifiedUnix,
			lmRaw:  obj.LastModifiedRaw,
		})
	}

	if cfg.UploadedKey != "" && !hasUploaded {
		sz := cfg.UploadedSize
		if sz < 1 {
			sz = 1
		}
		valid = append(valid, validBackupObj{
			key:    cfg.UploadedKey,
			size:   sz,
			lmUnix: nowUnix,
		})
	}

	sort.Slice(valid, func(i, j int) bool {
		if valid[i].lmUnix != valid[j].lmUnix {
			return valid[i].lmUnix > valid[j].lmUnix
		}
		return valid[i].key > valid[j].key
	})

	cutoffS := int64(cfg.RetentionDays) * 86400
	var toDelete []validBackupObj
	for idx, obj := range valid {
		if idx < minCount {
			continue
		}
		ageS := nowUnix - obj.lmUnix
		if ageS > cutoffS && obj.key != cfg.UploadedKey {
			toDelete = append(toDelete, obj)
		}
	}

	if len(toDelete) > 0 {
		remaining := len(valid) - len(toDelete)
		if remaining < minCount {
			return PruneResult{
				PruneOK: 0,
				Error:   fmt.Sprintf("retention safety assertion failed: remaining=%d < min_count=%d", remaining, minCount),
			}
		}
	}

	prunedCount := 0
	goneCount := 0
	var deletedKeys []string
	var errs []string
	for _, obj := range toDelete {
		status, body, derr := writer.DeleteObject(ctx, obj.key)
		switch {
		case derr != nil:
			errs = append(errs, fmt.Sprintf("DELETE %s error: %v", obj.key, derr))
		case status == http.StatusOK || status == http.StatusNoContent:
			prunedCount++
			goneCount++
			deletedKeys = append(deletedKeys, obj.key)
		case status == http.StatusNotFound:
			goneCount++
		default:
			errs = append(errs, fmt.Sprintf("DELETE %s HTTP %d: %s", obj.key, status, body))
		}
	}

	if len(errs) > 0 {
		msg := strings.Join(errs[:min(3, len(errs))], "; ")
		if len(errs) > 3 {
			msg = fmt.Sprintf("%s (+%d more)", msg, len(errs)-3)
		}
		return PruneResult{
			PruneOK:     0,
			PrunedCount: prunedCount,
			DeletedKeys: deletedKeys,
			Error:       msg,
		}
	}

	retained := max(0, len(valid)-goneCount)
	return PruneResult{
		PruneOK:       1,
		RetainedCount: &retained,
		PrunedCount:   prunedCount,
		DeletedKeys:   deletedKeys,
	}
}
