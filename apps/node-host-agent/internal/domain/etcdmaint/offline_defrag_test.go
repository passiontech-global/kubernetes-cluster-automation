// offline_defrag_test.go — realistic bbolt fixture tests verifying C1's native
// offline compaction shrinks bloated BoltDB freelists while preserving all
// etcd cluster/member metadata, permissions, and sibling Raft WAL/snap files.
package etcdmaint

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.etcd.io/bbolt"
)

func TestCompactBBoltFileShrinksBloatedDBAndPreservesClusterMetadata(t *testing.T) {
	dataDir := t.TempDir()
	snapDir := filepath.Join(dataDir, "member", "snap")
	walDir := filepath.Join(dataDir, "member", "wal")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(walDir, 0o700); err != nil {
		t.Fatal(err)
	}
	walSentinel := filepath.Join(walDir, "0000000000000000-0000000000000000.wal")
	walPayload := []byte("raft-wal-cluster-id-and-peer-https://10.0.0.10:2380")
	if err := os.WriteFile(walSentinel, walPayload, 0o600); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(snapDir, "db")
	db, err := bbolt.Open(dbPath, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}

	const peerMetaJSON = `{"id":"8e9e05c52164694d","name":"ctl-01","peerURLs":["https://10.0.0.10:2380"],"clientURLs":["https://10.0.0.10:2379"]}`
	const clusterMetaJSON = `{"clusterID":"cdf818194e3a8c32"}`

	// Seed realistic etcd buckets: cluster, members, meta, key.
	if err := db.Update(func(tx *bbolt.Tx) error {
		clusterB, err := tx.CreateBucket([]byte("cluster"))
		if err != nil {
			return err
		}
		if err := clusterB.Put([]byte("cluster"), []byte(clusterMetaJSON)); err != nil {
			return err
		}
		membersB, err := tx.CreateBucket([]byte("members"))
		if err != nil {
			return err
		}
		if err := membersB.Put([]byte("8e9e05c52164694d"), []byte(peerMetaJSON)); err != nil {
			return err
		}
		keyB, err := tx.CreateBucket([]byte("key"))
		if err != nil {
			return err
		}
		val := bytes.Repeat([]byte("V"), 2048)
		for i := range 400 {
			if err := keyB.Put([]byte(fmt.Sprintf("ev-%04d", i)), val); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Delete most keys in separate batches to create dead freelist pages.
	if err := db.Update(func(tx *bbolt.Tx) error {
		keyB := tx.Bucket([]byte("key"))
		for i := range 380 {
			if err := keyB.Delete([]byte(fmt.Sprintf("ev-%04d", i))); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	beforeInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}

	if err := compactBBoltFile(context.Background(), dbPath); err != nil {
		t.Fatalf("compactBBoltFile: %v", err)
	}

	afterInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if afterInfo.Size() >= beforeInfo.Size() {
		t.Fatalf("expected compacted db size < before (%d >= %d)", afterInfo.Size(), beforeInfo.Size())
	}
	if afterInfo.Mode().Perm() != 0o600 {
		t.Fatalf("db perm = %o, want 0600", afterInfo.Mode().Perm())
	}

	// Verify no staging files leaked in snapDir and WAL remained untouched.
	ents, err := os.ReadDir(snapDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name() != "db" {
		t.Fatalf("unexpected files in snap dir after compact: %v", ents)
	}
	gotWAL, err := os.ReadFile(walSentinel)
	if err != nil || !bytes.Equal(gotWAL, walPayload) {
		t.Fatalf("WAL modified by offline compact: got=%q err=%v", gotWAL, err)
	}

	// Verify cluster ID, peerURLs, and surviving MVCC keys survived intact.
	reopened, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	if err := reopened.View(func(tx *bbolt.Tx) error {
		if got := string(tx.Bucket([]byte("cluster")).Get([]byte("cluster"))); got != clusterMetaJSON {
			return fmt.Errorf("cluster metadata changed: got %q want %q", got, clusterMetaJSON)
		}
		if got := string(tx.Bucket([]byte("members")).Get([]byte("8e9e05c52164694d"))); got != peerMetaJSON {
			return fmt.Errorf("member peerURLs changed: got %q want %q", got, peerMetaJSON)
		}
		keyB := tx.Bucket([]byte("key"))
		for i := 380; i < 400; i++ {
			v := keyB.Get([]byte(fmt.Sprintf("ev-%04d", i)))
			if len(v) != 2048 {
				return fmt.Errorf("surviving key ev-%04d len=%d want 2048", i, len(v))
			}
		}
		if keyB.Get([]byte("ev-0001")) != nil {
			return errors.New("deleted key resurrected")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCompactBBoltFileErrorsCleanly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := compactBBoltFile(ctx, filepath.Join(t.TempDir(), "db")); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ctx err = %v, want context.Canceled", err)
	}
	if err := compactBBoltFile(context.Background(), filepath.Join(t.TempDir(), "missing")); err == nil || !strings.Contains(err.Error(), "stat etcd db") {
		t.Fatalf("missing db err = %v, want stat error", err)
	}
	if err := compactBBoltFile(context.Background(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("dir db err = %v, want regular-file error", err)
	}
}

func TestCompactBBoltFilePreservesOwnershipViaChownSeam(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "db")
	db, err := bbolt.Open(dbPath, 0o640, &bbolt.Options{PageSize: 4096})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucket([]byte("cluster"))
		if err != nil {
			return err
		}
		return b.Put([]byte("k"), []byte("v"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	orig := chownPathFn
	defer func() { chownPathFn = orig }()
	var called int
	var gotUID, gotGID int
	chownPathFn = func(_ string, uid, gid int) error {
		called++
		gotUID = uid
		gotGID = gid
		return nil
	}

	if err := compactBBoltFile(context.Background(), dbPath); err != nil {
		t.Fatalf("compactBBoltFile: %v", err)
	}
	if called != 1 {
		t.Fatalf("chown called %d times, want 1", called)
	}
	if gotUID < 0 || gotGID < 0 {
		t.Fatalf("unexpected negative uid/gid: %d:%d", gotUID, gotGID)
	}
}
