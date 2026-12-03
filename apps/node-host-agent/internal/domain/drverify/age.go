// age.go — real X25519 age decryption via filippo.io/age for DR restore
// verification of encrypted R2 backups.
package drverify

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
)

const ageHeaderPrefix = "age-encryption.org/v1\n"

// VerifyAgeHeader checks that path starts with the canonical age v1 header line.
func VerifyAgeHeader(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, len(ageHeaderPrefix))
	n, err := io.ReadFull(f, buf)
	if err != nil || n != len(ageHeaderPrefix) || !bytes.Equal(buf, []byte(ageHeaderPrefix)) {
		return fmt.Errorf("invalid age header (expected %q)", strings.TrimSpace(ageHeaderPrefix))
	}
	return nil
}

// DecryptAgeFile decrypts srcPath using age identity key(s) from identityPath and writes dstPath.
func DecryptAgeFile(srcPath, dstPath, identityPath string) error {
	kf, err := os.Open(identityPath)
	if err != nil {
		return fmt.Errorf("open age identity %s: %w", identityPath, err)
	}
	defer func() { _ = kf.Close() }()

	ids, err := age.ParseIdentities(kf)
	if err != nil {
		return fmt.Errorf("parse age identity: %w", err)
	}
	if len(ids) == 0 {
		return fmt.Errorf("no age identities found in %s", identityPath)
	}

	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	dec, err := age.Decrypt(in, ids...)
	if err != nil {
		return fmt.Errorf("age decrypt: %w", err)
	}

	tmpPath := dstPath + ".tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	cleanup := func() {
		_ = out.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := io.Copy(out, dec); err != nil {
		cleanup()
		return fmt.Errorf("write decrypted dump: %w", err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
