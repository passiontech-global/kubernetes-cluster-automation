// age.go — real X25519 age encryption via filippo.io/age for Kine backups
// (replacing the ctypes OpenSSL libcrypto wrapper in kine-r2-backup/scripts.yaml).
package kinebackup

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
)

// ParseRecipients parses one or more space/comma-separated age1... X25519 public keys.
func ParseRecipients(raw string) ([]age.Recipient, error) {
	cleaned := strings.ReplaceAll(raw, ",", " ")
	fields := strings.Fields(cleaned)
	var out []age.Recipient
	for _, f := range fields {
		//nolint:staticcheck // KINE_R2_AGE_PUBLIC_KEY uses age1... X25519 recipients
		r, err := age.ParseX25519Recipient(f)
		if err != nil {
			return nil, fmt.Errorf("invalid age recipient %q: %w", f, err)
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, errors.New("no valid age public keys provided")
	}
	return out, nil
}

// EncryptFile encrypts srcPath to dstPath using filippo.io/age X25519 recipients.
func EncryptFile(srcPath, dstPath string, rawRecipients string) error {
	recipients, err := ParseRecipients(rawRecipients)
	if err != nil {
		return err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	tmpPath := dstPath + ".tmp"
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	cleanup := func() {
		_ = dst.Close()
		_ = os.Remove(tmpPath)
	}

	w, err := age.Encrypt(dst, recipients...)
	if err != nil {
		cleanup()
		return fmt.Errorf("age init: %w", err)
	}
	if _, err := io.Copy(w, src); err != nil {
		cleanup()
		return fmt.Errorf("age write: %w", err)
	}
	if err := w.Close(); err != nil {
		cleanup()
		return fmt.Errorf("age finish: %w", err)
	}
	if err := dst.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
