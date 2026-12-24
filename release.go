package update

import (
	"errors"
	"fmt"
	"os"
)

// ErrNoVerifier: a ReleaseSource without Verify would install whatever the release holds.
var ErrNoVerifier = errors.New("update: ReleaseSource.Verify is required; a release is never installed unverified")

// ReleaseSource is where a binary's releases come from and how they are trusted: URL is the repository
// (https://github.com/<owner>/<repo>), Download fetches a URL, Verify checks that bundle (ChecksumsBundleAsset) signs
// sums (ChecksumsAsset) for tag — keyless.Verify with the repository's ReleaseOf, which this package cannot import.
// Example: update.ReleaseSource{URL: "https://github.com/acme/tool", Download: update.DefaultDownload,
// Verify: func(s, b []byte, tag string) error { return keyless.Verify(s, b, update.ReleaseOf("acme/tool"), tag) }}
type ReleaseSource struct {
	URL      string
	Download func(url string) ([]byte, error)
	Verify   func(sums, bundle []byte, tag string) error
}

// InstallRelease downloads asset of release tag from src with its checksums and their signature bundle, verifies the
// signature and then the asset, and atomically installs it over exePath (Swap). It returns the backup Swap made ("" if
// exePath did not exist) so the caller can Rollback if the new binary does not work, and removes nothing itself.
// Example: backup, err := update.InstallRelease(src, update.AssetName("tool", t), "v1.4.0", "/usr/local/bin/tool")
func InstallRelease(src ReleaseSource, asset, tag, exePath string) (string, error) {
	if src.Verify == nil {
		return "", ErrNoVerifier
	}
	base := fmt.Sprintf("%s/releases/download/%s", src.URL, tag)
	data, err := src.Download(base + "/" + asset)
	if err != nil {
		return "", fmt.Errorf("download failed: %w", err)
	}
	sums, err := src.Download(base + "/" + ChecksumsAsset)
	if err != nil {
		return "", fmt.Errorf("checksums download failed: %w", err)
	}
	bundle, err := src.Download(base + "/" + ChecksumsBundleAsset)
	if err != nil {
		return "", fmt.Errorf("signature download failed: %w", err)
	}
	if err := src.Verify(sums, bundle, tag); err != nil {
		return "", err
	}
	if err := VerifyChecksum(asset, data, sums); err != nil {
		return "", err
	}
	tmp := exePath + ".new"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return "", err
	}
	_ = os.Remove(exePath + ".old") // a stale backup (Windows cannot rename onto an existing file)
	backup, err := Swap(exePath, tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return backup, nil
}
