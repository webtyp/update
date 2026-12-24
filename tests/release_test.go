package tests

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"webtyp.com/update"
)

func fakeRelease(asset string, binary []byte, verifyErr error) update.ReleaseSource {
	sum := sha256.Sum256(binary)
	files := map[string][]byte{
		"https://github.com/acme/tool/releases/download/v1.4.0/" + asset:                       binary,
		"https://github.com/acme/tool/releases/download/v1.4.0/" + update.ChecksumsAsset:       []byte(hex.EncodeToString(sum[:]) + "  " + asset + "\n"),
		"https://github.com/acme/tool/releases/download/v1.4.0/" + update.ChecksumsBundleAsset: []byte("bundle"),
	}
	return update.ReleaseSource{
		URL: "https://github.com/acme/tool",
		Download: func(url string) ([]byte, error) {
			if b, ok := files[url]; ok {
				return b, nil
			}
			return nil, errors.New("404 " + url)
		},
		Verify: func(sums, bundle []byte, tag string) error { return verifyErr },
	}
}

func TestInstallRelease_VerifiedBinaryReplacesTheOldOne(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	backup, err := update.InstallRelease(fakeRelease("tool-linux-amd64", []byte("new"), nil), "tool-linux-amd64", "v1.4.0", exe)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "new" {
		t.Fatalf("binary = %q, want the new one", got)
	}
	if got, _ := os.ReadFile(backup); string(got) != "old" {
		t.Fatalf("backup = %q, want the old one", got)
	}
}

func TestInstallRelease_UnverifiedOrTamperedNeverTouchesTheBinary(t *testing.T) {
	for name, src := range map[string]update.ReleaseSource{
		"bad signature": fakeRelease("tool-linux-amd64", []byte("new"), errors.New("not signed by acme/tool")),
		"no verifier":   {URL: "https://github.com/acme/tool", Download: fakeRelease("tool-linux-amd64", []byte("new"), nil).Download},
	} {
		exe := filepath.Join(t.TempDir(), "tool")
		if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := update.InstallRelease(src, "tool-linux-amd64", "v1.4.0", exe); err == nil {
			t.Fatalf("%s: installed", name)
		}
		if got, _ := os.ReadFile(exe); string(got) != "old" {
			t.Fatalf("%s: binary = %q, want it untouched", name, got)
		}
	}
	// the checksums list another binary than the one served
	src := fakeRelease("tool-linux-amd64", []byte("new"), nil)
	download := src.Download
	src.Download = func(url string) ([]byte, error) {
		if url == "https://github.com/acme/tool/releases/download/v1.4.0/tool-linux-amd64" {
			return []byte("evil"), nil
		}
		return download(url)
	}
	exe := filepath.Join(t.TempDir(), "tool")
	os.WriteFile(exe, []byte("old"), 0o755)
	if _, err := update.InstallRelease(src, "tool-linux-amd64", "v1.4.0", exe); err == nil {
		t.Fatal("tampered binary installed")
	}
	if got, _ := os.ReadFile(exe); string(got) != "old" {
		t.Fatalf("tampered: binary = %q, want it untouched", got)
	}
}
