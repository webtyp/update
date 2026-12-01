package update

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// Moved from webtyp/installer (app_binary_test.go: TestVerifyChecksum_RejectsMismatch).
func TestVerifyChecksum(t *testing.T) {
	data := []byte("binary-bytes")
	sums := "deadbeef  webtyp-linux-amd64\n" // intentional mismatch
	if err := VerifyChecksum("webtyp-linux-amd64", data, []byte(sums)); err == nil {
		t.Fatal("expected error on checksum mismatch")
	}

	// Correct checksum
	sum := sha256.Sum256(data)
	correctSums := fmt.Sprintf("%s  webtyp-linux-amd64\n", hex.EncodeToString(sum[:]))
	if err := VerifyChecksum("webtyp-linux-amd64", data, []byte(correctSums)); err != nil {
		t.Errorf("expected success on correct checksum, got: %v", err)
	}
}

func TestAssetName(t *testing.T) {
	if got := AssetName("webtyp", Target{"linux", "amd64"}); got != "webtyp-linux-amd64" {
		t.Errorf("got %q", got)
	}
	if got := AssetName("webtyp", Target{"windows", "amd64"}); got != "webtyp-windows-amd64.exe" {
		t.Errorf("got %q", got)
	}
}

func TestCosignVerify(t *testing.T) {
	got := ReleaseOf("acme/core").CosignVerify("cosign", "b.json", "sums", "$TAG")
	want := `cosign verify-blob --bundle b.json --certificate-identity "https://github.com/acme/core/.github/workflows/release.yml@refs/tags/$TAG" --certificate-oidc-issuer https://token.actions.githubusercontent.com sums`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestPinnedImage(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	if got, err := PinnedImage([]byte("ghcr.io/acme/tool@"+d+"\n"), "ghcr.io/acme/tool"); err != nil || got != "ghcr.io/acme/tool@"+d {
		t.Errorf("got %q %v", got, err)
	}
	for _, bad := range []string{"ghcr.io/acme/tool:latest", "ghcr.io/evil/tool@" + d, "ghcr.io/acme/tool@sha256:short", ""} {
		if _, err := PinnedImage([]byte(bad), "ghcr.io/acme/tool"); err != ErrImagePin {
			t.Errorf("%q: want ErrImagePin, got %v", bad, err)
		}
	}
}
