package tests

import (
	"errors"
	"os"
	"testing"

	"webtyp.com/update/keyless"
)

// The fixtures are a real release: webtyp/app v0.8.73's checksums.txt and the bundle its release workflow
// (webtyp/core, release.yml) produced keyless, plus Sigstore's public-good trusted_root.json at that date.
var (
	releaseSigner = keyless.Workflow{Repo: "webtyp/core", File: "release.yml"}
	releaseTag    = "v0.8.73"
)

func fixtures(t *testing.T) (root, sums, bundle []byte) {
	t.Helper()
	read := func(name string) []byte {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return read("trusted_root.json"), read("checksums.txt"), read("checksums.txt.sigstore.json")
}

func TestKeyless_AcceptsTheWorkflowSignatureForItsTag(t *testing.T) {
	root, sums, bundle := fixtures(t)
	if err := keyless.VerifyWithRoot(root, sums, bundle, releaseSigner, releaseTag); err != nil {
		t.Fatalf("a real release signature must verify: %v", err)
	}
}

// A signed older release served under a newer tag is a downgrade: refused.
func TestKeyless_RefusesAnotherTag(t *testing.T) {
	root, sums, bundle := fixtures(t)
	if err := keyless.VerifyWithRoot(root, sums, bundle, releaseSigner, "v0.8.74"); !errors.Is(err, keyless.ErrSignature) {
		t.Fatalf("want ErrSignature for another tag, got %v", err)
	}
}

// Another repository's or another workflow's signature is not the publisher's.
func TestKeyless_RefusesAnotherWorkflow(t *testing.T) {
	root, sums, bundle := fixtures(t)
	for _, w := range []keyless.Workflow{{Repo: "acme/core", File: "release.yml"}, {Repo: "webtyp/core", File: "other.yml"}} {
		if err := keyless.VerifyWithRoot(root, sums, bundle, w, releaseTag); !errors.Is(err, keyless.ErrSignature) {
			t.Errorf("want ErrSignature for %+v, got %v", w, err)
		}
	}
}

// Audit A5: replacing checksums.txt (to match a replaced binary) breaks the signature.
func TestKeyless_RefusesTamperedChecksums(t *testing.T) {
	root, sums, bundle := fixtures(t)
	tampered := append([]byte("0000000000000000000000000000000000000000000000000000000000000000  webtyp-linux-amd64\n"), sums...)
	if err := keyless.VerifyWithRoot(root, tampered, bundle, releaseSigner, releaseTag); !errors.Is(err, keyless.ErrSignature) {
		t.Fatalf("want ErrSignature for tampered checksums, got %v", err)
	}
}

func TestKeyless_MalformedInputs(t *testing.T) {
	root, sums, bundle := fixtures(t)
	if err := keyless.VerifyWithRoot(root, sums, []byte("{}"), releaseSigner, releaseTag); !errors.Is(err, keyless.ErrBundle) {
		t.Errorf("want ErrBundle, got %v", err)
	}
	if err := keyless.VerifyWithRoot([]byte("{}"), sums, bundle, releaseSigner, releaseTag); !errors.Is(err, keyless.ErrRoot) {
		t.Errorf("want ErrRoot, got %v", err)
	}
}

func TestKeyless_Identity(t *testing.T) {
	want := "https://github.com/webtyp/core/.github/workflows/release.yml@refs/tags/v0.8.73"
	if got := releaseSigner.Identity(releaseTag); got != want {
		t.Errorf("Identity = %q, want %q", got, want)
	}
}
