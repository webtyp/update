package tests

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"webtyp.com/update"
	"webtyp.com/update/keyless"
)

// The fixtures are a real release: webtyp/app v0.8.73's checksums.txt and the bundle its release workflow
// (webtyp/core, release.yml) produced keyless, plus Sigstore's public-good trusted_root.json at that date.
var (
	releaseSigner = update.ReleaseOf("webtyp/core")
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
	for _, w := range []update.Workflow{{Repo: "acme/core", File: "release.yml"}, {Repo: "webtyp/core", File: "other.yml"}} {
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

func TestKeyless_VerifyUsesEmbeddedRoot(t *testing.T) {
	_, sums, bundle := fixtures(t)
	if err := keyless.Verify(sums, bundle, releaseSigner, releaseTag); err != nil {
		t.Fatalf("embedded trusted root must verify a real release: %v", err)
	}
}

func TestKeyless_RefusesTamperedSignature(t *testing.T) {
	root, sums, bundle := fixtures(t)
	var doc map[string]any
	if err := json.Unmarshal(bundle, &doc); err != nil {
		t.Fatal(err)
	}
	ms := doc["messageSignature"].(map[string]any)
	rawSig, err := base64.StdEncoding.DecodeString(ms["signature"].(string))
	if err != nil {
		t.Fatal(err)
	}
	rawSig[len(rawSig)-1] ^= 0xff
	ms["signature"] = base64.StdEncoding.EncodeToString(rawSig)
	tampered, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyless.VerifyWithRoot(root, sums, tampered, releaseSigner, releaseTag); !errors.Is(err, keyless.ErrSignature) {
		t.Fatalf("want ErrSignature for tampered signature, got %v", err)
	}
}

func TestKeyless_RefusesTamperedTlogProof(t *testing.T) {
	root, sums, bundle := fixtures(t)
	var doc map[string]any
	if err := json.Unmarshal(bundle, &doc); err != nil {
		t.Fatal(err)
	}
	vm := doc["verificationMaterial"].(map[string]any)
	entries := vm["tlogEntries"].([]any)
	entry := entries[0].(map[string]any)
	proof := entry["inclusionProof"].(map[string]any)
	hashes := proof["hashes"].([]any)
	h0, err := base64.StdEncoding.DecodeString(hashes[0].(string))
	if err != nil {
		t.Fatal(err)
	}
	h0[0] ^= 0xff
	hashes[0] = base64.StdEncoding.EncodeToString(h0)
	tampered, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyless.VerifyWithRoot(root, sums, tampered, releaseSigner, releaseTag); !errors.Is(err, keyless.ErrSignature) {
		t.Fatalf("want ErrSignature for tampered inclusion proof, got %v", err)
	}
}

func TestKeyless_RefusesEmptyTrustedRoot(t *testing.T) {
	_, sums, bundle := fixtures(t)
	empty := []byte(`{"tlogs":[],"certificateAuthorities":[],"ctlogs":[]}`)
	if err := keyless.VerifyWithRoot(empty, sums, bundle, releaseSigner, releaseTag); !errors.Is(err, keyless.ErrRoot) {
		t.Fatalf("want ErrRoot for empty trusted root, got %v", err)
	}
}
