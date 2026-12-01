// Package keyless verifies a keyless Sigstore signature: a bundle produced by a GitHub Actions workflow
// (cosign sign-blob --bundle) over an exact byte slice, issued to that workflow at that tag. No publisher key
// exists to steal or rotate; trust comes from Sigstore's public root and the public transparency log.
//
// It lives apart from webtyp.com/update so that importing update does not compile the Sigstore client.
package keyless

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"webtyp.com/update"
)

// Errors returned by Verify; compare with errors.Is.
var (
	ErrBundle    = errors.New("keyless: the Sigstore bundle is malformed")
	ErrRoot      = errors.New("keyless: the Sigstore trusted root cannot be loaded")
	ErrSignature = errors.New("keyless: the bundle does not sign these bytes for this workflow and tag")
)

// Verify checks that bundleJSON signs data and was issued to w running for tag, against Sigstore's public-good
// trusted root (fetched through TUF and cached under ~/.sigstore). Binding the tag refuses an older signed release
// served under a newer name.
// Example: err := keyless.Verify(sums, bundleJSON, update.ReleaseOf("acme/core"), "v1.2.0")
func Verify(data, bundleJSON []byte, w update.Workflow, tag string) error {
	tr, err := root.FetchTrustedRoot()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRoot, err)
	}
	return verifyWith(tr, data, bundleJSON, w, tag)
}

// VerifyWithRoot is Verify against a given trusted_root.json instead of the live one (an offline check, a test).
// Example: err := keyless.VerifyWithRoot(rootJSON, sums, bundleJSON, w, "v1.2.0")
func VerifyWithRoot(trustedRootJSON, data, bundleJSON []byte, w update.Workflow, tag string) error {
	tr, err := root.NewTrustedRootFromJSON(trustedRootJSON)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRoot, err)
	}
	return verifyWith(tr, data, bundleJSON, w, tag)
}

func verifyWith(tr root.TrustedMaterial, data, bundleJSON []byte, w update.Workflow, tag string) error {
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return fmt.Errorf("%w: %v", ErrBundle, err)
	}
	v, err := verify.NewVerifier(tr,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1),
	)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRoot, err)
	}
	id, err := verify.NewShortCertificateIdentity(update.GitHubActionsIssuer, "", w.Identity(tag), "")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	if _, err := v.Verify(&b, verify.NewPolicy(verify.WithArtifact(bytes.NewReader(data)), verify.WithCertificateIdentity(id))); err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	return nil
}
