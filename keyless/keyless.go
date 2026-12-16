// Package keyless verifies a keyless Sigstore signature: a bundle produced by a GitHub Actions workflow
// (cosign sign-blob --bundle) over an exact byte slice, issued to that workflow at that tag. No publisher key
// exists to steal or rotate; trust comes from Sigstore's embedded public-good trusted root and transparency logs.
//
// It lives apart from webtyp.com/update so that importing update does not compile the X.509/Sigstore verifier.
package keyless

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"

	"webtyp.com/update"
)

const digestAlgorithmSHA256 = "SHA2_256"

// Errors returned by Verify and VerifyWithRoot; compare with errors.Is.
var (
	ErrBundle    = errors.New("keyless: the Sigstore bundle is malformed")
	ErrRoot      = errors.New("keyless: the Sigstore trusted root cannot be loaded")
	ErrSignature = errors.New("keyless: the bundle does not sign these bytes for this workflow and tag")
)

// Verify checks that bundleJSON signs data and was issued to w running for tag, against Sigstore's embedded
// public-good trusted root. Binding the tag refuses an older signed release served under a newer name.
// Example: err := keyless.Verify(sums, bundleJSON, update.ReleaseOf("acme/core"), "v1.2.0")
func Verify(data, bundleJSON []byte, w update.Workflow, tag string) error {
	return VerifyWithRoot(embeddedTrustedRoot, data, bundleJSON, w, tag)
}

// VerifyWithRoot is Verify against a given trusted_root.json instead of the embedded one (an offline check, a test).
// Example: err := keyless.VerifyWithRoot(rootJSON, sums, bundleJSON, w, "v1.2.0")
func VerifyWithRoot(trustedRootJSON, data, bundleJSON []byte, w update.Workflow, tag string) error {
	tr, err := parseTrustedRoot(trustedRootJSON)
	if err != nil {
		return err
	}
	b, certDER, digestBytes, sigBytes, err := parseBundle(bundleJSON)
	if err != nil {
		return err
	}

	if b.MessageSignature.MessageDigest.Algorithm != digestAlgorithmSHA256 {
		return fmt.Errorf("%w: unsupported digest algorithm %q", ErrSignature, b.MessageSignature.MessageDigest.Algorithm)
	}
	dataHash := sha256.Sum256(data)
	if !bytes.Equal(dataHash[:], digestBytes) {
		return fmt.Errorf("%w: artifact digest mismatch", ErrSignature)
	}

	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("%w: invalid leaf certificate: %v", ErrBundle, err)
	}

	if err := verifySignature(leaf.PublicKey, data, sigBytes); err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}

	obsTime, err := verifyTlogEntry(b.VerificationMaterial.TlogEntries[0], tr, dataHash, sigBytes, certDER)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}

	issuer, err := verifyCertificate(leaf, tr, obsTime, w, tag)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}

	if err := verifyEmbeddedSCT(leaf, issuer, tr); err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}

	return nil
}
