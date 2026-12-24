# Tests Index (`webtyp/update`)

| Test | Rule |
|---|---|
| [TestVerifyChecksum](../checksum_test.go#L12) | Verifies SHA-256 entries in `checksums.txt` and rejects mismatched or missing assets |
| [TestAssetName](../checksum_test.go#L27) | Formats release asset names from command name and target OS/arch |
| [TestCosignVerify](../checksum_test.go#L36) | Builds the expected `cosign verify-blob` command for a workflow and tag |
| [TestPinnedImage](../checksum_test.go#L44) | Accepts only an `image.txt` reference pinned to the expected image and `sha256:` digest |
| [TestSwapAndRollback](../replace_test.go#L9) | Atomically replaces an existing binary with backup and restores it on `Rollback` |
| [TestSwapFreshInstall](../replace_test.go#L31) | Installs a new binary when no previous target exists |
| [TestIsOutdated](../version_test.go#L5) | Compares semantic versions so only strictly newer releases report outdated |
| [TestKeyless_AcceptsTheWorkflowSignatureForItsTag](../tests/keyless_test.go#L33) | Accepts a real Sigstore v0.3 release bundle matching workflow and tag |
| [TestKeyless_RefusesAnotherTag](../tests/keyless_test.go#L41) | Rejects a valid bundle presented under a different tag (`ErrSignature`) |
| [TestKeyless_RefusesAnotherWorkflow](../tests/keyless_test.go#L49) | Rejects a valid bundle when repository or workflow file differs (`ErrSignature`) |
| [TestKeyless_RefusesTamperedChecksums](../tests/keyless_test.go#L59) | Rejects a valid bundle when artifact bytes are modified (`ErrSignature`) |
| [TestKeyless_MalformedInputs](../tests/keyless_test.go#L67) | Returns `ErrBundle` for malformed bundles and `ErrRoot` for malformed trusted roots |
| [TestKeyless_Identity](../tests/keyless_test.go#L77) | Formats `Workflow.Identity(tag)` as the GitHub Actions workflow ref URI |
| [TestKeyless_VerifyUsesEmbeddedRoot](../tests/keyless_test.go#L84) | Verifies a real release bundle using the embedded `trusted_root.json` |
| [TestKeyless_RefusesTamperedSignature](../tests/keyless_test.go#L91) | Rejects a bundle with a modified `messageSignature.signature` (`ErrSignature`) |
| [TestKeyless_RefusesTamperedTlogProof](../tests/keyless_test.go#L113) | Rejects a bundle with a modified Rekor Merkle inclusion proof hash (`ErrSignature`) |
| [TestKeyless_RefusesEmptyTrustedRoot](../tests/keyless_test.go#L139) | Rejects an empty `trusted_root.json` with `ErrRoot` |
| [TestManifest_RoundTrip](../tests/manifest_test.go#L17) | Signs and verifies a `Manifest` round-trip |
| [TestManifest_Reference](../tests/manifest_test.go#L40) | Formats `Manifest.Reference()` as `image@digest` |
| [TestManifest_TamperedText](../tests/manifest_test.go#L49) | Rejects tampered manifest text (`ErrManifestSignature`) |
| [TestManifest_OtherKey](../tests/manifest_test.go#L67) | Rejects a manifest signed with a different private key (`ErrManifestSignature`) |
| [TestManifest_NonCanonicalSigned](../tests/manifest_test.go#L87) | Rejects non-canonical manifest text even with a valid signature (`ErrManifestFormat`) |
| [TestManifest_ExtraLineSigned](../tests/manifest_test.go#L103) | Rejects manifest text containing unexpected extra lines (`ErrManifestFormat`) |
| [TestManifest_Invalid](../tests/manifest_test.go#L126) | Validates semver, image, digest, and compose digest fields on `SignManifest` |
| [TestDigest](../tests/manifest_test.go#L163) | Computes `"sha256:"` + lowercase hex digest |
| [TestCheckCompose](../tests/manifest_test.go#L170) | Accepts matching `compose.yaml` bytes and rejects tampered bytes (`ErrComposeMismatch`) |
| [TestInstallRelease_VerifiedBinaryReplacesTheOldOne](../tests/release_test.go) | A verified release replaces the binary and leaves the old one as backup |
| [TestInstallRelease_UnverifiedOrTamperedNeverTouchesTheBinary](../tests/release_test.go) | A bad signature, a missing verifier or a binary that does not match `checksums.txt` leave the installed binary untouched |
| [TestInstallScriptShWithInstallPath](../tests/bootstrap_test.go) | Generates a valid bash bootstrap script with pinned cosign verification and optional root install path |
| [TestManifest_OfChecksums](../tests/manifest_test.go) | Verifies manifest checksum matching |
