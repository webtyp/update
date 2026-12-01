# API Reference

- `Manifest`: Names exactly one published version of an app's container image, with Version, Image, and Digest.
- `Manifest.Reference()`: Returns what Docker pulls: the image pinned to its digest.
- `SignManifest(m Manifest, privateKey []byte) (text, signature []byte, err error)`: Validates a manifest and returns its canonical text and signature.
- `VerifyManifest(text, signature, publicKey []byte) (Manifest, error)`: Checks a signature over text and returns the parsed manifest.
- `ManifestAsset`: The name of the Release asset that holds the manifest text (`"manifest.txt"`).
- `ComposeAsset`: The name of the Release asset that holds the compose text (`"compose.yaml"`).
- `SignatureAsset`: The name of the Release asset that holds the signature of the manifest text (`"manifest.sig"`).
- `ErrManifestVersion`: Error for invalid semver manifest version.
- `ErrManifestImage`: Error for missing manifest image or one carrying a tag or digest.
- `ErrManifestDigest`: Error for malformed manifest digest.
- `ErrManifestFormat`: Error for malformed manifest text format.
- `ErrManifestSignature`: Error when a manifest signature does not match the public key.
- `ErrManifestCompose`: Error for malformed manifest compose digest.
- `ErrComposeMismatch`: Error when the compose.yaml does not match the signed digest.
- `ChecksumsAsset`, `ChecksumsBundleAsset`: Release asset names of the checksums list and of its Sigstore bundle.
- `VerifyChecksum(asset string, data, sums []byte) error`: Verifies data's SHA256 against the entry for asset in a checksums.txt body.
- `Digest(data []byte) string`: Returns the content address the manifest uses ("sha256:" + lowercase hex).
- `Manifest.CheckCompose(data []byte) error`: Reports whether data is the compose file this manifest signed.
- `ResolveLatestVersion(source string, download func(string) ([]byte, error)) (string, error)`: Returns the latest release tag name from a GitHub repository URL.
- `IsOutdated(current, latest string) bool`: Reports whether the current version is strictly older than the latest semver version.
- `DefaultDownload(url string) ([]byte, error)`: Downloads content from a URL with GitHub-specific headers and authentication support.
- `Swap(targetPath, newFilePath string) (string, error)`: Backs up the target and moves the new file into its place; returns the backup path.
- `Rollback(targetPath, backupPath string) error`: Restores a backup file over the target path.
- `EnvGitHubToken`: Environment variable name for the primary GitHub token.
- `EnvGHToken`: Environment variable name for the fallback GitHub token.

## keyless (`webtyp.com/update/keyless`)

Separate package so importing `update` does not compile the Sigstore client.

- `Workflow{Repo, File}`: the GitHub Actions workflow allowed to sign; `Workflow.Identity(tag)` is the certificate subject GitHub gives it for that tag.
- `Verify(data, bundleJSON []byte, w Workflow, tag string) error`: the bundle (cosign `sign-blob --bundle`) signs data and was issued to w at tag, against Sigstore's public-good root (TUF, cached under `~/.sigstore`).
- `VerifyWithRoot(trustedRootJSON, data, bundleJSON []byte, w Workflow, tag string) error`: the same against a given `trusted_root.json`.
- `ErrBundle`, `ErrRoot`, `ErrSignature`: compare with `errors.Is`.
- `GitHubActionsIssuer`: the OIDC issuer of the runner token.
