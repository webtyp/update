# Architecture (`webtyp/update`)

## 1. Overview in One Minute

`webtyp/update` provides self-update primitives for native Go binaries and server updaters:
- Resolving the latest GitHub release tag and comparing semantic versions.
- Verifying binary `checksums.txt` files and pinning container images by digest.
- Signing and verifying container deployment manifests (`manifest.txt` + `compose.yaml`) with `webtyp.com/crypto`.
- Verifying keyless Sigstore v0.3 release bundles (`webtyp.com/update/keyless`) in pure Go stdlib against an embedded `trusted_root.json`.
- Atomically swapping binaries with backup and rollback across filesystems.

## 2. Repository Pieces & On-Disk Layout

| Path | Responsibility |
|---|---|
| `version.go`, `download.go` | Latest release resolution, semver comparison (`IsOutdated`), GitHub HTTP download helper |
| `checksum.go`, `image.go`, `signer.go` | Release targets, `checksums.txt` verification, pinned image checks, `Workflow` identity & cosign command helpers |
| `manifest.go` | Canonical `Manifest` serialization, Ed25519 signing/verification, `CheckCompose` digest verification |
| `replace.go` | Atomic binary `Swap` and `Rollback` with cross-filesystem fallback |
| `keyless/keyless.go`, `root.go`, `bundle.go`, `cert.go`, `tlog.go`, `trusted_root.json` | Pure-stdlib Sigstore v0.3 bundle verifier with embedded public-good trusted root |
| `*_test.go`, `tests/*_test.go` | Root unit tests and external-package verification tests (`tests/`) |

## 3. Step-by-Step Flows

- **Keyless bundle verification:** See [diagrams/KEYLESS_VERIFY.md](diagrams/KEYLESS_VERIFY.md) for the 9-step verification flow from `trusted_root.json` parsing through Rekor Merkle proof, Fulcio chain/SAN/OIDC issuer checks, and embedded SCT verification.
- **Ecosystem placement:** See [diagrams/PLACEMENT.md](diagrams/PLACEMENT.md) for how `webtyp/update` and `webtyp/update/keyless` fit between `webtyp.com/crypto` and consumers (`selfupdate`, `app`, `installer`, `gorelease`).

## 4. Security Boundaries & Contracts

- **Tag-bound workflow identity:** `keyless.Verify` binds both the GitHub Actions workflow (`Repo`, `File`), the OIDC issuer (`https://token.actions.githubusercontent.com`), and the exact git `tag` in the Fulcio certificate SAN URI, preventing downgrade or cross-repo replay attacks.
- **Embedded trusted root:** `keyless.Verify` uses the embedded Sigstore public-good `trusted_root.json` without network TUF fetches or external dependencies.
- **Signed manifest integrity:** `VerifyManifest` enforces canonical formatting and Ed25519 signature verification before `CheckCompose` validates `compose.yaml`.
- **Native-only:** `webtyp/update` targets native CLIs and servers (never compiled to WASM/goesm).
