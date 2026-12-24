# update
<img src="docs/img/badges.svg">

Reusable self-update primitives for native Go CLIs and servers: version resolution, checksum verification, signed deployment manifests, pure-stdlib keyless Sigstore verification, and atomic binary replacement.

## Why This Exists

- **Without `webtyp/update`:** Every CLI or updater reimplements GitHub release parsing, SHA-256 verification, cross-filesystem binary swaps, or pulls dozens of third-party Sigstore/TUF modules just to verify a release bundle.
- **With `webtyp/update`:** One zero-external-dependency Go library (plus `webtyp.com/crypto`) handles release resolution, signed manifests, atomic swaps with rollback, and pure-stdlib Sigstore v0.3 bundle verification.

## Before You Start

- `webtyp/update` is native-only tooling (never compiled to WASM/goesm).
- Run tests with `gotest` (`GOPRIVATE=webtyp.com/*,github.com/veltylabs/* GOFLAGS=-mod=mod gotest`).
- Optional GitHub API authentication uses `GITHUB_TOKEN` or fallback `GH_TOKEN`.

## Step-by-Step Guide

1. **Resolve & verify a binary release:**
   Call `update.ResolveLatestVersion`, download the binary, `checksums.txt`, and `checksums.txt.sigstore.json`, then verify with `keyless.Verify(sums, bundle, update.ReleaseOf("owner/repo"), tag)` and `update.VerifyChecksum`.
   Or in one call: `update.InstallRelease(src, asset, tag, exePath)` downloads, verifies (signature, then checksum) and swaps.
2. **Swap & rollback:**
   Replace the running binary atomically with `update.Swap(target, newBinary)` and restore on failure with `update.Rollback(target, backup)`.
3. **Verify signed container manifests:**
   Use `update.SignManifest` / `update.VerifyManifest` and `m.CheckCompose(composeBytes)` before pulling `m.Reference()`.

## Documentation Map

- [docs/API.md](docs/API.md) — Exported symbols and contracts for `update` and `update/keyless`.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Repository layout, flows, and security contracts.
- [docs/TESTS.md](docs/TESTS.md) — Index of all test functions and the rules they enforce.
- [docs/diagrams/KEYLESS_VERIFY.md](docs/diagrams/KEYLESS_VERIFY.md) — Step-by-step Sigstore v0.3 verification flow.
- [docs/diagrams/PLACEMENT.md](docs/diagrams/PLACEMENT.md) — Dependency and consumer placement in the ecosystem.
