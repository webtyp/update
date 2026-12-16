# Ecosystem Placement (`webtyp/update`)

## Context

`webtyp/update` is native-only tooling for Go CLIs and server updaters. It depends only on `webtyp.com/crypto` and the Go standard library, keeping all consumers free of third-party Sigstore/TUF dependencies.

## Diagram

```mermaid
flowchart TD
    Crypto["webtyp.com/crypto<br/>(Ed25519 manifest signing)"] --> Update["webtyp.com/update<br/>(version, checksum, manifest, swap)"]
    Stdlib["Go Standard Library<br/>(crypto/x509, crypto/*, net/http, embed)"] --> Update
    Update --> Keyless["webtyp.com/update/keyless<br/>(pure-stdlib Sigstore v0.3 verifier)"]
    Stdlib --> Keyless

    Update --> SelfUpdate["webtyp/selfupdate"]
    Keyless --> SelfUpdate
    Update --> App["webtyp/app"]
    Keyless --> App
    Update --> Installer["webtyp/installer"]
    Keyless --> Installer
    Update --> GoRelease["webtyp/gorelease"]
```

## Walkthrough

1. **`webtyp.com/crypto` and Go stdlib** provide the only runtime dependencies of `webtyp/update` (zero external third-party modules).
2. **`webtyp.com/update`** implements version resolution, SHA-256 checksums, signed container manifests, release target metadata, and atomic binary swap/rollback.
3. **`webtyp.com/update/keyless`** imports `webtyp.com/update` and the Go stdlib (`crypto/x509`, `encoding/asn1`, `embed`, etc.) to verify Sigstore v0.3 bundles against the embedded `trusted_root.json`. It lives in a subpackage so callers that only use `update` do not link X.509/Sigstore verification.
4. **Consumers** (`webtyp/selfupdate`, `webtyp/app`, `webtyp/installer`, `webtyp/gorelease`) import `update` and, when verifying binary releases, `update/keyless`.
