# Keyless Signature Verification (`keyless.Verify`)

## Context

`keyless.Verify` and `keyless.VerifyWithRoot` verify a Sigstore v0.3 bundle (`cosign sign-blob --bundle`) produced by a GitHub Actions workflow without publisher-managed keys. Trust is anchored in Sigstore's public-good `trusted_root.json` (embedded in the binary for `Verify`, or supplied explicitly to `VerifyWithRoot`). Every branch in the flow below is covered by `tests/keyless_test.go`.

## Flow

```mermaid
flowchart TD
    Start["VerifyWithRoot(root, data, bundle, workflow, tag)"] --> ParseRoot{"1. Parse trusted_root.json"}
    ParseRoot -- "invalid JSON or missing CAs / tlogs / ctlogs" --> ErrRoot["Return ErrRoot"]
    ParseRoot -- "ok" --> ParseBundle{"2. Parse bundle JSON & required fields"}
    ParseBundle -- "invalid JSON, mediaType, cert, tlogEntries, or messageSignature" --> ErrBundle["Return ErrBundle"]
    ParseBundle -- "ok" --> CheckDigest{"3. SHA-256(data) == messageSignature.messageDigest?"}
    CheckDigest -- "mismatch or unsupported algorithm" --> ErrSig1["Return ErrSignature"]
    CheckDigest -- "match" --> ParseLeaf{"4. Parse leaf X.509 certificate DER"}
    ParseLeaf -- "invalid DER" --> ErrBundle2["Return ErrBundle"]
    ParseLeaf -- "ok" --> CheckArtifactSig{"5. Verify data signature with leaf public key"}
    CheckArtifactSig -- "mismatch" --> ErrSig2["Return ErrSignature"]
    CheckArtifactSig -- "ok" --> CheckTlog{"6. Verify Rekor tlogEntries[0]:<br/>hashedrekord body, Merkle inclusion proof,<br/>checkpoint signature, and optional SET"}
    CheckTlog -- "unknown log, invalid body/proof/checkpoint/SET" --> ErrSig3["Return ErrSignature"]
    CheckTlog -- "ok (obsTime = integratedTime)" --> CheckCert{"7. Verify X.509 chain at obsTime,<br/>SAN URI == w.Identity(tag),<br/>Fulcio OIDC Issuer == GitHubActionsIssuer"}
    CheckCert -- "chain, SAN URI, or issuer mismatch" --> ErrSig4["Return ErrSignature"]
    CheckCert -- "ok" --> CheckSCT{"8. Verify embedded SCT against ctlogs<br/>over TBS precertificate without SCT extension"}
    CheckSCT -- "missing or invalid SCT" --> ErrSig5["Return ErrSignature"]
    CheckSCT -- "ok" --> Done["9. Return nil"]
```

## Walkthrough

1. **Parse `trusted_root.json`:** `parseTrustedRoot` decodes the certificate authorities (`roots` and `intermediates`), Rekor transparency log keys (`tlogs`), and Certificate Transparency log keys (`ctlogs`). If the JSON is malformed or any of those three sections is empty or invalid, verification fails with `ErrRoot`.
2. **Parse bundle JSON:** `parseBundle` validates the Sigstore bundle `mediaType` prefix (`application/vnd.dev.sigstore.bundle`), presence of the leaf certificate, at least one `tlogEntries` item, and `messageSignature` fields, decoding their base64 payloads. Any structural or base64 error returns `ErrBundle`.
3. **Check artifact digest:** `VerifyWithRoot` confirms `messageDigest.algorithm` is `SHA2_256` and compares `sha256(data)` against `messageDigest.digest`. Any mismatch returns `ErrSignature`.
4. **Parse leaf certificate:** `x509.ParseCertificate` parses the DER-encoded Fulcio leaf certificate. If parsing fails, verification returns `ErrBundle`.
5. **Verify artifact signature:** `verifySignature` verifies `messageSignature.signature` over `data` using the leaf certificate's public key (ECDSA, Ed25519, or RSA). A mismatch returns `ErrSignature`.
6. **Verify Rekor transparency log entry:** `verifyTlogEntry` looks up the log key by `logId` in `tlogs`, checks key validity at `integratedTime`, verifies that `canonicalizedBody` (`hashedrekord` 0.0.1) matches the artifact SHA-256, signature, and leaf certificate, verifies the RFC 6962 Merkle inclusion proof and C2SP Signed Note checkpoint signature, and verifies the SET (`inclusionPromise`) if present. Any failure returns `ErrSignature`.
7. **Verify Fulcio certificate chain and identity:** `verifyCertificate` validates the leaf certificate chain against `certificateAuthorities` at `integratedTime` with code-signing EKU, checks that a SAN URI equals `w.Identity(tag)`, and checks that the Fulcio OIDC Issuer extension equals `update.GitHubActionsIssuer`. Any failure returns `ErrSignature`.
8. **Verify embedded SCT:** `verifyEmbeddedSCT` strips the SCT list extension (`1.3.6.1.4.1.11129.2.4.2`) from the leaf's `RawTBSCertificate` and verifies at least one embedded SCT (RFC 6962 §3.2 `precert_entry`) against `ctlogs` using the issuing CA's SPKI hash. Failure returns `ErrSignature`.
9. **Success:** All checks passed; `VerifyWithRoot` returns `nil`.
