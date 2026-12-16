---
PLAN: "refactor(keyless): replace sigstore-go with pure-stdlib Sigstore v0.3 verifier"
EXECUTOR: jules
REVIEWER: none
---

> Read AGENTS.md at the repo root before any change.
> **Finish by yourself:** when the delivery check passes, commit, push and open the pull request. Never ask whether to
> proceed or finalize — nobody answers, and a session that waits ends without your work.
> Commit after every stage. Never run `git reset`, `git restore`, `git checkout -- <file>` or `git stash` on your own
> work. Never hand-edit `go.sum` or `go.mod` hashes — only `go get` and `go mod tidy` write them.

## Contexto y objetivo

`webtyp.com/update/keyless` hoy envuelve `github.com/sigstore/sigstore-go` en 69 líneas, pero esa única dependencia arrastra **68 módulos externos** (OpenTelemetry, gRPC, Protobuf, Kubernetes `klog`, 18 paquetes `go-openapi/*`, `go-tuf`, `go-containerregistry`, `in-toto`, `yaml`, etc.) hacia `webtyp/update` y hacia todos sus consumidores (`selfupdate`, `app`, `installer`, `gorelease`, `goflare`).

Este plan reemplaza `github.com/sigstore/sigstore-go` dentro de `webtyp/update/keyless` por una implementación propia en **Go puro con la librería estándar** (`crypto/x509`, `crypto/ecdsa`, `crypto/ed25519`, `crypto/rsa`, `crypto/sha256`, `encoding/asn1`, `encoding/base64`, `encoding/hex`, `encoding/json`, `encoding/pem`, `embed`), manteniendo **exactamente la misma API pública** (`Verify`, `VerifyWithRoot`, `ErrBundle`, `ErrRoot`, `ErrSignature`) y embebiendo `trusted_root.json` oficial mediante `//go:embed`.

Resultado esperado: `webtyp/update/go.mod` queda con **0 dependencias externas** (solo `webtyp.com/crypto` y sus indirectas de `webtyp.com/*`).

### Anti-footguns

- `webtyp/update` es tooling nativo (CLI y servidores Linux), nunca se compila a WASM/goesm (ver `AGENTS.md` → «This repo»). La stdlib de Go (`crypto/*`, `encoding/*`, `errors`, `fmt`, `strings`, `time`) es legítima aquí: **NO** reemplazarla por `webtyp/fmt` ni `webtyp/json`.
- No cambiar las firmas exportadas de `webtyp.com/update/keyless`: `Verify`, `VerifyWithRoot`, `ErrBundle`, `ErrRoot`, `ErrSignature` permanecen idénticas.
- No mover ni tocar los tests existentes en la raíz (`checksum_test.go`, `replace_test.go`, `version_test.go`); los tests de `keyless` siguen en `tests/keyless_test.go`.

## Tools

```bash
go install webtyp.com/devflow/cmd/gotest@latest
export PATH="$PATH:$(go env GOPATH)/bin"
```

## APIs used

| Symbol | Exact signature | Tag | File |
|---|---|---|---|
| `update.Workflow` | `type Workflow struct { Repo string; File string }` | local | `signer.go` |
| `update.Workflow.Identity` | `func (w Workflow) Identity(tag string) string` | local | `signer.go` |
| `update.GitHubActionsIssuer` | `const GitHubActionsIssuer = "https://token.actions.githubusercontent.com"` | local | `signer.go` |

If a signature in the published tag differs from this table, stop and name the symbol in the PR; never adapt it by guessing.

---

## Stage 1: Diagrama de flujo y tests de todas las ramas (TDD)

### 1.1 Crear `docs/diagrams/KEYLESS_VERIFY.md`

Crear `docs/diagrams/KEYLESS_VERIFY.md` en **inglés** siguiendo las 3 partes obligatorias (contexto, `flowchart TD` sin `subgraph`, recorrido numerado):

- **Contexto:** explica que `keyless.Verify` / `keyless.VerifyWithRoot` verifica un bundle Sigstore v0.3 (`cosign sign-blob --bundle`) generado por GitHub Actions sin llaves del publicador, y que todas sus ramas están cubiertas por `tests/keyless_test.go`.
- **Diagrama `flowchart TD`:** cubre las ramas:
  1. Parse `trusted_root.json` → falla → `ErrRoot`
  2. Parse bundle JSON + campos obligatorios → falla → `ErrBundle`
  3. Digest SHA-256 de `data` coincide con `messageSignature.messageDigest` → falla → `ErrSignature`
  4. Parsear certificado hoja X.509 DER → falla → `ErrBundle`
  5. Verificar firma del artefacto (`data`) con la clave pública del certificado hoja → falla → `ErrSignature`
  6. Verificar entrada de Rekor (`tlogEntries[0]`): `canonicalizedBody` (`hashedrekord` 0.0.1) coincide con hash, firma y certificado; prueba de inclusión Merkle (RFC 6962) + firma de checkpoint + SET (si existe) contra `tlogs` → falla → `ErrSignature`
  7. Verificar cadena X.509 contra `certificateAuthorities` en `integratedTime`, SAN URI == `w.Identity(tag)` y extensión Fulcio OIDC Issuer == `update.GitHubActionsIssuer` → falla → `ErrSignature`
  8. Verificar SCT embebido (OID `1.3.6.1.4.1.11129.2.4.2`) sobre precertificado TBS sin extensión SCT contra `ctlogs` → falla → `ErrSignature`
  9. Todas las verificaciones pasan → `nil`.
- **Recorrido numerado:** pasos 1 a 9 explicando cada rama de éxito y error en lenguaje simple.

### 1.2 Extender `tests/keyless_test.go`

Mantener todos los tests existentes en `tests/keyless_test.go` y agregar los siguientes tests que cubren las ramas del diagrama y el root embebido:

- `TestKeyless_VerifyUsesEmbeddedRoot`: llama a `keyless.Verify(sums, bundle, releaseSigner, releaseTag)` (sin pasar `root`) y exige `err == nil`.
- `TestKeyless_RefusesTamperedSignature`: altera un byte de `messageSignature.signature` en el JSON del bundle y exige `errors.Is(err, keyless.ErrSignature)`.
- `TestKeyless_RefusesTamperedTlogProof`: altera un hash en `verificationMaterial.tlogEntries[0].inclusionProof.hashes[0]` y exige `errors.Is(err, keyless.ErrSignature)`.
- `TestKeyless_RefusesWrongTrustedRoot`: reemplaza `tlogs` o `certificateAuthorities` por una lista vacía en `trusted_root.json` y exige `errors.Is(err, keyless.ErrRoot)`.

Ejemplo de helper para mutar JSON en `tests/keyless_test.go`:

```go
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
```

Commit del stage 1 (los nuevos tests pueden estar en rojo antes del stage 2).

---

## Stage 2: Implementar el verificador Sigstore v0.3 en Go puro (`keyless/`)

### 2.1 Copiar `trusted_root.json` para embeberlo

Copiar `tests/testdata/trusted_root.json` a `keyless/trusted_root.json` sin modificaciones:

```bash
cp tests/testdata/trusted_root.json keyless/trusted_root.json
```

### 2.2 Crear `keyless/root.go`

```go
package keyless

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

//go:embed trusted_root.json
var embeddedTrustedRoot []byte

type trustedRootJSON struct {
	Tlogs                  []transparencyLogJSON `json:"tlogs"`
	CertificateAuthorities []certAuthorityJSON   `json:"certificateAuthorities"`
	CTLogs                 []transparencyLogJSON `json:"ctlogs"`
}

type transparencyLogJSON struct {
	BaseURL       string        `json:"baseUrl"`
	HashAlgorithm string        `json:"hashAlgorithm"`
	PublicKey     publicKeyJSON `json:"publicKey"`
	LogID         logIDJSON     `json:"logId"`
}

type publicKeyJSON struct {
	RawBytes   string       `json:"rawBytes"`
	KeyDetails string       `json:"keyDetails"`
	ValidFor   *timeRangeJS `json:"validFor"`
}

type timeRangeJS struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

type certAuthorityJSON struct {
	URI       string       `json:"uri"`
	CertChain certChainJS  `json:"certChain"`
	ValidFor  *timeRangeJS `json:"validFor"`
}

type certChainJS struct {
	Certificates []rawBytesJS `json:"certificates"`
}

type rawBytesJS struct {
	RawBytes string `json:"rawBytes"`
}

type logIDJSON struct {
	KeyID string `json:"keyId"`
}

type logKey struct {
	id    []byte
	pub   crypto.PublicKey
	start time.Time
	end   time.Time
}

func (k logKey) validAt(at time.Time) bool {
	if !k.start.IsZero() && at.Before(k.start) {
		return false
	}
	if !k.end.IsZero() && at.After(k.end) {
		return false
	}
	return true
}

type trustedRoot struct {
	roots         *x509.CertPool
	intermediates *x509.CertPool
	tlogs         map[string]logKey
	ctlogs        map[string]logKey
}

func parseTrustedRoot(raw []byte) (*trustedRoot, error) {
	var doc trustedRootJSON
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRoot, err)
	}
	if len(doc.CertificateAuthorities) == 0 || len(doc.Tlogs) == 0 || len(doc.CTLogs) == 0 {
		return nil, fmt.Errorf("%w: missing certificateAuthorities, tlogs, or ctlogs", ErrRoot)
	}

	tr := &trustedRoot{
		roots:         x509.NewCertPool(),
		intermediates: x509.NewCertPool(),
		tlogs:         make(map[string]logKey, len(doc.Tlogs)),
		ctlogs:        make(map[string]logKey, len(doc.CTLogs)),
	}

	caCount := 0
	for _, ca := range doc.CertificateAuthorities {
		certs := ca.CertChain.Certificates
		if len(certs) == 0 {
			continue
		}
		for i, c := range certs {
			der, err := base64.StdEncoding.DecodeString(c.RawBytes)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid CA cert base64: %v", ErrRoot, err)
			}
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid CA cert: %v", ErrRoot, err)
			}
			// Sigstore trusted_root lists intermediates first and the self-signed root last.
			if i == len(certs)-1 {
				tr.roots.AddCert(parsed)
			} else {
				tr.intermediates.AddCert(parsed)
			}
			caCount++
		}
	}
	if caCount == 0 {
		return nil, fmt.Errorf("%w: no CA certificates", ErrRoot)
	}

	if err := parseLogKeys(doc.Tlogs, tr.tlogs); err != nil {
		return nil, err
	}
	if err := parseLogKeys(doc.CTLogs, tr.ctlogs); err != nil {
		return nil, err
	}
	return tr, nil
}

func parseLogKeys(entries []transparencyLogJSON, dst map[string]logKey) error {
	for _, e := range entries {
		id, err := base64.StdEncoding.DecodeString(e.LogID.KeyID)
		if err != nil || len(id) == 0 {
			return fmt.Errorf("%w: invalid logId", ErrRoot)
		}
		der, err := base64.StdEncoding.DecodeString(e.PublicKey.RawBytes)
		if err != nil {
			return fmt.Errorf("%w: invalid log key base64: %v", ErrRoot, err)
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return fmt.Errorf("%w: invalid log key: %v", ErrRoot, err)
		}
		lk := logKey{id: id, pub: pub}
		if e.PublicKey.ValidFor != nil {
			if e.PublicKey.ValidFor.Start != "" {
				t, err := time.Parse(time.RFC3339Nano, e.PublicKey.ValidFor.Start)
				if err != nil {
					return fmt.Errorf("%w: invalid validFor.start: %v", ErrRoot, err)
				}
				lk.start = t
			}
			if e.PublicKey.ValidFor.End != "" {
				t, err := time.Parse(time.RFC3339Nano, e.PublicKey.ValidFor.End)
				if err != nil {
					return fmt.Errorf("%w: invalid validFor.end: %v", ErrRoot, err)
				}
				lk.end = t
			}
		}
		dst[hex.EncodeToString(id)] = lk
	}
	return nil
}

func verifySignature(pub crypto.PublicKey, msg, sig []byte) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		h := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(k, h[:], sig) {
			return errors.New("ecdsa signature mismatch")
		}
		return nil
	case ed25519.PublicKey:
		if !ed25519.Verify(k, msg, sig) {
			return errors.New("ed25519 signature mismatch")
		}
		return nil
	case *rsa.PublicKey:
		h := sha256.Sum256(msg)
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig)
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
}
```

### 2.3 Crear `keyless/bundle.go`

```go
package keyless

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

const bundleMediaTypePrefix = "application/vnd.dev.sigstore.bundle"

type sigstoreBundle struct {
	MediaType            string               `json:"mediaType"`
	VerificationMaterial verificationMaterial `json:"verificationMaterial"`
	MessageSignature     *messageSignature    `json:"messageSignature"`
}

type verificationMaterial struct {
	Certificate *rawBytesJS `json:"certificate"`
	TlogEntries []tlogEntry `json:"tlogEntries"`
}

type tlogEntry struct {
	LogIndex          json.RawMessage   `json:"logIndex"`
	LogID             logIDJSON         `json:"logId"`
	KindVersion       kindVersion       `json:"kindVersion"`
	IntegratedTime    json.RawMessage   `json:"integratedTime"`
	InclusionPromise  *inclusionPromise `json:"inclusionPromise"`
	InclusionProof    *inclusionProof   `json:"inclusionProof"`
	CanonicalizedBody string            `json:"canonicalizedBody"`
}

type kindVersion struct {
	Kind    string `json:"kind"`
	Version string `json:"version"`
}

type inclusionPromise struct {
	SignedEntryTimestamp string `json:"signedEntryTimestamp"`
}

type inclusionProof struct {
	LogIndex   json.RawMessage `json:"logIndex"`
	RootHash   string          `json:"rootHash"`
	TreeSize   json.RawMessage `json:"treeSize"`
	Hashes     []string        `json:"hashes"`
	Checkpoint *checkpoint     `json:"checkpoint"`
}

type checkpoint struct {
	Envelope string `json:"envelope"`
}

type messageSignature struct {
	MessageDigest *messageDigest `json:"messageDigest"`
	Signature     string         `json:"signature"`
}

type messageDigest struct {
	Algorithm string `json:"algorithm"`
	Digest    string `json:"digest"`
}

func parseBundle(raw []byte) (*sigstoreBundle, []byte, []byte, []byte, error) {
	var b sigstoreBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("%w: %v", ErrBundle, err)
	}
	if !strings.HasPrefix(b.MediaType, bundleMediaTypePrefix) {
		return nil, nil, nil, nil, fmt.Errorf("%w: unsupported mediaType %q", ErrBundle, b.MediaType)
	}
	if b.VerificationMaterial.Certificate == nil || b.VerificationMaterial.Certificate.RawBytes == "" {
		return nil, nil, nil, nil, fmt.Errorf("%w: missing certificate", ErrBundle)
	}
	if len(b.VerificationMaterial.TlogEntries) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("%w: missing tlogEntries", ErrBundle)
	}
	if b.MessageSignature == nil || b.MessageSignature.MessageDigest == nil || b.MessageSignature.Signature == "" {
		return nil, nil, nil, nil, fmt.Errorf("%w: missing messageSignature", ErrBundle)
	}
	certDER, err := base64.StdEncoding.DecodeString(b.VerificationMaterial.Certificate.RawBytes)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("%w: invalid certificate base64: %v", ErrBundle, err)
	}
	digestBytes, err := base64.StdEncoding.DecodeString(b.MessageSignature.MessageDigest.Digest)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("%w: invalid digest base64: %v", ErrBundle, err)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(b.MessageSignature.Signature)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("%w: invalid signature base64: %v", ErrBundle, err)
	}
	return &b, certDER, digestBytes, sigBytes, nil
}
```

### 2.4 Crear `keyless/cert.go`

Verifica la cadena Fulcio, la identidad del workflow (SAN URI + extensión OIDC Issuer), y el SCT embebido (RFC 6962 §3.2) contra `ctlogs`:

```go
package keyless

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"webtyp.com/update"
)

var (
	oidFulcioIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidFulcioIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidSCTList        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
)

func verifyCertificate(leaf *x509.Certificate, tr *trustedRoot, at time.Time, w update.Workflow, tag string) (*x509.Certificate, error) {
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         tr.roots,
		Intermediates: tr.intermediates,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	})
	if err != nil || len(chains) == 0 || len(chains[0]) < 2 {
		return nil, fmt.Errorf("certificate chain verification failed: %v", err)
	}

	wantURI := w.Identity(tag)
	matchedURI := false
	for _, u := range leaf.URIs {
		if u.String() == wantURI {
			matchedURI = true
			break
		}
	}
	if !matchedURI {
		return nil, fmt.Errorf("certificate SAN URI does not match %q", wantURI)
	}

	issuer, err := extractFulcioIssuer(leaf)
	if err != nil {
		return nil, err
	}
	if issuer != update.GitHubActionsIssuer {
		return nil, fmt.Errorf("certificate OIDC issuer %q != %q", issuer, update.GitHubActionsIssuer)
	}

	return chains[0][1], nil
}

func extractFulcioIssuer(leaf *x509.Certificate) (string, error) {
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidFulcioIssuerV2) {
			var s string
			if _, err := asn1.Unmarshal(ext.Value, &s); err != nil {
				return "", fmt.Errorf("malformed Fulcio issuer v2 extension: %v", err)
			}
			return s, nil
		}
	}
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidFulcioIssuerV1) {
			return string(ext.Value), nil
		}
	}
	return "", errors.New("certificate missing Fulcio OIDC issuer extension")
}

func verifyEmbeddedSCT(leaf, issuer *x509.Certificate, tr *trustedRoot) error {
	var extValue []byte
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidSCTList) {
			extValue = ext.Value
			break
		}
	}
	if len(extValue) == 0 {
		return errors.New("certificate missing embedded SCT extension")
	}

	var sctListBytes []byte
	if _, err := asn1.Unmarshal(extValue, &sctListBytes); err != nil {
		return fmt.Errorf("malformed SCT extension OCTET STRING: %v", err)
	}
	if len(sctListBytes) < 2 {
		return errors.New("SCT list truncated")
	}
	listLen := int(binary.BigEndian.Uint16(sctListBytes[:2]))
	if listLen != len(sctListBytes)-2 {
		return errors.New("SCT list length mismatch")
	}

	tbsWithoutSCT, err := stripSCTFromTBS(leaf.RawTBSCertificate)
	if err != nil {
		return fmt.Errorf("strip SCT from TBS: %v", err)
	}
	issuerKeyHash := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)

	pos := 2
	verified := 0
	for pos < len(sctListBytes) {
		if pos+2 > len(sctListBytes) {
			return errors.New("SCT entry length truncated")
		}
		entryLen := int(binary.BigEndian.Uint16(sctListBytes[pos : pos+2]))
		pos += 2
		if pos+entryLen > len(sctListBytes) {
			return errors.New("SCT entry truncated")
		}
		entry := sctListBytes[pos : pos+entryLen]
		pos += entryLen

		if err := verifySingleSCT(entry, tbsWithoutSCT, issuerKeyHash[:], tr); err == nil {
			verified++
		}
	}
	if verified == 0 {
		return errors.New("no embedded SCT verified against trusted CT logs")
	}
	return nil
}

func verifySingleSCT(entry, tbsWithoutSCT, issuerKeyHash []byte, tr *trustedRoot) error {
	// RFC 6962 §3.2: version(1) + logID(32) + timestamp(8) + extLen(2) = 43 bytes minimum
	if len(entry) < 43 {
		return errors.New("SCT entry too short")
	}
	version := entry[0]
	if version != 0 {
		return fmt.Errorf("unsupported SCT version %d", version)
	}
	logID := entry[1:33]
	tsMillis := binary.BigEndian.Uint64(entry[33:41])
	extLen := int(binary.BigEndian.Uint16(entry[41:43]))
	if 43+extLen+4 > len(entry) {
		return errors.New("SCT extensions/signature truncated")
	}
	sctExt := entry[43 : 43+extLen]
	sigStart := 43 + extLen
	// hashAlg := entry[sigStart], sigAlg := entry[sigStart+1]
	sigLen := int(binary.BigEndian.Uint16(entry[sigStart+2 : sigStart+4]))
	if sigStart+4+sigLen != len(entry) {
		return errors.New("SCT signature length mismatch")
	}
	sig := entry[sigStart+4:]

	ct, ok := tr.ctlogs[hex.EncodeToString(logID)]
	if !ok {
		return errors.New("unknown CT log ID")
	}
	sctTime := time.UnixMilli(int64(tsMillis)).UTC()
	if !ct.validAt(sctTime) {
		return errors.New("CT log key not valid at SCT timestamp")
	}

	// Build RFC 6962 §3.2 digitally-signed struct for precert_entry (entry_type = 1)
	var payload []byte
	payload = append(payload, 0) // sct_version = v1 (0)
	payload = append(payload, 0) // signature_type = certificate_timestamp (0)
	payload = binary.BigEndian.AppendUint64(payload, tsMillis)
	payload = binary.BigEndian.AppendUint16(payload, 1) // entry_type = precert_entry (1)
	payload = append(payload, issuerKeyHash...)
	tbsLen := len(tbsWithoutSCT)
	payload = append(payload, byte(tbsLen>>16), byte(tbsLen>>8), byte(tbsLen))
	payload = append(payload, tbsWithoutSCT...)
	payload = binary.BigEndian.AppendUint16(payload, uint16(len(sctExt)))
	payload = append(payload, sctExt...)

	return verifySignature(ct.pub, payload, sig)
}

func stripSCTFromTBS(rawTBS []byte) ([]byte, error) {
	var tbsSeq asn1.RawValue
	if _, err := asn1.Unmarshal(rawTBS, &tbsSeq); err != nil {
		return nil, err
	}
	var fields []asn1.RawValue
	rest := tbsSeq.Bytes
	for len(rest) > 0 {
		var elem asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &elem)
		if err != nil {
			return nil, err
		}
		if elem.Class == asn1.ClassContextSpecific && elem.Tag == 3 && elem.IsCompound {
			filtered, err := filterExtensionsRaw(elem.Bytes)
			if err != nil {
				return nil, err
			}
			elem = asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        3,
				IsCompound: true,
				Bytes:      filtered,
			}
		}
		fields = append(fields, elem)
	}
	var outBytes []byte
	for _, f := range fields {
		b, err := asn1.Marshal(f)
		if err != nil {
			return nil, err
		}
		outBytes = append(outBytes, b...)
	}
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      outBytes,
	})
}

func filterExtensionsRaw(rawSeq []byte) ([]byte, error) {
	var extSeq asn1.RawValue
	if _, err := asn1.Unmarshal(rawSeq, &extSeq); err != nil {
		return nil, err
	}
	var kept []byte
	rest := extSeq.Bytes
	for len(rest) > 0 {
		var extRaw asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &extRaw)
		if err != nil {
			return nil, err
		}
		var oid asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(extRaw.Bytes, &oid); err != nil {
			return nil, err
		}
		if oid.Equal(oidSCTList) {
			continue
		}
		kept = append(kept, extRaw.FullBytes...)
	}
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      kept,
	})
}
```

### 2.5 Crear `keyless/tlog.go`

Verifica la entrada de Rekor: `canonicalizedBody` (`hashedrekord` 0.0.1), prueba de inclusión Merkle (RFC 6962), firma del checkpoint (C2SP Signed Note) y SET (`inclusionPromise`, si está presente):

```go
package keyless

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	rekorKindHashedRekord = "hashedrekord"
	noteSignaturePrefix   = "\u2014 " // em-dash + space (C2SP signed note)
)

type hashedRekordBody struct {
	Kind string           `json:"kind"`
	Spec hashedRekordSpec `json:"spec"`
}

type hashedRekordSpec struct {
	Data      hashedRekordData `json:"data"`
	Signature hashedRekordSig  `json:"signature"`
}

type hashedRekordData struct {
	Hash hashedRekordHash `json:"hash"`
}

type hashedRekordHash struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

type hashedRekordSig struct {
	Content   string            `json:"content"`
	PublicKey hashedRekordPubKey `json:"publicKey"`
}

type hashedRekordPubKey struct {
	Content string `json:"content"`
}

// setPayload fields are in strict alphabetical order so encoding/json.Marshal
// produces RFC 8785 canonical JSON for Rekor SET verification.
type setPayload struct {
	Body           string `json:"body"`
	IntegratedTime int64  `json:"integratedTime"`
	LogID          string `json:"logID"`
	LogIndex       int64  `json:"logIndex"`
}

func verifyTlogEntry(entry tlogEntry, tr *trustedRoot, dataHash [32]byte, sigBytes, leafDER []byte) (time.Time, error) {
	keyID, err := base64.StdEncoding.DecodeString(entry.LogID.KeyID)
	if err != nil || len(keyID) == 0 {
		return time.Time{}, errors.New("invalid tlog logId")
	}
	keyIDHex := hex.EncodeToString(keyID)
	tlog, ok := tr.tlogs[keyIDHex]
	if !ok {
		return time.Time{}, errors.New("unknown transparency log ID")
	}

	intTime, err := parseJSONInt64(entry.IntegratedTime)
	if err != nil || intTime <= 0 {
		return time.Time{}, errors.New("missing or invalid integratedTime")
	}
	obsTime := time.Unix(intTime, 0).UTC()
	if !tlog.validAt(obsTime) {
		return time.Time{}, errors.New("transparency log key not valid at integratedTime")
	}

	bodyBytes, err := base64.StdEncoding.DecodeString(entry.CanonicalizedBody)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid canonicalizedBody base64: %v", err)
	}
	if err := verifyHashedRekordBody(bodyBytes, dataHash, sigBytes, leafDER); err != nil {
		return time.Time{}, err
	}

	if entry.InclusionProof == nil {
		return time.Time{}, errors.New("missing inclusionProof")
	}
	if err := verifyInclusionProof(entry.InclusionProof, bodyBytes, tlog); err != nil {
		return time.Time{}, err
	}

	if entry.InclusionPromise != nil && entry.InclusionPromise.SignedEntryTimestamp != "" {
		logIndex, err := parseJSONInt64(entry.LogIndex)
		if err != nil {
			return time.Time{}, errors.New("invalid tlog logIndex")
		}
		setSig, err := base64.StdEncoding.DecodeString(entry.InclusionPromise.SignedEntryTimestamp)
		if err != nil {
			return time.Time{}, fmt.Errorf("invalid SET base64: %v", err)
		}
		payload, err := json.Marshal(setPayload{
			Body:           entry.CanonicalizedBody,
			IntegratedTime: intTime,
			LogID:          keyIDHex,
			LogIndex:       logIndex,
		})
		if err != nil {
			return time.Time{}, err
		}
		if err := verifySignature(tlog.pub, payload, setSig); err != nil {
			return time.Time{}, fmt.Errorf("SET signature failed: %v", err)
		}
	}

	return obsTime, nil
}

func verifyHashedRekordBody(bodyBytes []byte, dataHash [32]byte, sigBytes, leafDER []byte) error {
	var body hashedRekordBody
	if err := json.Unmarshal(bodyBytes, &body); err != nil {
		return fmt.Errorf("malformed hashedrekord body: %v", err)
	}
	if body.Kind != rekorKindHashedRekord {
		return fmt.Errorf("unsupported tlog entry kind %q", body.Kind)
	}
	if !strings.EqualFold(body.Spec.Data.Hash.Algorithm, "sha256") {
		return fmt.Errorf("unsupported hashedrekord hash algorithm %q", body.Spec.Data.Hash.Algorithm)
	}
	if !strings.EqualFold(body.Spec.Data.Hash.Value, hex.EncodeToString(dataHash[:])) {
		return errors.New("hashedrekord digest mismatch")
	}
	bodySig, err := base64.StdEncoding.DecodeString(body.Spec.Signature.Content)
	if err != nil || !bytes.Equal(bodySig, sigBytes) {
		return errors.New("hashedrekord signature mismatch")
	}
	pubPEM, err := base64.StdEncoding.DecodeString(body.Spec.Signature.PublicKey.Content)
	if err != nil {
		return errors.New("hashedrekord publicKey base64 invalid")
	}
	block, _ := pem.Decode(pubPEM)
	if block == nil || !bytes.Equal(block.Bytes, leafDER) {
		return errors.New("hashedrekord certificate does not match bundle certificate")
	}
	return nil
}

func verifyInclusionProof(ip *inclusionProof, bodyBytes []byte, tlog logKey) error {
	idx, err := parseJSONInt64(ip.LogIndex)
	if err != nil || idx < 0 {
		return errors.New("invalid inclusionProof logIndex")
	}
	size, err := parseJSONInt64(ip.TreeSize)
	if err != nil || size <= 0 || idx >= size {
		return errors.New("invalid inclusionProof treeSize")
	}
	rootWant, err := base64.StdEncoding.DecodeString(ip.RootHash)
	if err != nil || len(rootWant) != sha256.Size {
		return errors.New("invalid inclusionProof rootHash")
	}

	hashes := make([][]byte, len(ip.Hashes))
	for i, hs := range ip.Hashes {
		h, err := base64.StdEncoding.DecodeString(hs)
		if err != nil || len(h) != sha256.Size {
			return errors.New("invalid inclusionProof hash")
		}
		hashes[i] = h
	}

	// RFC 6962 §2.1: leaf hash = SHA256(0x00 || data)
	leafHasher := sha256.New()
	leafHasher.Write([]byte{0x00})
	leafHasher.Write(bodyBytes)
	cur := leafHasher.Sum(nil)

	fn := uint64(idx)
	sn := uint64(size - 1)
	for _, h := range hashes {
		if sn == 0 {
			return errors.New("inclusion proof has extra hashes")
		}
		node := sha256.New()
		node.Write([]byte{0x01})
		if (fn&1) == 1 || fn == sn {
			node.Write(h)
			node.Write(cur)
			cur = node.Sum(nil)
			for (fn&1) == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			node.Write(cur)
			node.Write(h)
			cur = node.Sum(nil)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || !bytes.Equal(cur, rootWant) {
		return errors.New("merkle inclusion proof mismatch")
	}

	if ip.Checkpoint == nil || ip.Checkpoint.Envelope == "" {
		return errors.New("missing inclusionProof checkpoint")
	}
	return verifyCheckpoint(ip.Checkpoint.Envelope, size, ip.RootHash, tlog)
}

func verifyCheckpoint(envelope string, wantSize int64, wantRootB64 string, tlog logKey) error {
	sep := strings.Index(envelope, "\n\n")
	if sep < 0 {
		return errors.New("malformed checkpoint note")
	}
	bodyText := envelope[:sep]
	sigsText := envelope[sep+2:]

	lines := strings.Split(bodyText, "\n")
	if len(lines) < 3 {
		return errors.New("checkpoint note has fewer than 3 lines")
	}
	if lines[1] != strconv.FormatInt(wantSize, 10) {
		return errors.New("checkpoint tree size mismatch")
	}
	if lines[2] != wantRootB64 {
		return errors.New("checkpoint root hash mismatch")
	}

	signedBytes := []byte(bodyText + "\n")
	for _, line := range strings.Split(sigsText, "\n") {
		if !strings.HasPrefix(line, noteSignaturePrefix) {
			continue
		}
		rest := strings.TrimPrefix(line, noteSignaturePrefix)
		sp := strings.IndexByte(rest, ' ')
		if sp < 0 {
			continue
		}
		sigRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest[sp+1:]))
		if err != nil || len(sigRaw) <= 4 {
			continue
		}
		if len(tlog.id) >= 4 && !bytes.Equal(sigRaw[:4], tlog.id[:4]) {
			continue
		}
		if err := verifySignature(tlog.pub, signedBytes, sigRaw[4:]); err == nil {
			return nil
		}
	}
	return errors.New("checkpoint signature verification failed")
}

func parseJSONInt64(raw json.RawMessage) (int64, error) {
	s := strings.TrimSpace(string(raw))
	s = strings.Trim(s, `"`)
	return strconv.ParseInt(s, 10, 64)
}
```

### 2.6 Reescribir `keyless/keyless.go`

Reemplazar por completo `keyless/keyless.go` sin ningún import de `github.com/sigstore/sigstore-go`:

```go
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
```

### 2.7 Limpiar `go.mod` y `go.sum`

Ejecutar:

```bash
go mod tidy
```

Verificación obligatoria de borrado:
- `grep -rn "sigstore-go" .` → vacío.
- `grep -E '^\t(github\.com|go\.|golang\.org|google\.golang\.org|k8s\.io|filippo\.io)/' go.mod` → vacío (cero dependencias externas en `go.mod`).

Ejecutar `gotest` y confirmar que todos los tests pasan en verde. Commit del stage 2.

---

## Stage 3: Documentación (`README.md`, `docs/API.md`, `docs/ARCHITECTURE.md`, `docs/TESTS.md`, `docs/diagrams/PLACEMENT.md`)

Toda la documentación de `webtyp/update` va en **inglés**.

1. **`docs/API.md`:** actualizar la sección `## keyless` para indicar que `Verify` verifica contra el `trusted_root.json` público embebido (sin TUF ni dependencias externas).
2. **`docs/diagrams/PLACEMENT.md`:** crear el diagrama de ubicación (`flowchart TD` sin `subgraph`, con contexto y recorrido numerado) mostrando qué importa `webtyp/update` (`webtyp.com/crypto` + Go stdlib) y quién lo importa (`webtyp/selfupdate`, `webtyp/app`, `webtyp/installer`, `webtyp/gorelease`).
3. **`docs/ARCHITECTURE.md`:** crear siguiendo las 4 secciones obligatorias (`1. Overview in One Minute`, `2. Repository Pieces & On-Disk Layout`, `3. Step-by-Step Flows` enlazando `diagrams/KEYLESS_VERIFY.md` y `diagrams/PLACEMENT.md`, `4. Security Boundaries & Contracts`).
4. **`docs/TESTS.md`:** crear con el índice completo de todos los `func Test...` del repositorio (formato `| Test | Rule |` con enlace relativo `../..._test.go` o `../tests/..._test.go`).
5. **`README.md`:** actualizar a las 4 secciones obligatorias (`## Why This Exists` con Without/With, `## Before You Start`, `## Step-by-Step Guide`, `## Documentation Map` enlazando `docs/API.md`, `docs/ARCHITECTURE.md`, `docs/TESTS.md`, `docs/diagrams/KEYLESS_VERIFY.md`, `docs/diagrams/PLACEMENT.md`), ≤ 150 líneas.

Commit del stage 3.

---

## Stages

| Stage | Goal | Files |
|---|---|---|
| 1 | Diagrama de flujo keyless y tests de todas las ramas (TDD) | `docs/diagrams/KEYLESS_VERIFY.md`, `tests/keyless_test.go` |
| 2 | Verificador Sigstore v0.3 en Go puro + root embebido + `go mod tidy` | `keyless/trusted_root.json`, `keyless/root.go`, `keyless/bundle.go`, `keyless/cert.go`, `keyless/tlog.go`, `keyless/keyless.go`, `go.mod`, `go.sum` |
| 3 | Documentación completa y sincronización de `docs/TESTS.md` | `README.md`, `docs/API.md`, `docs/ARCHITECTURE.md`, `docs/TESTS.md`, `docs/diagrams/PLACEMENT.md` |

## Delivery check

```bash
GOPRIVATE=webtyp.com/*,github.com/veltylabs/* GOFLAGS=-mod=mod gotest
! grep -rn "sigstore-go" .
! grep -E '^\t(github\.com|go\.|golang\.org|google\.golang\.org|k8s\.io|filippo\.io)/' go.mod
```

Un PR que no compile, o cuyas pruebas no hayan podido ejecutarse, es una entrega fallida.
