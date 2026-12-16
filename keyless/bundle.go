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
