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
	Content   string             `json:"content"`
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
