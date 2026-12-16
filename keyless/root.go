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
