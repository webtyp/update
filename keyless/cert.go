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
