// Copyright 2026 The Sigstore Authors.
// Licensed under the Apache License, Version 2.0.
package wasmsecure

import (
	"bytes"
	"crypto/sha256"
	"errors"

	"github.com/sigstore/cosign/v3/internal/wseanative"
)

var (
	errUnsigned           = errors.New("SIG_001: missing embedded WSEA custom section")
	errDigestMismatch     = errors.New("SIG_004: exact module bytes do not match signature")
	errPublisherUntrusted = errors.New("CERT_006: module has no publisher authorization")
	errRevoked            = errors.New("CERT_004: publisher key has a protected permanent revocation marker")
	errInvalidSignature   = errors.New("invalid signature")
)

// signatureMath checks only one signature's mathematical relation to the
// certificate public key and exact module bytes. It grants no trust, validates
// neither a certificate chain nor revocation, and never authorizes execution.
func signatureMath(module []byte) string {
	core, evidence, err := ExtractAll(module)
	if err != nil || len(evidence) != 1 {
		return "unknown"
	}
	m, payload, signature, err := Parse(evidence[0].Signature)
	if err != nil {
		return "unknown"
	}
	digest := sha256.Sum256(core)
	if m.Size != uint64(len(core)) || !bytes.Equal(m.Digest, digest[:]) {
		return "invalid"
	}
	certs, err := Certificates(evidence[0].Certificates)
	if err != nil {
		return "unknown"
	}
	err = verifyAlgorithmSignature(m.Algorithm, payload, signature, certs[0].PublicKey)
	if err == nil {
		return "valid"
	}
	if errors.Is(err, errInvalidSignature) {
		return "invalid"
	}
	return "unknown"
}

// RejectionCategory supplies a diagnostic classification, not a verification
// result. Unknown and multi-signature cases remain deliberately unspecific.
func RejectionCategory(module []byte, err error) string {
	switch {
	case errors.Is(err, errUnsigned):
		return "unsigned"
	case errors.Is(err, errRevoked), wseanative.IsRevoked(err):
		return "revoked"
	case errors.Is(err, errDigestMismatch):
		return "invalid"
	case errors.Is(err, errPublisherUntrusted):
		if signatureMath(module) == "valid" {
			return "valid_untrusted"
		}
	}
	if signatureMath(module) == "invalid" {
		return "invalid"
	}
	return "other"
}
