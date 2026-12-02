// Copyright 2026 The Sigstore Authors.
// Licensed under the Apache License, Version 2.0.
package wasmsecure

import (
	"testing"
	"time"
)

func TestRejectionCategoriesRequireSpecificEvidence(t *testing.T) {
	f := newFixture(t)
	unsigned := f.module
	_, err := VerifyEmbedded(unsigned, f.p, f.root, f.now)
	if got := RejectionCategory(unsigned, err); got != "unsigned" {
		t.Fatalf("unsigned: %q (%v)", got, err)
	}
	valid, err := Embed(f.module, f.ev)
	if err != nil {
		t.Fatal(err)
	}
	if got := signatureMath(valid); got != "valid" {
		t.Fatalf("independent signature check: %s", got)
	}
	untrusted := f.p
	untrusted.Modules = map[string]ModuleRule{}
	_, err = VerifyEmbedded(valid, untrusted, f.root, f.now)
	if got := RejectionCategory(valid, err); got != "valid_untrusted" {
		t.Fatalf("untrusted: %q (%v)", got, err)
	}
	changed := append(append([]byte{}, f.module...), 0, 1, 0)
	modified, err := Embed(changed, f.ev)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyEmbedded(modified, f.p, f.root, f.now)
	if got := RejectionCategory(modified, err); got != "invalid" {
		t.Fatalf("digest mismatch: %q (%v)", got, err)
	}
	forged := f.ev
	forged.Signature = append([]byte{}, forged.Signature...)
	forged.Signature[len(forged.Signature)-1] ^= 1
	bad, err := Embed(f.module, forged)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyEmbedded(bad, f.p, f.root, f.now)
	if got := RejectionCategory(bad, err); got != "invalid" {
		t.Fatalf("forged: %q (%v)", got, err)
	}
	_, err = VerifyEmbedded(bad, untrusted, f.root, f.now)
	if got := RejectionCategory(bad, err); got == "valid_untrusted" {
		t.Fatal("unverified signature classified as valid")
	}
	revoked := f.ev
	revoked.CRLs = f.crl(t, f.now.Add(-time.Minute), f.now.Add(time.Hour), true)
	revokedModule, err := Embed(f.module, revoked)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyEmbedded(revokedModule, f.p, f.root, f.now)
	if got := RejectionCategory(revokedModule, err); got != "revoked" {
		t.Fatalf("revoked: %q (%v)", got, err)
	}
	second := f.ev
	second.Signature, err = Sign(f.module, f.m, f.key)
	if err != nil {
		t.Fatal(err)
	}
	multiple, err := EmbedAll(f.module, []Evidence{f.ev, second})
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyEmbedded(multiple, untrusted, f.root, f.now)
	if got := RejectionCategory(multiple, err); got != "other" {
		t.Fatalf("multi-signature must remain unspecified: %q", got)
	}
}
