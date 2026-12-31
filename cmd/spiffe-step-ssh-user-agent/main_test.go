package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"testing"

	"github.com/go-jose/go-jose/v3"
)

func ecKey(t *testing.T, curve elliptic.Curve) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func selfSignedCert(t *testing.T, key crypto.Signer) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestGenerateX5cTokenAlgorithm(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		key  crypto.Signer
		want jose.SignatureAlgorithm
	}{
		{"P-256", ecKey(t, elliptic.P256()), jose.ES256},
		{"P-384", ecKey(t, elliptic.P384()), jose.ES384},
		{"P-521", ecKey(t, elliptic.P521()), jose.ES512},
		{"RSA", rsaKey, jose.RS256},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certs := []*x509.Certificate{selfSignedCert(t, tt.key)}
			raw, err := generateX5cToken(certs, tt.key, "https://ca.example.org", "user")
			if err != nil {
				t.Fatalf("generateX5cToken: %v", err)
			}
			sig, err := jose.ParseSigned(raw)
			if err != nil {
				t.Fatalf("ParseSigned: %v", err)
			}
			if got := sig.Signatures[0].Header.Algorithm; got != string(tt.want) {
				t.Errorf("algorithm = %s, want %s", got, tt.want)
			}
			if _, err := sig.Verify(tt.key.Public()); err != nil {
				t.Errorf("Verify: %v", err)
			}
		})
	}
}

func TestGenerateX5cTokenUnsupportedKey(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		key  crypto.Signer
	}{
		{"P-224", ecKey(t, elliptic.P224())},
		{"Ed25519", edKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := generateX5cToken(nil, tt.key, "https://ca.example.org", "user"); err == nil {
				t.Error("expected an error")
			}
		})
	}
}
