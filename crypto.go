package kryptalogs

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
	"crypto/sha256"
)

// EncryptedPayload holds the result of hybrid encryption.
type EncryptedPayload struct {
	Ciphertext        string `json:"ciphertext"`
	IV                string `json:"iv"`
	EphemeralPublicKey string `json:"ephemeral_public_key"`
}

// HybridEncrypt encrypts plaintext using ECDH P-256 + HKDF-SHA256 + AES-256-GCM.
// recipientPubKey is the 65-byte uncompressed P-256 public key.
func HybridEncrypt(recipientPubKey []byte, plaintext string) (*EncryptedPayload, error) {
	curve := ecdh.P256()

	// Parse recipient public key
	recipientKey, err := curve.NewPublicKey(recipientPubKey)
	if err != nil {
		return nil, fmt.Errorf("invalid recipient public key: %w", err)
	}

	// Generate ephemeral key pair
	ephPrivate, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral key: %w", err)
	}
	ephPubBytes := ephPrivate.PublicKey().Bytes()

	// ECDH shared secret
	sharedSecret, err := ephPrivate.ECDH(recipientKey)
	if err != nil {
		return nil, fmt.Errorf("ECDH exchange: %w", err)
	}

	// HKDF-SHA256 → 32-byte AES key
	hkdfReader := hkdf.New(sha256.New, sharedSecret, ephPubBytes, []byte("kryptalogs-hybrid-v1"))
	aesKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, aesKey); err != nil {
		return nil, fmt.Errorf("HKDF derive: %w", err)
	}

	// AES-256-GCM
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("GCM: %w", err)
	}

	iv := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("generate IV: %w", err)
	}

	ct := gcm.Seal(nil, iv, []byte(plaintext), nil)

	return &EncryptedPayload{
		Ciphertext:        base64.StdEncoding.EncodeToString(ct),
		IV:                base64.StdEncoding.EncodeToString(iv),
		EphemeralPublicKey: base64.StdEncoding.EncodeToString(ephPubBytes),
	}, nil
}
