// Package crypto provides end-to-end encryption for ntfy messages using AES-256-GCM.
//
// Wire format: version(1 byte) || nonce(12 bytes) || ciphertext+GCM_tag
// Key derivation: scrypt(password, SHA-256(baseURL+"/"+topic), N=32768, r=8, p=1) → 32 bytes
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/scrypt"
)

const (
	// Version is the wire format version byte
	Version = 0x01

	// NonceSize is the size of the AES-GCM nonce in bytes
	NonceSize = 12

	// KeySize is the size of the AES-256 key in bytes
	KeySize = 32

	// EncodingAESGCM is the encoding value used in message JSON and headers
	EncodingAESGCM = "aes-gcm"

	scryptN = 32768
	scryptR = 8
	scryptP = 1
)

// Payload represents the encrypted content fields of a message
type Payload struct {
	Title       string   `json:"title,omitempty"`
	Message     string   `json:"message,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Click       string   `json:"click,omitempty"`
	Icon        string   `json:"icon,omitempty"`
	Actions     any      `json:"actions,omitempty"`
	ContentType string   `json:"content_type,omitempty"`
}

// DeriveKey derives a 32-byte AES-256 key from a password using scrypt.
// The salt is SHA-256(baseURL + "/" + topic) to prevent cross-topic/cross-server key reuse.
func DeriveKey(password, baseURL, topic string) ([]byte, error) {
	salt := sha256.Sum256([]byte(baseURL + "/" + topic))
	return scrypt.Key([]byte(password), salt[:], scryptN, scryptR, scryptP, KeySize)
}

// Encrypt encrypts plaintext using AES-256-GCM with the given key.
// Returns version || nonce || ciphertext+tag.
func Encrypt(plaintext, key []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("invalid key size: %d, expected %d", len(key), KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
	// version || nonce || ciphertext+tag
	result := make([]byte, 0, 1+NonceSize+len(ciphertext))
	result = append(result, Version)
	result = append(result, nonce...)
	result = append(result, ciphertext...)
	return result, nil
}

// Decrypt decrypts data produced by Encrypt using AES-256-GCM.
// Input format: version || nonce || ciphertext+tag.
func Decrypt(data, key []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("invalid key size: %d, expected %d", len(key), KeySize)
	}
	if len(data) < 1+NonceSize+1 {
		return nil, errors.New("ciphertext too short")
	}
	if data[0] != Version {
		return nil, fmt.Errorf("unsupported encryption version: %d", data[0])
	}
	nonce := data[1 : 1+NonceSize]
	ciphertext := data[1+NonceSize:]
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// EncryptPayload serializes a Payload to JSON, encrypts it, and returns a base64 string.
func EncryptPayload(payload *Payload, key []byte) (string, error) {
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	encrypted, err := Encrypt(plaintext, key)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(encrypted), nil
}

// DecryptPayload decodes a base64 string, decrypts it, and deserializes into a Payload.
func DecryptPayload(encoded string, key []byte) (*Payload, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	plaintext, err := Decrypt(data, key)
	if err != nil {
		return nil, err
	}
	var payload Payload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, err
	}
	return &payload, nil
}
