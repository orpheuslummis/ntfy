package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/scrypt"
)

func TestEncryptDecrypt_RoundTrip(t *testing.T) {
	key, err := DeriveKey("mypassword", "https://ntfy.sh", "mytopic")
	require.Nil(t, err)
	require.Equal(t, KeySize, len(key))

	plaintext := []byte("hello, world!")
	encrypted, err := Encrypt(plaintext, key)
	require.Nil(t, err)
	require.Equal(t, byte(Version), encrypted[0])

	decrypted, err := Decrypt(encrypted, key)
	require.Nil(t, err)
	require.Equal(t, plaintext, decrypted)
}

func TestEncryptDecrypt_WrongPassword(t *testing.T) {
	key1, err := DeriveKey("password1", "https://ntfy.sh", "mytopic")
	require.Nil(t, err)

	key2, err := DeriveKey("password2", "https://ntfy.sh", "mytopic")
	require.Nil(t, err)

	plaintext := []byte("secret message")
	encrypted, err := Encrypt(plaintext, key1)
	require.Nil(t, err)

	_, err = Decrypt(encrypted, key2)
	require.NotNil(t, err) // GCM authentication should fail
}

func TestEncryptDecrypt_TamperedCiphertext(t *testing.T) {
	key, err := DeriveKey("mypassword", "https://ntfy.sh", "mytopic")
	require.Nil(t, err)

	plaintext := []byte("do not tamper")
	encrypted, err := Encrypt(plaintext, key)
	require.Nil(t, err)

	// Flip a byte in the ciphertext portion
	encrypted[len(encrypted)-1] ^= 0xFF

	_, err = Decrypt(encrypted, key)
	require.NotNil(t, err)
}

func TestDecrypt_TooShort(t *testing.T) {
	key := make([]byte, KeySize)
	_, err := Decrypt([]byte{Version}, key)
	require.NotNil(t, err)
	require.Contains(t, err.Error(), "too short")
}

func TestDecrypt_UnsupportedVersion(t *testing.T) {
	key := make([]byte, KeySize)
	data := make([]byte, 1+NonceSize+16+1) // version + nonce + at least one byte of ciphertext+tag
	data[0] = 0xFF                         // bad version
	_, err := Decrypt(data, key)
	require.NotNil(t, err)
	require.Contains(t, err.Error(), "unsupported encryption version")
}

func TestEncrypt_InvalidKeySize(t *testing.T) {
	_, err := Encrypt([]byte("test"), []byte("short"))
	require.NotNil(t, err)
	require.Contains(t, err.Error(), "invalid key size")
}

func TestDecrypt_InvalidKeySize(t *testing.T) {
	_, err := Decrypt([]byte{Version, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, []byte("short"))
	require.NotNil(t, err)
	require.Contains(t, err.Error(), "invalid key size")
}

func TestPayload_RoundTrip(t *testing.T) {
	key, err := DeriveKey("testpass", "https://ntfy.sh", "testtopic")
	require.Nil(t, err)

	original := &Payload{
		Title:   "Test Title",
		Message: "Test Message",
		Tags:    []string{"warning", "skull"},
		Click:   "https://example.com",
		Icon:    "https://example.com/icon.png",
	}

	encoded, err := EncryptPayload(original, key)
	require.Nil(t, err)
	require.NotEmpty(t, encoded)

	// Verify it's valid base64
	_, err = base64.StdEncoding.DecodeString(encoded)
	require.Nil(t, err)

	decrypted, err := DecryptPayload(encoded, key)
	require.Nil(t, err)
	require.Equal(t, original.Title, decrypted.Title)
	require.Equal(t, original.Message, decrypted.Message)
	require.Equal(t, original.Tags, decrypted.Tags)
	require.Equal(t, original.Click, decrypted.Click)
	require.Equal(t, original.Icon, decrypted.Icon)
}

func TestPayload_WithActions(t *testing.T) {
	key, err := DeriveKey("testpass", "https://ntfy.sh", "testtopic")
	require.Nil(t, err)

	actions := []map[string]string{
		{"action": "view", "label": "Open", "url": "https://example.com"},
	}
	original := &Payload{
		Message: "test",
		Actions: actions,
	}

	encoded, err := EncryptPayload(original, key)
	require.Nil(t, err)

	decrypted, err := DecryptPayload(encoded, key)
	require.Nil(t, err)
	require.Equal(t, original.Message, decrypted.Message)
	require.NotNil(t, decrypted.Actions)
}

func TestPayload_WrongPassword(t *testing.T) {
	key1, err := DeriveKey("password1", "https://ntfy.sh", "mytopic")
	require.Nil(t, err)
	key2, err := DeriveKey("password2", "https://ntfy.sh", "mytopic")
	require.Nil(t, err)

	original := &Payload{Message: "secret"}
	encoded, err := EncryptPayload(original, key1)
	require.Nil(t, err)

	_, err = DecryptPayload(encoded, key2)
	require.NotNil(t, err)
}

func TestDeriveKey_DifferentSalts(t *testing.T) {
	key1, err := DeriveKey("password", "https://ntfy.sh", "topic1")
	require.Nil(t, err)

	key2, err := DeriveKey("password", "https://ntfy.sh", "topic2")
	require.Nil(t, err)

	key3, err := DeriveKey("password", "https://other.server", "topic1")
	require.Nil(t, err)

	require.NotEqual(t, key1, key2, "different topics should produce different keys")
	require.NotEqual(t, key1, key3, "different servers should produce different keys")
}

// TestCrossPlatformVector reads the test vectors file and verifies that the Go
// implementation produces the exact same output, ensuring cross-platform compatibility
// with the JavaScript implementation.
func TestCrossPlatformVector(t *testing.T) {
	// Read test vectors from file
	data, err := os.ReadFile("testdata/test_vectors.json")
	require.Nil(t, err)

	var vectorFile struct {
		Vectors []struct {
			Name      string `json:"name"`
			Password  string `json:"password"`
			BaseURL   string `json:"baseURL"`
			Topic     string `json:"topic"`
			NonceHex  string `json:"nonce_hex"`
			KeyHex    string `json:"key_hex"`
			Plaintext string `json:"plaintext"`
			Encoded   string `json:"encoded"`
		} `json:"vectors"`
	}
	require.Nil(t, json.Unmarshal(data, &vectorFile))
	require.True(t, len(vectorFile.Vectors) > 0, "test vectors file must contain at least one vector")

	for _, v := range vectorFile.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			// Verify key derivation
			salt := sha256.Sum256([]byte(v.BaseURL + "/" + v.Topic))
			key, err := scrypt.Key([]byte(v.Password), salt[:], scryptN, scryptR, scryptP, KeySize)
			require.Nil(t, err)
			require.Equal(t, v.KeyHex, hex.EncodeToString(key), "derived key must match test vector")

			// Encrypt with the fixed nonce from the vector
			nonce, err := hex.DecodeString(v.NonceHex)
			require.Nil(t, err)

			block, err := aes.NewCipher(key)
			require.Nil(t, err)
			gcm, err := cipher.NewGCM(block)
			require.Nil(t, err)
			ciphertext := gcm.Seal(nil, nonce, []byte(v.Plaintext), nil)

			// Build wire format and compare
			wire := make([]byte, 0, 1+NonceSize+len(ciphertext))
			wire = append(wire, Version)
			wire = append(wire, nonce...)
			wire = append(wire, ciphertext...)
			encoded := base64.StdEncoding.EncodeToString(wire)
			require.Equal(t, v.Encoded, encoded, "encoded output must match test vector")

			// Verify decryption round-trip
			decrypted, err := DecryptPayload(encoded, key)
			require.Nil(t, err)
			require.NotNil(t, decrypted)
		})
	}
}
