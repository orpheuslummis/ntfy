# End-to-End Encryption for ntfy

## Context

ntfy ([issue #69](https://github.com/binwiederhier/ntfy/issues/69)) has no end-to-end encryption.
Messages are stored plaintext in SQLite and sent plaintext through Firebase/APNs.
This plan documents a clean implementation using AES-256-GCM with scrypt key derivation.

## Encryption Scheme

- **Algorithm**: AES-256-GCM (authenticated encryption)
- **Key derivation**: `scrypt(password, salt, N=32768, r=8, p=1) → 32-byte key`
- **Salt**: `SHA-256(utf8(baseURL + "/" + topic))` — deterministic, prevents cross-topic/cross-server key reuse
- **Wire format**: `version(0x01) || nonce(12 bytes, random) || ciphertext+GCM_tag` → base64-encoded
- **Signal**: `encoding: "aes-gcm"` on the message JSON (`X-Encoding: aes-gcm` header when publishing)

### What gets encrypted

All content fields are serialized to JSON, encrypted into a single blob stored in the `message` field:

```json
{
  "title": "...",
  "message": "...",
  "tags": ["..."],
  "click": "...",
  "icon": "...",
  "actions": [...],
  "content_type": "..."
}
```

**Stays unencrypted** (routing/delivery metadata): `id`, `time`, `expires`, `event`, `topic`, `priority`, `encoding`

## Changes

### 1. New Go crypto package — `crypto/crypto.go`

Functions: `DeriveKey`, `Encrypt`, `Decrypt`, `EncryptPayload`, `DecryptPayload`

Uses `crypto/aes`, `crypto/cipher` (GCM), `crypto/sha256`, `golang.org/x/crypto/scrypt` (already in go.mod).
Test file with round-trip, wrong-password, tampered-ciphertext, and cross-platform test vectors.

### 2. Server changes — `server/server.go`

In `parsePublishParams`:
- Read `X-Encoding` header via `readParam(r, "x-encoding", "encoding")`
- When `encoding == "aes-gcm"`: clear `Title`, `Tags`, `Click`, `Icon`, `Actions`, `ContentType`
- Reject `email` and `call` params with encrypted messages
- Reject `template` mode with encrypted messages

In `server/server_firebase.go` `toFirebaseMessage`:
- When `m.Encoding == "aes-gcm"`: APNS alert shows "Encrypted notification"

New errors in `server/errors.go`:
- `errHTTPBadRequestEncryptedEmail` (40050)
- `errHTTPBadRequestEncryptedCall` (40051)
- `errHTTPBadRequestEncryptedTemplate` (40052)

### 3. CLI publish — `cmd/publish.go`

New flag: `--encrypt-password` / `NTFY_ENCRYPT_PASSWORD` env var

When set: build encrypted payload from title/message/tags/click/icon/actions, call
`crypto.EncryptPayload`, replace body with encrypted blob, add `WithEncoding("aes-gcm")`.

New option in `client/options.go`: `WithEncoding(encoding string)` sets `X-Encoding` header.

### 4. CLI subscribe — `cmd/subscribe.go`

New flag: `--encrypt-password` / `NTFY_ENCRYPT_PASSWORD` env var

In `printMessageOrRunCommand`: when message has `encoding: "aes-gcm"` and password is set,
call `crypto.DecryptPayload`, replace message fields with decrypted content.

### 5. Web app — `web/`

**New file `web/src/app/CryptoUtils.js`**:
- `deriveKey(password, baseUrl, topic)` — scrypt via `scrypt-js` + SubtleCrypto AES-GCM
- `encryptMessage(payload, password, baseUrl, topic)` — AES-GCM encrypt
- `decryptMessage(encoded, password, baseUrl, topic)` — AES-GCM decrypt

**New dependency**: `scrypt-js` in `web/package.json`

**Subscription password storage** — `web/src/app/db.js`:
- Add `encryptPassword` field on subscription objects (no schema migration needed)

**UI changes**:
- `SubscribeDialog.jsx` — optional "Encryption password" field
- `Notifications.jsx` — lock icon + "Encrypted notification" for undecryptable messages

**Encrypt on publish** — `PublishDialog.jsx`:
- Before sending, if subscription has `encryptPassword`, encrypt payload and set encoding

**Decrypt on receive** — 3 paths:
- `ConnectionManager.js` — decrypt before storing/displaying
- `sw.js` — decrypt in service worker before showing Web Push notification
- `Api.js` `poll()` — decrypt polled messages

### 6. Documentation

New `docs/encryption.md` covering usage, how it works, limitations, cross-platform test vectors.

### 7. Tests

- `crypto/crypto_test.go` — unit tests with test vectors
- `server/server_test.go` — integration tests
- Cross-platform test vector JSON file

## What's NOT in scope

- **Attachment file encryption** — files stay unencrypted
- **Mobile apps** — iOS/Android are separate repos
- **Server-side decryption** — server is a dumb pipe
- **Key exchange / key management UI** — users share passwords out-of-band

## Implementation Order

1. `crypto/` package + tests
2. Server changes (header parsing, metadata stripping, error cases, Firebase)
3. Server tests
4. CLI `--encrypt-password` for publish + subscribe
5. Web `CryptoUtils.js` + `scrypt-js` dependency
6. Web subscription password storage + UI
7. Web encrypt on publish, decrypt on receive
8. Cross-platform test vectors
9. Documentation
