# End-to-End Encryption

ntfy supports optional end-to-end encryption (E2EE) for messages using AES-256-GCM with scrypt key derivation.
When enabled, the server never sees plaintext message content — it only stores and forwards encrypted blobs.

## How it works

1. **Key derivation**: A 32-byte AES-256 key is derived from your password using scrypt with the salt set to `SHA-256(baseURL + "/" + topic)`. This ensures that the same password on different topics/servers produces different keys.

2. **Encryption**: The message content fields (title, message, tags, click URL, icon URL, actions, content type) are serialized to JSON and encrypted using AES-256-GCM with a random 12-byte nonce.

3. **Wire format**: The encrypted data is packaged as `version(0x01) || nonce(12 bytes) || ciphertext+GCM_tag` and base64-encoded into the message body.

4. **Signal**: The `encoding: "aes-gcm"` field tells clients that the message is encrypted.

### What gets encrypted

All content fields are encrypted into a single blob:

```json
{"title":"...","message":"...","tags":[...],"click":"...","icon":"...","actions":[...],"content_type":"..."}
```

### What stays unencrypted

Routing and delivery metadata is not encrypted: `id`, `time`, `expires`, `event`, `topic`, `priority`, `encoding`.

## CLI Usage

### Publishing encrypted messages

```bash
ntfy publish --encrypt-password=mySecret mytopic "Hello, encrypted world!"
ntfy pub --encrypt-password=mySecret -t "Secret Title" --tags=warning mytopic "Message body"
```

### Subscribing with decryption

```bash
ntfy subscribe --encrypt-password=mySecret mytopic
ntfy sub --encrypt-password=mySecret --poll mytopic
```

### Environment variable

```bash
export NTFY_ENCRYPT_PASSWORD=mySecret
ntfy pub mytopic "This will be encrypted"
ntfy sub mytopic  # This will decrypt
```

## Web App Usage

1. When subscribing to a topic, enter an encryption password in the optional "Encryption password" field
2. Messages you publish will be automatically encrypted before sending
3. Incoming messages will be automatically decrypted before display
4. Messages that cannot be decrypted (wrong password or no password set) show as "Encrypted notification" with a lock icon

## Limitations

- **Attachments are not encrypted** — only the message metadata about attachments is encrypted, not the file content itself
- **Email and phone call delivery** — encrypted messages cannot be forwarded via email or phone calls, since the server cannot decrypt them
- **Templates** — message templating is not compatible with encryption
- **Mobile apps** — iOS and Android apps need separate implementation (separate repositories)
- **No key management** — users must share passwords out-of-band
- **Firebase/APNS** — push notifications show "Encrypted notification" as the alert text; the actual content is decrypted client-side

## Cryptographic Details

| Parameter | Value |
|-----------|-------|
| Algorithm | AES-256-GCM |
| Key derivation | scrypt |
| scrypt N | 32768 |
| scrypt r | 8 |
| scrypt p | 1 |
| Key size | 32 bytes |
| Nonce size | 12 bytes (random) |
| Salt | SHA-256(baseURL + "/" + topic) |
| Wire format | `0x01 \|\| nonce(12) \|\| ciphertext+tag` |
| Encoding | base64 of wire format |
| Header | `X-Encoding: aes-gcm` |
| JSON field | `encoding: "aes-gcm"` |

## Cross-platform test vectors

Test vectors for verifying interoperability between Go and JavaScript implementations are available in `crypto/testdata/test_vectors.json`.
