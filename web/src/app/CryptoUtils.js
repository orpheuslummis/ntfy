import { scrypt } from "scrypt-js";

/**
 * Wire format version byte for AES-256-GCM encryption.
 */
const VERSION = 0x01;

/**
 * Nonce size for AES-GCM in bytes.
 */
const NONCE_SIZE = 12;

/**
 * Key size for AES-256 in bytes.
 */
const KEY_SIZE = 32;

/**
 * scrypt parameters matching the Go implementation.
 */
const SCRYPT_N = 32768;
const SCRYPT_R = 8;
const SCRYPT_P = 1;

/**
 * Encoding value for AES-GCM encrypted messages.
 */
export const encodingAESGCM = "aes-gcm";

/**
 * Cache for derived keys. Key is "password|baseUrl|topic", value is the CryptoKey.
 * This avoids running scrypt (which is intentionally slow) for every message.
 */
const keyCache = new Map();
const KEY_CACHE_MAX = 64;

const keyCacheKey = (password, baseUrl, topic) => `${password}|${baseUrl}|${topic}`;

const uint8ArrayToBase64 = (bytes) => {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
};

const base64ToUint8Array = (base64) => {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
};

/**
 * Derives a 32-byte AES-256 key from a password using scrypt.
 * Salt is SHA-256(baseUrl + "/" + topic) to prevent cross-topic/cross-server key reuse.
 * Results are cached so scrypt only runs once per (password, baseUrl, topic) tuple.
 */
export const deriveKey = async (password, baseUrl, topic) => {
  const cacheId = keyCacheKey(password, baseUrl, topic);
  const cached = keyCache.get(cacheId);
  if (cached) {
    return cached;
  }

  const encoder = new TextEncoder();
  const saltInput = encoder.encode(`${baseUrl}/${topic}`);
  const saltHash = await crypto.subtle.digest("SHA-256", saltInput);
  const salt = new Uint8Array(saltHash);
  const passwordBytes = encoder.encode(password);
  const keyBytes = await scrypt(passwordBytes, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P, KEY_SIZE);
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);

  // Evict oldest entry if cache is full
  if (keyCache.size >= KEY_CACHE_MAX) {
    const firstKey = keyCache.keys().next().value;
    keyCache.delete(firstKey);
  }
  keyCache.set(cacheId, key);

  return key;
};

/**
 * Encrypts a payload object (title, message, tags, etc.) into a base64-encoded wire format string.
 * Wire format: version(1 byte) || nonce(12 bytes) || ciphertext+GCM_tag
 */
export const encryptMessage = async (payload, password, baseUrl, topic) => {
  const key = await deriveKey(password, baseUrl, topic);
  const encoder = new TextEncoder();
  const plaintext = encoder.encode(JSON.stringify(payload));
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_SIZE));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, plaintext);
  const ciphertextBytes = new Uint8Array(ciphertext);

  // Build wire format: version || nonce || ciphertext+tag
  const result = new Uint8Array(1 + NONCE_SIZE + ciphertextBytes.length);
  result[0] = VERSION;
  result.set(nonce, 1);
  result.set(ciphertextBytes, 1 + NONCE_SIZE);

  return uint8ArrayToBase64(result);
};

/**
 * Decrypts a base64-encoded wire format string back into a payload object.
 * Returns null if decryption fails (wrong password, tampered data, etc.).
 */
export const decryptMessage = async (encoded, password, baseUrl, topic) => {
  try {
    const key = await deriveKey(password, baseUrl, topic);
    const data = base64ToUint8Array(encoded);

    if (data.length < 1 + NONCE_SIZE + 1) {
      console.warn("[CryptoUtils] Ciphertext too short");
      return null;
    }
    if (data[0] !== VERSION) {
      console.warn("[CryptoUtils] Unsupported encryption version:", data[0]);
      return null;
    }

    const nonce = data.slice(1, 1 + NONCE_SIZE);
    const ciphertext = data.slice(1 + NONCE_SIZE);
    const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, key, ciphertext);
    const decoder = new TextDecoder();
    return JSON.parse(decoder.decode(plaintext));
  } catch (e) {
    console.warn("[CryptoUtils] Decryption failed:", e.message);
    return null;
  }
};

/**
 * Decrypts a notification in-place if it is encrypted and the subscription has a password.
 * This is the shared helper used by hooks.js, Poller.js, and sw.js to avoid duplicated logic.
 * Returns true if decryption was performed successfully, false otherwise.
 */
export const maybeDecryptNotification = async (notification, subscription) => {
  if (notification.encoding !== encodingAESGCM || !subscription.encryptPassword) {
    return false;
  }
  try {
    const payload = await decryptMessage(notification.message, subscription.encryptPassword, subscription.baseUrl, subscription.topic);
    if (payload) {
      /* eslint-disable no-param-reassign */
      notification.message = payload.message || "";
      notification.title = payload.title || "";
      notification.tags = payload.tags || [];
      notification.click = payload.click || "";
      notification.icon = payload.icon || "";
      notification.actions = payload.actions || [];
      notification.content_type = payload.content_type || "";
      notification.encoding = "";
      /* eslint-enable no-param-reassign */
      return true;
    }
  } catch (e) {
    console.warn("[CryptoUtils] Failed to decrypt notification", e);
  }
  return false;
};
