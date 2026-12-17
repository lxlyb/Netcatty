"use strict";

/**
 * Portable Vault Crypto - Cross-machine AES-256-GCM credential protection
 *
 * Replaces OS-bound Electron safeStorage (Windows DPAPI) when Netcatty runs in
 * portable mode. A random 256-bit Data Encryption Key (DEK) is wrapped using a
 * Key Encryption Key (KEK) derived from the user's portable master password via
 * scrypt and stored in `<dataDirectory>/portable-vault-key.json`.
 *
 * Per-field ciphertext layout (wrapped with `enc:v1:<base64>` by callers):
 *   [ "np1" (3 bytes) | iv (12 bytes) | gcmAuthTag (16 bytes) | ciphertext (N bytes) ]
 *
 * Because the DEK is unlocked from the portable directory itself rather than
 * Windows DPAPI, copying the Netcatty folder onto a USB drive and opening it on
 * any Windows PC decrypts all saved SSH passwords, keys, and tokens cleanly.
 */

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const PORTABLE_CIPHER_HEADER = Buffer.from("np1", "utf8");
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;
const DEK_LENGTH = 32;
const SALT_LENGTH = 16;
const MIN_PORTABLE_CIPHERTEXT_BYTES = PORTABLE_CIPHER_HEADER.byteLength + IV_LENGTH + AUTH_TAG_LENGTH;
const MIN_PASSWORD_LENGTH = 4;
const KEY_FILE_NAME = "portable-vault-key.json";

const DEFAULT_SCRYPT_PARAMS = Object.freeze({
  N: 32768,
  r: 8,
  p: 1,
  maxmem: 64 * 1024 * 1024,
});

function deriveKekAsync(password, salt, params = DEFAULT_SCRYPT_PARAMS) {
  return new Promise((resolve, reject) => {
    const N = Number(params?.N) || DEFAULT_SCRYPT_PARAMS.N;
    const r = Number(params?.r) || DEFAULT_SCRYPT_PARAMS.r;
    const p = Number(params?.p) || DEFAULT_SCRYPT_PARAMS.p;
    const maxmem = Math.max(128 * N * r * 2, DEFAULT_SCRYPT_PARAMS.maxmem);
    crypto.scrypt(
      Buffer.from(password, "utf8"),
      salt,
      DEK_LENGTH,
      { N, r, p, maxmem },
      (err, derivedKey) => {
        if (err) reject(err);
        else resolve(derivedKey);
      },
    );
  });
}

function wrapDek(dek, kek) {
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv("aes-256-gcm", kek, iv);
  const wrapped = Buffer.concat([cipher.update(dek), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { iv, tag, wrapped };
}

function unwrapDek(record, kek) {
  const iv = Buffer.from(record.iv, "base64");
  const tag = Buffer.from(record.tag, "base64");
  const wrapped = Buffer.from(record.wrappedKey, "base64");
  if (iv.byteLength !== IV_LENGTH || tag.byteLength !== AUTH_TAG_LENGTH || wrapped.byteLength !== DEK_LENGTH) {
    throw new Error("CORRUPT_KEY_FILE");
  }
  const decipher = crypto.createDecipheriv("aes-256-gcm", kek, iv);
  decipher.setAuthTag(tag);
  try {
    const dek = Buffer.concat([decipher.update(wrapped), decipher.final()]);
    if (dek.byteLength !== DEK_LENGTH) {
      throw new Error("INVALID_PASSWORD");
    }
    return dek;
  } catch {
    throw new Error("INVALID_PASSWORD");
  }
}

function writeKeyFileAtomic(keyFilePath, record) {
  const dir = path.dirname(keyFilePath);
  fs.mkdirSync(dir, { recursive: true });
  const tempPath = `${keyFilePath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  const serialized = `${JSON.stringify(record, null, 2)}\n`;
  try {
    fs.writeFileSync(tempPath, serialized, { encoding: "utf8", mode: 0o600, flag: "wx" });
    fs.renameSync(tempPath, keyFilePath);
  } finally {
    try {
      if (fs.existsSync(tempPath)) fs.unlinkSync(tempPath);
    } catch {
      // ignore cleanup error
    }
  }
}

function readKeyFile(keyFilePath) {
  const raw = fs.readFileSync(keyFilePath, "utf8");
  const parsed = JSON.parse(raw);
  if (
    !parsed
    || parsed.version !== 1
    || parsed.kdf !== "scrypt"
    || typeof parsed.salt !== "string"
    || typeof parsed.iv !== "string"
    || typeof parsed.tag !== "string"
    || typeof parsed.wrappedKey !== "string"
  ) {
    throw new Error("CORRUPT_KEY_FILE");
  }
  return parsed;
}

function createPortableVaultCrypto({ dataDirectory, scryptParams = DEFAULT_SCRYPT_PARAMS } = {}) {
  if (!dataDirectory || typeof dataDirectory !== "string") {
    throw new Error("dataDirectory is required for portable vault crypto");
  }
  const keyFilePath = path.join(dataDirectory, KEY_FILE_NAME);
  let unlockedDek = null;

  function hasKeyFile() {
    try {
      return fs.existsSync(keyFilePath) && fs.statSync(keyFilePath).isFile();
    } catch {
      return false;
    }
  }

  function isUnlocked() {
    return Buffer.isBuffer(unlockedDek) && unlockedDek.byteLength === DEK_LENGTH;
  }

  function lock() {
    if (Buffer.isBuffer(unlockedDek)) {
      unlockedDek.fill(0);
    }
    unlockedDek = null;
  }

  async function setup(masterPassword) {
    if (typeof masterPassword !== "string" || masterPassword.length < MIN_PASSWORD_LENGTH) {
      throw new Error("PASSWORD_TOO_SHORT");
    }
    if (hasKeyFile()) {
      throw new Error("ALREADY_INITIALIZED");
    }
    const salt = crypto.randomBytes(SALT_LENGTH);
    const dek = crypto.randomBytes(DEK_LENGTH);
    const kek = await deriveKekAsync(masterPassword, salt, scryptParams);
    try {
      const { iv, tag, wrapped } = wrapDek(dek, kek);
      const record = {
        version: 1,
        kdf: "scrypt",
        scrypt: {
          N: scryptParams.N,
          r: scryptParams.r,
          p: scryptParams.p,
        },
        salt: salt.toString("base64"),
        iv: iv.toString("base64"),
        tag: tag.toString("base64"),
        wrappedKey: wrapped.toString("base64"),
        createdAt: new Date().toISOString(),
      };
      writeKeyFileAtomic(keyFilePath, record);
      lock();
      unlockedDek = dek;
    } catch (err) {
      dek.fill(0);
      throw err;
    } finally {
      kek.fill(0);
    }
  }

  async function unlock(masterPassword) {
    if (typeof masterPassword !== "string" || masterPassword.length === 0) {
      throw new Error("INVALID_PASSWORD");
    }
    if (!hasKeyFile()) {
      throw new Error("NOT_INITIALIZED");
    }
    const record = readKeyFile(keyFilePath);
    const salt = Buffer.from(record.salt, "base64");
    const kek = await deriveKekAsync(masterPassword, salt, record.scrypt || scryptParams);
    try {
      const dek = unwrapDek(record, kek);
      lock();
      unlockedDek = dek;
    } finally {
      kek.fill(0);
    }
  }

  async function changePassword(currentPassword, newPassword) {
    if (typeof newPassword !== "string" || newPassword.length < MIN_PASSWORD_LENGTH) {
      throw new Error("PASSWORD_TOO_SHORT");
    }
    if (!hasKeyFile()) {
      throw new Error("NOT_INITIALIZED");
    }
    const record = readKeyFile(keyFilePath);
    const oldSalt = Buffer.from(record.salt, "base64");
    const oldKek = await deriveKekAsync(currentPassword, oldSalt, record.scrypt || scryptParams);
    let dek;
    try {
      dek = unwrapDek(record, oldKek);
    } finally {
      oldKek.fill(0);
    }

    const newSalt = crypto.randomBytes(SALT_LENGTH);
    const newKek = await deriveKekAsync(newPassword, newSalt, scryptParams);
    try {
      const { iv, tag, wrapped } = wrapDek(dek, newKek);
      const nextRecord = {
        version: 1,
        kdf: "scrypt",
        scrypt: {
          N: scryptParams.N,
          r: scryptParams.r,
          p: scryptParams.p,
        },
        salt: newSalt.toString("base64"),
        iv: iv.toString("base64"),
        tag: tag.toString("base64"),
        wrappedKey: wrapped.toString("base64"),
        createdAt: record.createdAt || new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      writeKeyFileAtomic(keyFilePath, nextRecord);
      lock();
      unlockedDek = dek;
    } catch (err) {
      dek.fill(0);
      throw err;
    } finally {
      newKek.fill(0);
    }
  }

  function encryptString(plaintext) {
    if (!isUnlocked()) {
      throw new Error("Portable vault is locked");
    }
    if (typeof plaintext !== "string") {
      throw new TypeError("plaintext must be a string");
    }
    const iv = crypto.randomBytes(IV_LENGTH);
    const cipher = crypto.createCipheriv("aes-256-gcm", unlockedDek, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([PORTABLE_CIPHER_HEADER, iv, tag, encrypted]);
  }

  function decryptString(buffer) {
    if (!isUnlocked()) {
      throw new Error("Portable vault is locked");
    }
    const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
    if (
      buf.byteLength < MIN_PORTABLE_CIPHERTEXT_BYTES
      || !buf.subarray(0, PORTABLE_CIPHER_HEADER.byteLength).equals(PORTABLE_CIPHER_HEADER)
    ) {
      throw new Error("Unsupported or corrupted portable ciphertext");
    }
    const ivStart = PORTABLE_CIPHER_HEADER.byteLength;
    const tagStart = ivStart + IV_LENGTH;
    const dataStart = tagStart + AUTH_TAG_LENGTH;
    const iv = buf.subarray(ivStart, tagStart);
    const tag = buf.subarray(tagStart, dataStart);
    const ciphertext = buf.subarray(dataStart);
    const decipher = crypto.createDecipheriv("aes-256-gcm", unlockedDek, iv);
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return decrypted.toString("utf8");
  }

  function createSafeStorageAdapter() {
    return {
      isEncryptionAvailable: () => isUnlocked(),
      getSelectedStorageBackend: () => "portable_aes_gcm",
      encryptString: (plaintext) => encryptString(plaintext),
      decryptString: (buffer) => decryptString(buffer),
    };
  }

  return {
    keyFilePath,
    hasKeyFile,
    isUnlocked,
    setup,
    unlock,
    changePassword,
    lock,
    encryptString,
    decryptString,
    createSafeStorageAdapter,
  };
}

module.exports = {
  PORTABLE_CIPHER_HEADER,
  MIN_PORTABLE_CIPHERTEXT_BYTES,
  MIN_PASSWORD_LENGTH,
  KEY_FILE_NAME,
  createPortableVaultCrypto,
};
