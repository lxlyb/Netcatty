const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const {
  PORTABLE_CIPHER_HEADER,
  MIN_PORTABLE_CIPHERTEXT_BYTES,
  createPortableVaultCrypto,
} = require("./portableVaultCrypto.cjs");
const {
  ENC_PREFIX,
  looksLikeEncryptedCredential,
  encryptCredentialValue,
  decryptCredentialValue,
} = require("./bridges/credentialBridge.cjs");

// Use fast scrypt params in tests so the suite stays snappy.
const TEST_SCRYPT_PARAMS = { N: 1024, r: 8, p: 1 };

test("portable vault setup creates keyfile, encrypts with np1 header, and unlocks on a fresh instance (another PC)", async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "netcatty-portable-vault-"));
  test.after(() => fs.rmSync(dataDir, { recursive: true, force: true }));

  const vaultA = createPortableVaultCrypto({
    dataDirectory: dataDir,
    scryptParams: TEST_SCRYPT_PARAMS,
  });
  const storageA = vaultA.createSafeStorageAdapter();

  assert.equal(vaultA.hasKeyFile(), false);
  assert.equal(storageA.isEncryptionAvailable(), false);
  assert.equal(storageA.getSelectedStorageBackend(), "portable_aes_gcm");

  await assert.rejects(() => vaultA.setup("123"), /PASSWORD_TOO_SHORT/);

  await vaultA.setup("my-usb-master-pass");
  assert.equal(vaultA.hasKeyFile(), true);
  assert.equal(storageA.isEncryptionAvailable(), true);

  // Encrypt SSH password and private key via credentialBridge
  const encryptedPass = encryptCredentialValue("super-secret-ssh-pw!", storageA);
  const encryptedKey = encryptCredentialValue("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", storageA);

  assert.ok(encryptedPass.startsWith(ENC_PREFIX));
  assert.equal(looksLikeEncryptedCredential(encryptedPass), true);
  assert.equal(looksLikeEncryptedCredential(encryptedKey), true);

  // Verify raw binary header is "np1" and >= 31 bytes
  const rawBlob = Buffer.from(encryptedPass.slice(ENC_PREFIX.length), "base64");
  assert.equal(rawBlob.subarray(0, 3).equals(PORTABLE_CIPHER_HEADER), true);
  assert.ok(rawBlob.byteLength >= MIN_PORTABLE_CIPHERTEXT_BYTES);

  // Double-encrypt must be a no-op
  assert.equal(encryptCredentialValue(encryptedPass, storageA), encryptedPass);

  // Simulate moving the USB drive to another PC (fresh crypto instance)
  vaultA.lock();
  assert.equal(storageA.isEncryptionAvailable(), false);

  const vaultB = createPortableVaultCrypto({
    dataDirectory: dataDir,
    scryptParams: TEST_SCRYPT_PARAMS,
  });
  const storageB = vaultB.createSafeStorageAdapter();

  await assert.rejects(() => vaultB.unlock("wrong-password"), /INVALID_PASSWORD/);
  assert.equal(storageB.isEncryptionAvailable(), false);

  await vaultB.unlock("my-usb-master-pass");
  assert.equal(storageB.isEncryptionAvailable(), true);
  assert.equal(decryptCredentialValue(encryptedPass, storageB), "super-secret-ssh-pw!");
  assert.equal(
    decryptCredentialValue(encryptedKey, storageB),
    "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
  );

  vaultB.lock();
});

test("portable vault changePassword preserves decryption of all existing credentials", async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "netcatty-portable-rekey-"));
  test.after(() => fs.rmSync(dataDir, { recursive: true, force: true }));

  const vault = createPortableVaultCrypto({
    dataDirectory: dataDir,
    scryptParams: TEST_SCRYPT_PARAMS,
  });
  await vault.setup("old-master-pass");
  const storage = vault.createSafeStorageAdapter();
  const cipher = encryptCredentialValue("keep-working-after-rekey", storage);

  await assert.rejects(() => vault.changePassword("wrong-old", "new-master-pass"), /INVALID_PASSWORD/);
  await vault.changePassword("old-master-pass", "new-master-pass");
  vault.lock();

  const vaultNext = createPortableVaultCrypto({
    dataDirectory: dataDir,
    scryptParams: TEST_SCRYPT_PARAMS,
  });
  await assert.rejects(() => vaultNext.unlock("old-master-pass"), /INVALID_PASSWORD/);
  await vaultNext.unlock("new-master-pass");
  assert.equal(
    decryptCredentialValue(cipher, vaultNext.createSafeStorageAdapter()),
    "keep-working-after-rekey",
  );
  vaultNext.lock();
});

test("renderer domain/credentials.ts recognizes portable NP1 enc:v1 blobs as encrypted placeholders", async () => {
  const { isEncryptedCredentialPlaceholder } = await import("../domain/credentials.ts");
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "netcatty-portable-domain-"));
  test.after(() => fs.rmSync(dataDir, { recursive: true, force: true }));

  const vault = createPortableVaultCrypto({
    dataDirectory: dataDir,
    scryptParams: TEST_SCRYPT_PARAMS,
  });
  await vault.setup("domain-test-pass");
  const encrypted = encryptCredentialValue("hello-world", vault.createSafeStorageAdapter());

  assert.equal(isEncryptedCredentialPlaceholder(encrypted), true);
  // Header-only np1 blob must be rejected
  assert.equal(isEncryptedCredentialPlaceholder(`${ENC_PREFIX}${Buffer.from("np1").toString("base64")}`), false);
  vault.lock();
});
