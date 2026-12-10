// Thin wrapper over Node's global WebCrypto (crypto.subtle). No third-party
// crypto.
const aes = {
  async secretKey(password, salt, iterations) {
    // Import the raw password as PBKDF2 base material, usable only to derive
    // keys.
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(password),
      'PBKDF2',
      false,
      ['deriveKey'],
    );

    // Derive an AES-GCM 256 key with PBKDF2-SHA256. Non-extractable: the key
    // bytes never leave WebCrypto.
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
      key,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  },

  async encrypt(plaintext, password, salt, iterations) {
    // 96-bit random IV, the size GCM is designed for. Fresh per call: reusing
    // an IV with the same key breaks GCM confidentiality and integrity.
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await this.secretKey(password, salt, iterations);
    const cipher = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      key,
      plaintext,
    );

    // cipher already ends with the 16-byte GCM auth tag.
    return { iv, cipher: new Uint8Array(cipher) };
  },

  // combined = iv(12) + cipher. A wrong password or any tampered byte fails
  // the tag check and rejects with OperationError (mapped in tumba.js).
  async decrypt(combined, password, salt, iterations) {
    const key = await this.secretKey(password, salt, iterations);
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: combined.subarray(0, 12) },
      key,
      combined.subarray(12),
    );

    return Buffer.from(plaintext);
  },
};

export default aes;
