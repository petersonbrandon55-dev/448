/**
 * crypto.js — Client-side cryptographic operations (Web Crypto API)
 *
 * Scheme overview
 * ───────────────
 *  1. Key generation
 *     • Each user generates an RSA-OAEP / SHA-256 key pair (2048-bit).
 *     • The public key is exported as SPKI (base64) and stored on the server.
 *     • The private key is exported as JWK and stored in localStorage only.
 *
 *  2. Sending a message
 *     • A fresh AES-256-GCM session key is generated for each message.
 *     • The plaintext is encrypted with that session key (authenticated encryption).
 *     • The session key is RSA-OAEP encrypted ("wrapped") once per recipient,
 *       using each recipient's public key fetched from the server.
 *     • The server receives: ciphertext, IV, and an array of
 *       {recipient_id, encrypted_session_key}.  Plaintext is never transmitted.
 *
 *  3. Receiving a message
 *     • The browser fetches the ciphertext + the recipient's wrapped session key.
 *     • The private key (from localStorage) unwraps the session key.
 *     • AES-GCM decrypts and authenticates the ciphertext.
 */

const Crypto = (() => {

  /* ── Helpers: ArrayBuffer <-> base64 ─────────────────────── */

  function bufToBase64(buf) {
    const bytes = new Uint8Array(buf);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  function base64ToBuf(b64) {
    const binary = atob(b64);
    const bytes  = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
  }

  /* ── RSA key pair ─────────────────────────────────────────── */

  /**
   * Generate a 2048-bit RSA-OAEP key pair.
   * Both keys are extractable (needed so private key can be saved to localStorage).
   */
  async function generateRSAKeyPair() {
    return crypto.subtle.generateKey(
      {
        name:           'RSA-OAEP',
        modulusLength:  2048,
        publicExponent: new Uint8Array([0x01, 0x00, 0x01]), // 65537
        hash:           'SHA-256',
      },
      true,               // extractable
      ['encrypt', 'decrypt']
    );
  }

  /**
   * Export the public key as a base64-encoded SPKI blob
   * for storage in the server's database.
   */
  async function exportPublicKey(publicKey) {
    const spki = await crypto.subtle.exportKey('spki', publicKey);
    return bufToBase64(spki);
  }

  /**
   * Export the private key as a JSON string (JWK format).
   * Save this to localStorage — NEVER send to the server.
   */
  async function exportPrivateKey(privateKey) {
    const jwk = await crypto.subtle.exportKey('jwk', privateKey);
    return JSON.stringify(jwk);
  }

  /**
   * Import a public key from its base64 SPKI representation.
   * Used to encrypt the session key for a recipient.
   */
  async function importPublicKey(base64Spki) {
    return crypto.subtle.importKey(
      'spki',
      base64ToBuf(base64Spki),
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      false,
      ['encrypt']
    );
  }

  /**
   * Import a private key from its JWK JSON string (from localStorage).
   */
  async function importPrivateKey(jwkJson) {
    return crypto.subtle.importKey(
      'jwk',
      JSON.parse(jwkJson),
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      false,
      ['decrypt']
    );
  }

  /* ── AES-256-GCM session key ──────────────────────────────── */

  /**
   * Generate a fresh random 256-bit AES-GCM session key.
   * One new key is created per message.
   */
  async function generateAESKey() {
    return crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,               // must be extractable so we can wrap it
      ['encrypt', 'decrypt']
    );
  }

  /* ── Message encryption / decryption ─────────────────────── */

  /**
   * Encrypt plaintext with AES-256-GCM.
   *
   * @param {string} plaintext
   * @param {CryptoKey} aesKey
   * @returns {{ ciphertext: string, iv: string }}  both base64-encoded
   */
  async function encryptMessage(plaintext, aesKey) {
    const iv       = crypto.getRandomValues(new Uint8Array(12)); // 96-bit IV for GCM
    const encoded  = new TextEncoder().encode(plaintext);
    const ctBuffer = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      encoded
    );
    return {
      ciphertext: bufToBase64(ctBuffer),
      iv:         bufToBase64(iv),
    };
  }

  /**
   * Decrypt an AES-256-GCM ciphertext.
   * GCM authentication tag is checked automatically; throws if tampered.
   *
   * @param {string} ciphertextB64  base64
   * @param {string} ivB64          base64
   * @param {CryptoKey} aesKey
   * @returns {string} plaintext
   */
  async function decryptMessage(ciphertextB64, ivB64, aesKey) {
    const ptBuffer = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: base64ToBuf(ivB64) },
      aesKey,
      base64ToBuf(ciphertextB64)
    );
    return new TextDecoder().decode(ptBuffer);
  }

  /* ── Key wrapping ─────────────────────────────────────────── */

  /**
   * Wrap (encrypt) an AES session key with a recipient's RSA public key.
   * Returns the wrapped key as a base64 string to store on the server.
   *
   * @param {CryptoKey} aesKey
   * @param {CryptoKey} rsaPublicKey
   * @returns {string} base64
   */
  async function wrapAESKey(aesKey, rsaPublicKey) {
    const rawAES  = await crypto.subtle.exportKey('raw', aesKey);
    const wrapped = await crypto.subtle.encrypt(
      { name: 'RSA-OAEP' },
      rsaPublicKey,
      rawAES
    );
    return bufToBase64(wrapped);
  }

  /**
   * Unwrap (decrypt) a wrapped AES session key using the user's RSA private key.
   * Returns a CryptoKey ready for AES-GCM decryption.
   *
   * @param {string}    wrappedKeyB64  base64 from server
   * @param {CryptoKey} rsaPrivateKey
   * @returns {CryptoKey}
   */
  async function unwrapAESKey(wrappedKeyB64, rsaPrivateKey) {
    const rawAES = await crypto.subtle.decrypt(
      { name: 'RSA-OAEP' },
      rsaPrivateKey,
      base64ToBuf(wrappedKeyB64)
    );
    return crypto.subtle.importKey(
      'raw',
      rawAES,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
  }

  /* ── Public API ───────────────────────────────────────────── */

  return {
    generateRSAKeyPair,
    exportPublicKey,
    exportPrivateKey,
    importPublicKey,
    importPrivateKey,
    generateAESKey,
    encryptMessage,
    decryptMessage,
    wrapAESKey,
    unwrapAESKey,
  };
})();
