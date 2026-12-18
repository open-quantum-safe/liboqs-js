/**
 * @fileoverview SLH-DSA-SHAKE-256f signature algorithm implementation
 * @module algorithms/sig/sphincs/slh-dsa-shake-256f
 * @description
 * SLH-DSA-SHAKE-256f is a stateless hash-based signature scheme providing NIST security level 5.
 * This variant uses SHAKE for hashing, is optimized for speed, and uses simple mode.
 *
 * Key features:
 * - Stateless hash-based signatures
 * - Security Level 5 (256-bit classical, quantum-resistant)
 * - SHAKE hash function
 * - Fast signing/verification
 * - FIPS 205 standardized
 *
 * @see {@link https://csrc.nist.gov/pubs/fips/205/final} - FIPS 205: SLH-DSA specification - SPHINCS+ specification
 */

import { LibOQSError, LibOQSInitError, LibOQSOperationError, LibOQSValidationError } from '../../../core/errors.js';
import { isUint8Array } from '../../../core/validation.js';

// Dynamic module loading for cross-runtime compatibility
async function loadModule() {
  const isDeno = typeof Deno !== 'undefined';
  const modulePath = isDeno
    ? `../../../../dist/slh-dsa-shake-256f.deno.js`
    : `../../../../dist/slh-dsa-shake-256f.min.js`;

  const module = await import(modulePath);
  return module.default;
}

/**
 * SLH-DSA-SHAKE-256F-INFO algorithm constants and metadata
 * @type {{readonly name: 'SLH-DSA-SHAKE-256f', readonly identifier: 'SLH_DSA_PURE_SHAKE_256F', readonly type: 'sig', readonly securityLevel: 5, readonly standardized: true, readonly description: string, readonly keySize: {readonly publicKey: 64, readonly secretKey: 128, readonly signature: 49856}}}
 */
export const SLH_DSA_SHAKE_256F_INFO = {
  name: 'SLH-DSA-SHAKE-256f',
  identifier: 'SLH_DSA_PURE_SHAKE_256F',
  type: 'sig',
  securityLevel: 5,
  standardized: true,
  description: 'SLH-DSA-SHAKE-256f hash-based signature (NIST Level 5, 256-bit quantum security, SHAKE, fast, simple)',
  keySize: {
    publicKey: 64,
    secretKey: 128,
    signature: 49856
  }
};

/**
 * Factory function to create a SLH-DSA-SHAKE-256f signature instance
 *
 * @async
 * @function createSlhDsaShake256f
 * @returns {Promise<SlhDsaShake256f>} Initialized SLH-DSA-SHAKE-256f instance
 * @throws {LibOQSInitError} If module initialization fails
 *
 * @example
 * import { createSlhDsaShake256f } from '@oqs/liboqs-js';
 *
 * const sig = await createSlhDsaShake256f();
 * const { publicKey, secretKey } = sig.generateKeyPair();
 * sig.destroy();
 */
export async function createSlhDsaShake256f() {
  const moduleFactory = await loadModule();
  const wasmModule = await moduleFactory();
  wasmModule._OQS_init();

  const algoName = SLH_DSA_SHAKE_256F_INFO.identifier;
  const nameLen = wasmModule.lengthBytesUTF8(algoName);
  const namePtr = wasmModule._malloc(nameLen + 1);
  wasmModule.stringToUTF8(algoName, namePtr, nameLen + 1);

  const sigPtr = wasmModule._OQS_SIG_new(namePtr);
  wasmModule._free(namePtr);

  if (!sigPtr) {
    throw new LibOQSInitError('SLH-DSA-SHAKE-256f', 'Failed to create SIG instance');
  }

  return new SlhDsaShake256f(wasmModule, sigPtr);
}

/**
 * SLH-DSA-SHAKE-256f signature scheme wrapper class
 *
 * @class SlhDsaShake256f
 * @description
 * High-level wrapper for SLH-DSA-SHAKE-256f signature operations. Provides secure key generation,
 * signing, and verification with automatic memory management.
 *
 * Memory Management:
 * - All WASM memory is managed internally
 * - Call destroy() when finished to free resources
 * - Do not use instance after calling destroy()
 *
 * @example
 * const sig = await createSlhDsaShake256f();
 *
 * // Generate keypair
 * const { publicKey, secretKey } = sig.generateKeyPair();
 *
 * // Sign message
 * const message = new TextEncoder().encode('Hello, world!');
 * const signature = sig.sign(message, secretKey);
 *
 * // Verify signature
 * const isValid = sig.verify(message, signature, publicKey);
 *
 * // Cleanup
 * sig.destroy();
 */
export class SlhDsaShake256f {
  /** @type {Object} @private */ #wasmModule;
  /** @type {number} @private */ #sigPtr;
  /** @type {boolean} @private */ #destroyed = false;

  /**
   * @private
   * @constructor
   * @param {Object} wasmModule - Emscripten WASM module
   * @param {number} sigPtr - Pointer to OQS_SIG structure
   */
  constructor(wasmModule, sigPtr) {
    this.#wasmModule = wasmModule;
    this.#sigPtr = sigPtr;
  }

  /**
   * Generate a new SLH-DSA-SHAKE-256f keypair
   *
   * @async
   * @returns {{publicKey: Uint8Array, secretKey: Uint8Array}}
   * @throws {LibOQSError} If instance is destroyed
   * @throws {LibOQSOperationError} If key generation fails
   *
   * @example
   * const { publicKey, secretKey } = sig.generateKeyPair();
   * console.log('Public key:', publicKey.length);  // 64 bytes
   * console.log('Secret key:', secretKey.length);  // 128 bytes
   */
  generateKeyPair() {
    this.#checkDestroyed();

    const publicKey = new Uint8Array(SLH_DSA_SHAKE_256F_INFO.keySize.publicKey);
    const secretKey = new Uint8Array(SLH_DSA_SHAKE_256F_INFO.keySize.secretKey);

    const publicKeyPtr = this.#wasmModule._malloc(publicKey.length);
    const secretKeyPtr = this.#wasmModule._malloc(secretKey.length);

    try {
      const result = this.#wasmModule._OQS_SIG_keypair(this.#sigPtr, publicKeyPtr, secretKeyPtr);

      if (result !== 0) {
        throw new LibOQSOperationError('generateKeyPair', 'SLH-DSA-SHAKE-256f', 'Key generation failed');
      }

      publicKey.set(this.#wasmModule.HEAPU8.subarray(publicKeyPtr, publicKeyPtr + publicKey.length));
      secretKey.set(this.#wasmModule.HEAPU8.subarray(secretKeyPtr, secretKeyPtr + secretKey.length));

      return { publicKey, secretKey };
    } finally {
      this.#wasmModule._free(publicKeyPtr);
      this.#wasmModule._OQS_MEM_secure_free(secretKeyPtr, secretKey.length);
    }
  }

  /**
   * Sign a message using a secret key
   *
   * @async
   * @param {Uint8Array} message - Message to sign (any length)
   * @param {Uint8Array} secretKey - Secret key (128 bytes)
   * @returns {Uint8Array} Signature (49856 bytes)
   * @throws {LibOQSError} If instance is destroyed
   * @throws {LibOQSValidationError} If secret key size is invalid
   * @throws {LibOQSOperationError} If signing fails
   *
   * @example
   * const message = new TextEncoder().encode('Hello, world!');
   * const signature = sig.sign(message, secretKey);
   * console.log('Signature:', signature.length);  // 49856 bytes
   */
  sign(message, secretKey) {
    this.#checkDestroyed();
    this.#validateSecretKey(secretKey);

    const signatureMaxLen = SLH_DSA_SHAKE_256F_INFO.keySize.signature;
    const signature = new Uint8Array(signatureMaxLen);

    const messagePtr = this.#wasmModule._malloc(message.length);
    const secretKeyPtr = this.#wasmModule._malloc(secretKey.length);
    const signaturePtr = this.#wasmModule._malloc(signatureMaxLen);
    const signatureLenPtr = this.#wasmModule._malloc(8);

    try {
      this.#wasmModule.HEAPU8.set(message, messagePtr);
      this.#wasmModule.HEAPU8.set(secretKey, secretKeyPtr);

      const result = this.#wasmModule._OQS_SIG_sign(
        this.#sigPtr,
        signaturePtr,
        signatureLenPtr,
        messagePtr,
        message.length,
        secretKeyPtr
      );

      if (result !== 0) {
        throw new LibOQSOperationError('sign', 'SLH-DSA-SHAKE-256f', 'Signing failed');
      }

      const actualSignatureLen = this.#wasmModule.getValue(signatureLenPtr, 'i32');
      signature.set(this.#wasmModule.HEAPU8.subarray(signaturePtr, signaturePtr + actualSignatureLen));

      return signature.slice(0, actualSignatureLen);
    } finally {
      this.#wasmModule._free(messagePtr);
      this.#wasmModule._OQS_MEM_secure_free(secretKeyPtr, secretKey.length);
      this.#wasmModule._free(signaturePtr);
      this.#wasmModule._free(signatureLenPtr);
    }
  }

  /**
   * Verify a signature using a public key
   *
   * @async
   * @param {Uint8Array} message - Original message (any length)
   * @param {Uint8Array} signature - Signature to verify
   * @param {Uint8Array} publicKey - Public key (64 bytes)
   * @returns {boolean} True if signature is valid, false otherwise
   * @throws {LibOQSError} If instance is destroyed
   * @throws {LibOQSValidationError} If public key or signature size is invalid
   *
   * @example
   * const isValid = sig.verify(message, signature, publicKey);
   * console.log('Signature valid:', isValid);
   */
  verify(message, signature, publicKey) {
    this.#checkDestroyed();
    this.#validatePublicKey(publicKey);
    this.#validateSignature(signature);

    const messagePtr = this.#wasmModule._malloc(message.length);
    const signaturePtr = this.#wasmModule._malloc(signature.length);
    const publicKeyPtr = this.#wasmModule._malloc(publicKey.length);

    try {
      this.#wasmModule.HEAPU8.set(message, messagePtr);
      this.#wasmModule.HEAPU8.set(signature, signaturePtr);
      this.#wasmModule.HEAPU8.set(publicKey, publicKeyPtr);

      const result = this.#wasmModule._OQS_SIG_verify(
        this.#sigPtr,
        messagePtr,
        message.length,
        signaturePtr,
        signature.length,
        publicKeyPtr
      );

      return result === 0;
    } finally {
      this.#wasmModule._free(messagePtr);
      this.#wasmModule._free(signaturePtr);
      this.#wasmModule._free(publicKeyPtr);
    }
  }

  /**
   * Free WASM resources
   *
   * @description
   * Releases all WASM memory associated with this instance.
   * The instance cannot be used after calling destroy().
   *
   * @example
   * sig.destroy();
   * // sig is now unusable
   */
  destroy() {
    if (!this.#destroyed && this.#sigPtr) {
      this.#wasmModule._OQS_SIG_free(this.#sigPtr);
      this.#sigPtr = null;
      this.#destroyed = true;
    }
  }

  /**
   * Enables automatic cleanup via `using` declarations
   * @example
   * using instance = await create...();
   * // automatically cleaned up at end of scope
   */
  [Symbol.dispose]() {
    this.destroy();
  }

  /**
   * Get algorithm information
   *
   * @readonly
   * @returns {typeof SLH_DSA_SHAKE_256F_INFO} Algorithm metadata
   *
   * @example
   * console.log(sig.info.name);           // 'SLH-DSA-SHAKE-256f'
   * console.log(sig.info.securityLevel);  // 5
   * console.log(sig.info.keySize);        // { publicKey: 64, secretKey: 128, signature: 49856 }
   */
  get info() {
    return SLH_DSA_SHAKE_256F_INFO;
  }

  /**
   * @private
   * @throws {LibOQSError} If instance is destroyed
   */
  #checkDestroyed() {
    if (this.#destroyed) {
      throw new LibOQSError('Instance has been destroyed', 'SLH-DSA-SHAKE-256f');
    }
  }

  /**
   * @private
   * @param {Uint8Array} publicKey
   * @throws {LibOQSValidationError} If public key size is invalid
   */
  #validatePublicKey(publicKey) {
    if (!isUint8Array(publicKey) || publicKey.length !== SLH_DSA_SHAKE_256F_INFO.keySize.publicKey) {
      throw new LibOQSValidationError(
        `Invalid public key: expected ${SLH_DSA_SHAKE_256F_INFO.keySize.publicKey} bytes, got ${publicKey?.length ?? 'null'}`,
        'SLH-DSA-SHAKE-256f'
      );
    }
  }

  /**
   * @private
   * @param {Uint8Array} secretKey
   * @throws {LibOQSValidationError} If secret key size is invalid
   */
  #validateSecretKey(secretKey) {
    if (!isUint8Array(secretKey) || secretKey.length !== SLH_DSA_SHAKE_256F_INFO.keySize.secretKey) {
      throw new LibOQSValidationError(
        `Invalid secret key: expected ${SLH_DSA_SHAKE_256F_INFO.keySize.secretKey} bytes, got ${secretKey?.length ?? 'null'}`,
        'SLH-DSA-SHAKE-256f'
      );
    }
  }

  /**
   * @private
   * @param {Uint8Array} signature
   * @throws {LibOQSValidationError} If signature size is invalid
   */
  #validateSignature(signature) {
    if (!isUint8Array(signature) || signature.length === 0 || signature.length > SLH_DSA_SHAKE_256F_INFO.keySize.signature) {
      throw new LibOQSValidationError(
        `Invalid signature: expected 0 < length <= ${SLH_DSA_SHAKE_256F_INFO.keySize.signature} bytes, got ${signature?.length ?? 'null'}`,
        'SLH-DSA-SHAKE-256f'
      );
    }
  }
}
