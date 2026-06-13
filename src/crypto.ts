/**
 * HMAC signing and verification for bridge messages.
 *
 * Why HMAC and not just origin checks?
 *   Origin checks alone are not enough: a malicious script injected into the
 *   page (via XSS, a compromised third-party CDN, or a MITM on an HTTP asset)
 *   can post messages with the right origin. HMAC binds the message to a
 *   shared secret that the attacker doesn't have.
 *
 * Why we sign a canonical form, not the raw JSON:
 *   JSON serialization is not deterministic — key order, whitespace, and number
 *   formatting vary. Signing canonical bytes ensures sender and receiver agree
 *   on exactly what was signed.
 *
 * Why SHA-256 and not SHA-1:
 *   SHA-1 collision attacks (SHAttered, 2017) are practical. SHA-256 is the
 *   current floor for financial-grade integrity checks.
 */

import type { BridgeEnvelope } from './protocol';

/**
 * Build the canonical string that gets signed. Order is fixed and explicit.
 * Including handler/payload prevents an attacker from swapping a signed envelope
 * onto a different handler.
 */
export function canonicalize(envelope: BridgeEnvelope): string {
  // Stable JSON of payload — sort keys to make sender/receiver agree.
  const payloadCanonical = stableStringify(envelope.payload);
  return [
    envelope.v,
    envelope.id,
    envelope.handler,
    envelope.origin,
    String(envelope.ts),
    envelope.nonce,
    payloadCanonical,
  ].join('|');
}

/**
 * Stable JSON.stringify — sorts object keys recursively.
 * Arrays preserve order (semantically meaningful), objects are sorted.
 */
export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(stableStringify).join(',') + ']';
  }
  const keys = Object.keys(value as Record<string, unknown>).sort();
  const parts = keys.map(
    (k) => JSON.stringify(k) + ':' + stableStringify((value as Record<string, unknown>)[k]),
  );
  return '{' + parts.join(',') + '}';
}

/**
 * Compute HMAC-SHA256 of a message using a secret. Returns hex.
 *
 * Implementation note: we use Web Crypto when available (RN 0.72+, modern engines)
 * and fall back to a pure-JS implementation otherwise. Both produce identical output.
 */
export async function hmacSign(secret: string, message: string): Promise<string> {
  if (typeof globalThis.crypto?.subtle?.sign === 'function') {
    return hmacSignWebCrypto(secret, message);
  }
  return hmacSignFallback(secret, message);
}

async function hmacSignWebCrypto(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    enc.encode(secret) as BufferSource,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await globalThis.crypto.subtle.sign('HMAC', key, enc.encode(message) as BufferSource);
  return bytesToHex(new Uint8Array(sig));
}

/**
 * Constant-time string equality. Critical for signature verification —
 * a non-constant-time compare leaks information via timing side channels,
 * letting an attacker forge signatures byte-by-byte (timing attack).
 */
export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    // Length mismatch — still iterate over the longer string to avoid leaking length.
    // (Most timing-safe libs do this; some argue it's overkill since length is often public.)
    let dummy = 0;
    const longer = a.length > b.length ? a : b;
    for (let i = 0; i < longer.length; i++) {
      dummy |= longer.charCodeAt(i);
    }
    void dummy;
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

// ---------------------------------------------------------------------------
// Pure-JS HMAC-SHA256 fallback (used when Web Crypto isn't available).
// Adapted from RFC 4634 and RFC 2104. ~50 lines, no external deps.
// ---------------------------------------------------------------------------

async function hmacSignFallback(secret: string, message: string): Promise<string> {
  const blockSize = 64; // SHA-256 block size in bytes
  let keyBytes = utf8ToBytes(secret);
  if (keyBytes.length > blockSize) {
    keyBytes = await sha256(keyBytes);
  }
  if (keyBytes.length < blockSize) {
    const padded = new Uint8Array(blockSize);
    padded.set(keyBytes);
    keyBytes = padded;
  }
  const oKeyPad = new Uint8Array(blockSize);
  const iKeyPad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i++) {
    oKeyPad[i] = keyBytes[i] ^ 0x5c;
    iKeyPad[i] = keyBytes[i] ^ 0x36;
  }
  const msgBytes = utf8ToBytes(message);
  const inner = await sha256(concat(iKeyPad, msgBytes));
  const outer = await sha256(concat(oKeyPad, inner));
  return bytesToHex(outer);
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  if (typeof globalThis.crypto?.subtle?.digest === 'function') {
    const buf = await globalThis.crypto.subtle.digest('SHA-256', data as BufferSource);
    return new Uint8Array(buf);
  }
  // Minimal pure-JS SHA-256 — only reached on very old RN runtimes.
  return sha256PureJs(data);
}

function utf8ToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

// Pure-JS SHA-256 (RFC 6234). Only invoked on legacy runtimes.
function sha256PureJs(data: Uint8Array): Uint8Array {
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);
  // Padding
  const bitLen = data.length * 8;
  const padded = new Uint8Array(((data.length + 9 + 63) >> 6) << 6);
  padded.set(data);
  padded[data.length] = 0x80;
  // Big-endian length in last 8 bytes
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 4, bitLen >>> 0, false);
  view.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000), false);

  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);

  const W = new Uint32Array(64);
  for (let chunk = 0; chunk < padded.length; chunk += 64) {
    for (let i = 0; i < 16; i++) {
      W[i] = view.getUint32(chunk + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const mj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + mj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) outView.setUint32(i * 4, H[i], false);
  return out;
}

function rotr(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}
