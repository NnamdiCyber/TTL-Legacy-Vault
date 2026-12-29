// P-256 (secp256r1) curve order N and half-order N/2 for low-S normalization.
// Soroban's `env.crypto().secp256r1_verify` requires low-S normalized signatures.
const P256_ORDER = BigInt(
  '0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551'
);
const P256_HALF_ORDER = P256_ORDER >> 1n;

export interface RegisteredPasskey {
  credentialId: string;
  publicKeyHex: string; // 65-byte uncompressed SEC-1 hex (starts with 04)
}

export interface SignedPasskeyAssertion {
  signature: Uint8Array; // 64-byte raw r || s (low-S)
  authenticatorData: Uint8Array;
  clientDataJSON: Uint8Array;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) {
    throw new Error('Invalid hex string length');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(b64url: string): Uint8Array {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  const bin = atob(b64 + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let res = 0n;
  for (let i = 0; i < bytes.length; i++) {
    res = (res << 8n) | BigInt(bytes[i]);
  }
  return res;
}

function bigIntTo32Bytes(value: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let v = value;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/**
 * Extract the 65-byte uncompressed SEC-1 P-256 public key (0x04 || x || y)
 * from a SubjectPublicKeyInfo (SPKI) DER byte array returned by
 * `AuthenticatorAttestationResponse.getPublicKey()`.
 */
export function spkiToSec1Uncompressed(spki: Uint8Array): Uint8Array {
  if (spki.length < 65) {
    throw new Error('SPKI public key too short');
  }
  // Standard P-256 SPKI DER is 91 bytes: 26-byte header + 65-byte 0x04||x||y
  const candidate = spki.slice(spki.length - 65);
  if (candidate[0] !== 0x04) {
    throw new Error('Expected uncompressed SEC-1 P-256 point (0x04 prefix)');
  }
  return candidate;
}

/**
 * Convert an ASN.1 DER-encoded ECDSA P-256 signature into a 64-byte raw
 * `r || s` signature with low-S normalization.
 */
export function derToRaw64LowS(der: Uint8Array): Uint8Array {
  if (der.length < 8 || der[0] !== 0x30) {
    throw new Error('Invalid DER signature sequence');
  }
  let offset = 2;
  // Handle long-form length if present
  if ((der[1] & 0x80) !== 0) {
    const lenBytes = der[1] & 0x7f;
    offset = 2 + lenBytes;
  }
  if (der[offset] !== 0x02) {
    throw new Error('Expected INTEGER tag for r');
  }
  const rLen = der[offset + 1];
  const rBytes = der.slice(offset + 2, offset + 2 + rLen);
  offset = offset + 2 + rLen;

  if (der[offset] !== 0x02) {
    throw new Error('Expected INTEGER tag for s');
  }
  const sLen = der[offset + 1];
  const sBytes = der.slice(offset + 2, offset + 2 + sLen);

  const r = bytesToBigInt(rBytes);
  let s = bytesToBigInt(sBytes);
  if (s > P256_HALF_ORDER) {
    s = P256_ORDER - s;
  }

  const out = new Uint8Array(64);
  out.set(bigIntTo32Bytes(r), 0);
  out.set(bigIntTo32Bytes(s), 32);
  return out;
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    typeof navigator.credentials !== 'undefined'
  );
}

/**
 * Create a new ES256 (P-256 / secp256r1) Passkey in the browser and return its
 * credential ID and 65-byte uncompressed SEC-1 public key.
 */
export async function registerPasskey(label: string): Promise<RegisteredPasskey> {
  if (!isWebAuthnSupported()) {
    throw new Error('WebAuthn / Passkeys are not supported in this browser');
  }

  const challenge = new Uint8Array(32);
  crypto.getRandomValues(challenge);
  const userId = new Uint8Array(16);
  crypto.getRandomValues(userId);

  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: 'TTL-Legacy Vault' },
      user: {
        id: userId,
        name: label || 'vault-owner',
        displayName: label || 'Vault Owner',
      },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }], // ES256 (secp256r1)
      authenticatorSelection: {
        userVerification: 'preferred',
        residentKey: 'preferred',
      },
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error('Passkey registration was cancelled');
  }

  const response = cred.response as AuthenticatorAttestationResponse;
  const spkiBuffer = response.getPublicKey?.();
  if (!spkiBuffer) {
    throw new Error('Browser did not return SPKI public key');
  }

  const sec1 = spkiToSec1Uncompressed(new Uint8Array(spkiBuffer));
  return {
    credentialId: bytesToBase64Url(new Uint8Array(cred.rawId)),
    publicKeyHex: bytesToHex(sec1),
  };
}

/**
 * Sign a 32-byte on-chain challenge using the user's Passkey.
 */
export async function signChallengeWithPasskey(
  challengeBytes: Uint8Array,
  credentialId?: string
): Promise<SignedPasskeyAssertion> {
  if (!isWebAuthnSupported()) {
    throw new Error('WebAuthn / Passkeys are not supported in this browser');
  }

  const allowCredentials: PublicKeyCredentialDescriptor[] | undefined = credentialId
    ? [
        {
          type: 'public-key',
          id: base64UrlToBytes(credentialId).buffer as ArrayBuffer,
        },
      ]
    : undefined;

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: challengeBytes.buffer.slice(
        challengeBytes.byteOffset,
        challengeBytes.byteOffset + challengeBytes.byteLength
      ) as ArrayBuffer,
      allowCredentials,
      userVerification: 'preferred',
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error('Passkey assertion was cancelled');
  }

  const resp = assertion.response as AuthenticatorAssertionResponse;
  return {
    signature: derToRaw64LowS(new Uint8Array(resp.signature)),
    authenticatorData: new Uint8Array(resp.authenticatorData),
    clientDataJSON: new Uint8Array(resp.clientDataJSON),
  };
}
