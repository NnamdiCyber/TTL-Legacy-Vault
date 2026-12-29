import {
  bytesToBase64Url,
  base64UrlToBytes,
  bytesToHex,
  hexToBytes,
  derToRaw64LowS,
  spkiToSec1Uncompressed,
} from '../lib/passkey';

describe('passkey helpers', () => {
  test('hex and base64url roundtrip', () => {
    const input = new Uint8Array([0, 1, 2, 250, 251, 255]);
    const hex = bytesToHex(input);
    expect(hex).toBe('000102fafbff');
    expect(hexToBytes(hex)).toEqual(input);

    const b64 = bytesToBase64Url(input);
    expect(b64).not.toContain('=');
    expect(base64UrlToBytes(b64)).toEqual(input);
  });

  test('spkiToSec1Uncompressed extracts 65-byte 0x04 point', () => {
    const spki = new Uint8Array(91);
    spki[26] = 0x04;
    spki[90] = 0xab;
    const sec1 = spkiToSec1Uncompressed(spki);
    expect(sec1.length).toBe(65);
    expect(sec1[0]).toBe(0x04);
    expect(sec1[64]).toBe(0xab);
  });

  test('derToRaw64LowS converts DER signature and normalizes high-S to low-S', () => {
    // r = 32 bytes of 0x01, s = P-256 order - 1 (high-S, should normalize to 1)
    const r = new Uint8Array(32).fill(0x01);
    const highS = new Uint8Array([
      0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
      0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x50, // N - 1
    ]);
    // DER sequence: 0x30 <len> 0x02 0x20 <r> 0x02 0x21 0x00 <highS>
    const der = new Uint8Array(2 + 2 + 32 + 3 + 32);
    der[0] = 0x30;
    der[1] = der.length - 2;
    der[2] = 0x02;
    der[3] = 32;
    der.set(r, 4);
    der[36] = 0x02;
    der[37] = 33;
    der[38] = 0x00;
    der.set(highS, 39);

    const raw = derToRaw64LowS(der);
    expect(raw.length).toBe(64);
    expect(raw.slice(0, 32)).toEqual(r);
    // N - (N - 1) === 1
    const expectedLowS = new Uint8Array(32);
    expectedLowS[31] = 1;
    expect(raw.slice(32, 64)).toEqual(expectedLowS);
  });
});
