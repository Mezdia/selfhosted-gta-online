// Generates hardcoded parity vectors for the C++ unit tests from the reference
// JS implementation. Run: node plugin/tools/make-parity-vectors.mjs
// Self-contained since the server tree was removed after porting: RC4Jorby
// below is the verbatim reference stream cipher (server rc4.js), and the
// encryptor/decryptor classes are verbatim ports of GTAEncryption.js minus
// the unused CryptoJS import.

import { deflateRawSync } from 'node:zlib';
import { createHash } from 'node:crypto';

class RC4Jorby {
  constructor(key) {
    this.m_State = Array.from({ length: 256 }, (_, i) => i);
    this.m_X = 0;
    this.m_y = 0;
    let j = 0, x;
    for (let i = 0; i < 256; i++) {
      j = (j + this.m_State[i] + key[i % key.length]) % 256;
      x = this.m_State[i];
      this.m_State[i] = this.m_State[j];
      this.m_State[j] = x;
    }
  }
  encrypt(data) {
    const output = Buffer.alloc(data.length);
    for (let y = 0; y < data.length; y++) {
      this.m_X = (this.m_X + 1) % 256;
      this.m_y = (this.m_y + this.m_State[this.m_X]) % 256;
      const x = this.m_State[this.m_X];
      this.m_State[this.m_X] = this.m_State[this.m_y];
      this.m_State[this.m_y] = x;
      output[y] = data[y] ^ this.m_State[(this.m_State[this.m_X] + this.m_State[this.m_y]) % 256];
    }
    return output;
  }
  decrypt(data) {
    return this.encrypt(data);
  }
}

const PLATFORM_KEYS = {
  PS4: 'C6i91R73oCD3qt1kUh0UIkDTu3Su5Qa7/r74q5ohUj1UxX/yQz7qB8a4y2TXfCMxqJo31tOPuZJMwG3jupDl7rs=',
  PCROS: 'C4pWJwWIKGUxcHd69eGl2AOwH2zrmzZAoQeHfQFcMelybd32QFw9s10px6k0o75XZeB5YsI9Q9TdeuRgdbvKsxc=',
};

function rc4(key, data) {
  let s = [], j = 0, x, res = Buffer.alloc(data.length);
  for (let i = 0; i < 256; i++) s[i] = i;
  for (let i = 0; i < 256; i++) {
    j = (j + s[i] + key[i % key.length]) % 256;
    x = s[i]; s[i] = s[j]; s[j] = x;
  }
  let i = 0; j = 0;
  for (let y = 0; y < data.length; y++) {
    i = (i + 1) % 256;
    j = (j + s[i]) % 256;
    x = s[i]; s[i] = s[j]; s[j] = x;
    res[y] = data[y] ^ s[(s[i] + s[j]) % 256];
  }
  return res;
}

// Verbatim logic of RC4Encryptor from GTAEncryption.js.
class RC4Encryptor {
  constructor(sessionKey = null, platform = 'PCROS') {
    this.platformKey = Buffer.from(PLATFORM_KEYS[platform], 'base64');
    this.rc4key = this.platformKey.slice(1, 33);
    this.xorkey = this.platformKey.slice(33, 49);
    this.hashkey = this.platformKey.slice(49);
    const decryptedXorKey = rc4(this.rc4key, this.xorkey);
    const decrypted_hashkey = rc4(this.rc4key, this.hashkey);
    this.xorkey = decryptedXorKey;
    this.hashkey = decrypted_hashkey;
    this.sessionKey = sessionKey ? Buffer.from(sessionKey, 'base64') : Buffer.alloc(0);
    this.originalKey = Buffer.alloc(16);
    this.encryptedKey = Buffer.alloc(16);
    for (let i = 0; i < this.originalKey.length; i++) {
      this.originalKey[i] = i + 1;
      this.encryptedKey[i] = i + 1;
    }
    for (let i = 0; i < this.encryptedKey.length; i++) {
      this.encryptedKey[i] ^= this.xorkey[i];
    }
    if (sessionKey) {
      for (let i = 0; i < this.encryptedKey.length; i++) {
        this.encryptedKey[i] ^= this.sessionKey[i];
      }
    }
  }

  encrypt(rawData) {
    const rawDataBuffer = Buffer.from(rawData, 'utf-8');
    let fullBuffer = Buffer.concat([this.encryptedKey]);
    const RC4 = new RC4Jorby(this.originalKey);
    const blockSize = 1024;
    let blockBuffer = Buffer.alloc(4);
    blockBuffer.writeInt32BE(blockSize, 0);
    const encryptedBlockBuffer = RC4.encrypt(blockBuffer);
    fullBuffer = Buffer.concat([fullBuffer, encryptedBlockBuffer]);
    for (let i = 0; i < rawDataBuffer.length; i += blockSize) {
      let block;
      if (rawDataBuffer.length < blockSize) {
        block = rawDataBuffer.slice(i);
      } else {
        block = rawDataBuffer.slice(i, i + blockSize);
      }
      const encryptedBlock = RC4.encrypt(block);
      const sha1Hash = createHash('sha1');
      sha1Hash.update(encryptedBlock);
      sha1Hash.update(this.hashkey);
      const digest = sha1Hash.digest();
      fullBuffer = Buffer.concat([fullBuffer, encryptedBlock, digest]);
    }
    return fullBuffer;
  }
}

// Verbatim logic of RC4Decryptor from GTAEncryption.js.
class RC4Decryptor {
  constructor(encryptedData, sessionKey = null, platform = 'PCROS') {
    this.encryptedData = encryptedData;
    this.platformKey = Buffer.from(PLATFORM_KEYS[platform], 'base64');
    this.rc4key = this.platformKey.slice(1, 33);
    this.xorkey = this.platformKey.slice(33, 49);
    this.hashkey = this.platformKey.slice(49);
    const decryptedXorKey = rc4(this.rc4key, this.xorkey);
    const decrypted_hashkey = rc4(this.rc4key, this.hashkey);
    this.xorkey = decryptedXorKey;
    this.hashkey = decrypted_hashkey;
    this.sessionKey = sessionKey ? Buffer.from(sessionKey, 'base64') : Buffer.alloc(0);
    this.key = encryptedData.slice(0, 16);
    for (let i = 0; i < this.key.length; i++) {
      this.key[i] ^= this.xorkey[i];
    }
    if (sessionKey) {
      for (let i = 0; i < this.key.length; i++) {
        this.key[i] ^= this.sessionKey[i];
      }
    }
  }

  decrypt() {
    const encryptedData = this.encryptedData.subarray(16, this.encryptedData.length - 20);
    const RC4 = new RC4Jorby(this.key);
    return RC4.decrypt(encryptedData);
  }
}

const hex = (buf) => buf.toString('hex').replace(/(..)/g, '$1 ').trim();
const b64 = (buf) => buf.toString('base64');

// ---- Vector 1: RC4 round trip, PS4, with session key (response encryption) ----
const sessionKeyBytes = Buffer.alloc(18);
for (let i = 0; i < 18; i++) sessionKeyBytes[i] = (i * 7 + 3) & 0xFF;
const sessionKey = sessionKeyBytes.toString('base64');

const responsePlaintext =
  '<?xml version="1.0" encoding="UTF-8"?><Result><Status>1</Status><Nickname>ParityPlayer</Nickname>' +
  '<SessionKey>ABcDeFgHiJkLmNoPqRsT</SessionKey><PosixTime>1762900000</PosixTime></Result>';

const encWithSession = new RC4Encryptor(sessionKey, 'PS4').encrypt(responsePlaintext);

// ---- Vector 2: RC4 round trip without session key (login request shape) ----
const requestPlaintext = 'issuerId=AB12CD34EF567890&authCode=LSO-TEST-CODE-0001&gameVersion=1.57';
const encNoSession = new RC4Encryptor(null, 'PS4').encrypt(requestPlaintext);
// The reference decryptor mutates the first 16 bytes of its input (Buffer.slice
// aliases the wire), so decrypt a copy to keep the printed vector pristine.
const decNoSession = new RC4Decryptor(Buffer.from(encNoSession), null, 'PS4').decrypt();

// ---- Vector 3: PCROS platform ----
const encPcros = new RC4Encryptor(sessionKey, 'PCROS').encrypt(requestPlaintext);

// ---- Vector 4: stats packed buffer -> deflateRaw -> writeStats data field ----
function packedStatsBuffer() {
  const int64 = [
    { id: 1314069208, value: 1762900000n },
    { id: 452366482, value: -12n },
  ];
  const int32 = [
    { id: 2172722813, value: 100000 },
    { id: 648625232, value: 42 },
  ];
  const floats = [
    { id: 2834953823, value: 3.14 },
    { id: 1426771636, value: -0.5 },
  ];
  const out = [];
  const push16 = (v) => { out.push((v >> 8) & 0xFF, v & 0xFF); };
  const push32 = (v) => { out.push((v >>> 24) & 0xFF, (v >>> 16) & 0xFF, (v >>> 8) & 0xFF, v & 0xFF); };
  const push64 = (v) => { const bi = BigInt.asIntN(64, v); for (let s = 56n; s >= 0n; s -= 8n) out.push(Number((bi >> s) & 0xFFn)); };
  push16(int64.length); push16(int32.length); push16(floats.length);
  for (const s of int64) { push32(s.id); push64(BigInt(s.value)); }
  for (const s of int32) { push32(s.id); push32(Number(BigInt.asIntN(32, BigInt(s.value))) >>> 0); }
  for (const s of floats) { push32(s.id); const b = Buffer.alloc(4); b.writeFloatBE(s.value, 0); out.push(...b); }
  return Buffer.from(out);
}

const packed = packedStatsBuffer();
const deflated = deflateRawSync(packed);
const dataField = Buffer.concat([Buffer.from([0x01]), deflated]); // decompressStats skips byte 0

// ---- Vector 5: StatsWriter format (readStatsByGroups response) ----
function statsWriterBytes(entries) {
  const out = [];
  for (const e of entries) {
    push32(out, Number(BigInt(e.id)) >>> 0);
    out.push(e.type);
    if (e.type === 0) push64(out, BigInt(e.value));
    else if (e.type === 4) push32(out, Number(BigInt.asIntN(32, BigInt(e.value))) >>> 0);
    else if (e.type === 3) { const b = Buffer.alloc(4); b.writeFloatBE(e.value, 0); out.push(...b); }
  }
  return Buffer.from(out);
}
function push16(out, v) { out.push((v >> 8) & 0xFF, v & 0xFF); }
function push32(out, v) { out.push((v >>> 24) & 0xFF, (v >>> 16) & 0xFF, (v >>> 8) & 0xFF, v & 0xFF); }
function push64(out, v) { const bi = BigInt.asIntN(64, BigInt(v)); for (let s = 56n; s >= 0n; s -= 8n) out.push(Number((bi >> s) & 0xFFn)); }

const writerEntries = [
  { id: 1314069208, type: 0, value: 1762900000 },
  { id: 2172722813, type: 4, value: 100000 },
  { id: 2834953823, type: 3, value: 3.14 },
];
const writerBase64 = statsWriterBytes(writerEntries).toString('base64');

// ---- Vector 6: writeStatsOnlyValues (readStatsByGamer2 response) ----
const onlyValuesEntries = [
  { type: 4, value: 123456 },
  { type: 3, value: -2.5 },
  { type: 0, value: 9999999999 },
];
const onlyValuesBytes = (() => {
  const out = [];
  for (const e of onlyValuesEntries) {
    out.push(e.type);
    if (e.type === 0) push64(out, BigInt(e.value));
    else if (e.type === 4) push32(out, Number(BigInt.asIntN(32, BigInt(e.value))) >>> 0);
    else if (e.type === 3) { const b = Buffer.alloc(4); b.writeFloatBE(e.value, 0); out.push(...b); }
  }
  return Buffer.from(out);
})();
const onlyValuesBase64 = onlyValuesBytes.toString('base64');

// ---- Vector 7: statsIds (readStatsByGamer2 request) ----
const statsIdsB64 = Buffer.from([0x81, 0xf1, 0x26, 0x60, 0x4e, 0x49, 0xe4, 0x92]).toString('base64');

console.log('=== RC4 PS4 sessionKey ===');
console.log('sessionKeyB64: ' + sessionKey);
console.log('plaintext: ' + responsePlaintext);
console.log('wireHex: ' + hex(encWithSession));
console.log('--- no-session request ---');
console.log('plaintext: ' + requestPlaintext);
console.log('wireHex: ' + hex(encNoSession));
console.log('roundtrip: ' + decNoSession.toString('utf-8'));
console.log('--- pcros ---');
console.log('wireHex: ' + hex(encPcros));
console.log('--- stats ---');
console.log('packedHex: ' + hex(packed));
console.log('dataFieldB64: ' + b64(dataField));
console.log('dataFieldHex: ' + hex(dataField));
console.log('writerBase64: ' + writerBase64);
console.log('onlyValuesBase64: ' + onlyValuesBase64);
console.log('statsIdsB64: ' + statsIdsB64);
