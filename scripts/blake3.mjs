// Minimal pure-JS BLAKE3 implementation (32-byte digest, default hash mode).
// Used by scripts/bundle.mjs to precompute Cloudflare Workers Static Assets hashes
// identically to Wrangler without adding extra npm dependencies.

const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const BLOCK_LEN = 64;
const CHUNK_LEN = 1024;
const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;

const STATE = new Uint32Array(16);
const MSG = new Uint32Array(16);
const NEXT_MSG = new Uint32Array(16);

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

function g(a, b, c, d, mx, my) {
  STATE[a] = (STATE[a] + STATE[b] + mx) >>> 0;
  STATE[d] = rotr(STATE[d] ^ STATE[a], 16);
  STATE[c] = (STATE[c] + STATE[d]) >>> 0;
  STATE[b] = rotr(STATE[b] ^ STATE[c], 12);
  STATE[a] = (STATE[a] + STATE[b] + my) >>> 0;
  STATE[d] = rotr(STATE[d] ^ STATE[a], 8);
  STATE[c] = (STATE[c] + STATE[d]) >>> 0;
  STATE[b] = rotr(STATE[b] ^ STATE[c], 7);
}

function round() {
  g(0, 4, 8, 12, MSG[0], MSG[1]);
  g(1, 5, 9, 13, MSG[2], MSG[3]);
  g(2, 6, 10, 14, MSG[4], MSG[5]);
  g(3, 7, 11, 15, MSG[6], MSG[7]);
  g(0, 5, 10, 15, MSG[8], MSG[9]);
  g(1, 6, 11, 12, MSG[10], MSG[11]);
  g(2, 7, 8, 13, MSG[12], MSG[13]);
  g(3, 4, 9, 14, MSG[14], MSG[15]);
}

function permute() {
  for (let i = 0; i < 16; i++) NEXT_MSG[i] = MSG[MSG_PERM[i]];
  MSG.set(NEXT_MSG);
}

function compress(cv, blockWords, counter, blockLen, flags) {
  STATE[0] = cv[0];
  STATE[1] = cv[1];
  STATE[2] = cv[2];
  STATE[3] = cv[3];
  STATE[4] = cv[4];
  STATE[5] = cv[5];
  STATE[6] = cv[6];
  STATE[7] = cv[7];
  STATE[8] = IV[0];
  STATE[9] = IV[1];
  STATE[10] = IV[2];
  STATE[11] = IV[3];
  STATE[12] = counter >>> 0;
  STATE[13] = Math.floor(counter / 0x100000000) >>> 0;
  STATE[14] = blockLen >>> 0;
  STATE[15] = flags >>> 0;

  MSG.set(blockWords);
  for (let r = 0; r < 7; r++) {
    round();
    if (r < 6) permute();
  }

  const out = new Uint32Array(16);
  for (let i = 0; i < 8; i++) {
    out[i] = (STATE[i] ^ STATE[i + 8]) >>> 0;
    out[i + 8] = (STATE[i + 8] ^ cv[i]) >>> 0;
  }
  return out;
}

function bytesToWords(bytes, offset, len) {
  const words = new Uint32Array(16);
  const end = offset + len;
  let w = 0;
  let i = offset;
  while (i + 4 <= end) {
    words[w++] =
      (bytes[i] | (bytes[i + 1] << 8) | (bytes[i + 2] << 16) | (bytes[i + 3] << 24)) >>> 0;
    i += 4;
  }
  if (i < end) {
    let last = 0;
    let shift = 0;
    while (i < end) {
      last |= bytes[i++] << shift;
      shift += 8;
    }
    words[w] = last >>> 0;
  }
  return words;
}

function parentOutput(leftCv, rightCv) {
  const blockWords = new Uint32Array(16);
  blockWords.set(leftCv, 0);
  blockWords.set(rightCv, 8);
  return { cv: IV, blockWords, counter: 0, blockLen: BLOCK_LEN, flags: PARENT };
}

function outputCv(output) {
  return compress(output.cv, output.blockWords, output.counter, output.blockLen, output.flags).subarray(0, 8);
}

function outputRootHex(output) {
  const words = compress(output.cv, output.blockWords, output.counter, output.blockLen, output.flags | ROOT);
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    const w = words[i];
    bytes[i * 4] = w & 0xff;
    bytes[i * 4 + 1] = (w >>> 8) & 0xff;
    bytes[i * 4 + 2] = (w >>> 16) & 0xff;
    bytes[i * 4 + 3] = (w >>> 24) & 0xff;
  }
  return Buffer.from(bytes).toString('hex');
}

function compressChunk(bytes, start, len, chunkCounter) {
  let cv = IV;
  let offset = start;
  let remaining = len;
  let blockIndex = 0;

  while (remaining > BLOCK_LEN) {
    const words = bytesToWords(bytes, offset, BLOCK_LEN);
    const flags = blockIndex === 0 ? CHUNK_START : 0;
    cv = compress(cv, words, chunkCounter, BLOCK_LEN, flags).subarray(0, 8);
    offset += BLOCK_LEN;
    remaining -= BLOCK_LEN;
    blockIndex++;
  }

  const words = bytesToWords(bytes, offset, remaining);
  const flags = (blockIndex === 0 ? CHUNK_START : 0) | CHUNK_END;
  return { cv, blockWords: words, counter: chunkCounter, blockLen: remaining, flags };
}

/** Computes the 64-character lowercase hex BLAKE3 digest of a Buffer / Uint8Array / UTF-8 string. */
export function blake3Hex(input) {
  const bytes = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  if (bytes.length <= CHUNK_LEN) {
    return outputRootHex(compressChunk(bytes, 0, bytes.length, 0));
  }

  const cvStack = [];
  let offset = 0;
  let chunkCounter = 0;

  while (bytes.length - offset > CHUNK_LEN) {
    let cv = outputCv(compressChunk(bytes, offset, CHUNK_LEN, chunkCounter));
    offset += CHUNK_LEN;
    chunkCounter++;

    let totalChunks = chunkCounter;
    while ((totalChunks & 1) === 0) {
      cv = outputCv(parentOutput(cvStack.pop(), cv));
      totalChunks = Math.floor(totalChunks / 2);
    }
    cvStack.push(cv);
  }

  let output = compressChunk(bytes, offset, bytes.length - offset, chunkCounter);
  while (cvStack.length > 0) {
    output = parentOutput(cvStack.pop(), outputCv(output));
  }
  return outputRootHex(output);
}
