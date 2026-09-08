/**
 * ENCRYPTED-FILE-FORMAT.md conformance: the document's Section 11 vectors
 * against the reference codec, and an independent writer/reader written
 * from the document alone (Sections 7 and 8) against the reference codec in
 * both directions. The vectors below are verbatim from the document, and a
 * test asserts that the document still contains them.
 */
import { describe, expect, it } from 'vitest';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { Readable } from 'node:stream';
import {
  brotliCompressSync,
  brotliDecompressSync,
  deflateSync,
  gunzipSync,
  gzipSync,
  inflateSync,
} from 'node:zlib';
import { encryptTrde } from '../src/trde-encrypt';
import { decryptTrdeToBuffer, decryptTrdeToStream } from '../src/trde-decrypt';
import type { CompressionName } from '../src/trde';

const DOC = resolve(__dirname, '..', 'ENCRYPTED-FILE-FORMAT.md');

// Section 11: the shared key, IV, and text content.
const KEY = Buffer.from('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex');
const IV = Buffer.from('a0a1a2a3a4a5a6a7a8a9aaab', 'hex');
const JWK = { kty: 'oct', k: KEY.toString('base64url'), alg: 'A256GCM' };
const TEXT = Buffer.from('The quick brown fox jumps over the lazy dog.\n', 'utf8');

const COMP_NAMES: CompressionName[] = ['none', 'deflate', 'gzip', 'brotli'];

/** Section 11 vectors (container hex verbatim from the document). */
const VECTORS: { section: string; comp: number; content: Buffer; container: string }[] = [
  {
    section: '11.1',
    comp: 0,
    content: Buffer.alloc(0),
    container: '545244450101000ca0a1a2a3a4a5a6a7a8a9aaabb2bffa45a3c2f9489b3bf51b46d9a49b',
  },
  {
    section: '11.2',
    comp: 0,
    content: TEXT,
    container:
      '545244450101000ca0a1a2a3a4a5a6a7a8a9aaabb270190d34be6bdc0945e5a1680daefe16c32130f8c22f1c' +
      'ef2e49f01ad95575ba136793ce582a1d3bf363e6038c9702f9408faeaac3c0df3a05d49c6a',
  },
  {
    section: '11.3',
    comp: 1,
    content: TEXT,
    container:
      '545244450101010ca0a1a2a3a4a5a6a7a8a9aaab9e8477e40d9e2a93af2949854f500af1bfff11db3de78a46' +
      '51230ed0b7843e2c805e46b5480605687538e06fe20b82f93ced565ab01a7af520a97c0f0cf93d3e2545d25b',
  },
  {
    section: '11.4',
    comp: 2,
    content: TEXT,
    container:
      '545244450101020ca0a1a2a3a4a5a6a7a8a9aaabf993742d45cb02bf62768c1a4f2fe8f2bde09746da9d8843' +
      '535d6e4dd0fbbd2b1f5b6fa9670d18100db40582ee5ed5ac6dbfa2ef89a11b7e2b925bb5897085b0d9356553' +
      '5a1f1b23989a9f9e621c5ba8',
  },
  {
    section: '11.5',
    comp: 3,
    content: TEXT,
    container:
      '545244450101030ca0a1a2a3a4a5a6a7a8a9aaabed0efc792dae22ce170ce4b82718b2b107c27976fdcf6206' +
      'e96356f55fc40364a0563397ca023f5c25e524ac661dadf344c0f288e1a78cee9c2d948bade2dd0947',
  },
];

async function collect(stream: Readable): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) {
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks);
}

// ---------------------------------------------------------------------------
// An implementation written from the document alone: no imports from src.
// ---------------------------------------------------------------------------

/** Section 6 / 4.4: one complete stream of the named format. */
function compress(comp: number, content: Buffer): Buffer {
  switch (comp) {
    case 0:
      return content;
    case 1:
      return deflateSync(content); // zlib format (RFC 1950), not raw
    case 2:
      return gzipSync(content);
    case 3:
      return brotliCompressSync(content);
    default:
      throw new Error(`unsupported comp ${comp}`);
  }
}

function decompress(comp: number, payload: Buffer): Buffer {
  switch (comp) {
    case 0:
      return payload;
    case 1:
      return inflateSync(payload);
    case 2:
      return gunzipSync(payload);
    case 3:
      return brotliDecompressSync(payload);
    default:
      throw new Error(`unsupported comp ${comp}`);
  }
}

/** Section 7 (with an injectable IV so the deterministic vectors can be reproduced). */
function specWrite(content: Buffer, key: Buffer, comp: number, iv: Buffer): Buffer {
  const header = Buffer.concat([
    Buffer.from('TRDE', 'ascii'),
    Buffer.from([0x01, 0x01, comp, iv.length]),
    iv,
  ]);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(header);
  const payload = compress(comp, content);
  const ciphertext = Buffer.concat([cipher.update(payload), cipher.final()]);
  return Buffer.concat([header, ciphertext, cipher.getAuthTag()]);
}

/** Section 8, steps 1–7. Throws on every rejection the document requires. */
function specRead(container: Buffer, key: Buffer): Buffer {
  if (container.length < 8) throw new Error('truncated: short fixed header');
  if (container.subarray(0, 4).toString('ascii') !== 'TRDE') throw new Error('bad magic');
  if (container[4] !== 0x01) throw new Error(`unsupported version ${container[4]}`);
  if (container[5] !== 0x01) throw new Error(`unsupported enc ${container[5]}`);
  const comp = container[6] as number;
  if (comp > 3) throw new Error(`unsupported comp ${comp}`);
  const ivlen = container[7] as number;
  if (ivlen === 0) throw new Error('zero ivlen');
  const hlen = 8 + ivlen;
  if (container.length < hlen + 16) throw new Error('truncated: missing IV or tag');
  const header = container.subarray(0, hlen);
  const decipher = createDecipheriv('aes-256-gcm', key, container.subarray(8, hlen));
  decipher.setAAD(header);
  decipher.setAuthTag(container.subarray(container.length - 16));
  const payload = Buffer.concat([
    decipher.update(container.subarray(hlen, container.length - 16)),
    decipher.final(),
  ]);
  return decompress(comp, payload);
}

/** Section 4 header checks shared by several tests. */
function expectSpecHeader(container: Buffer, comp: number): void {
  expect(container.subarray(0, 4).toString('ascii')).toBe('TRDE');
  expect(container[4]).toBe(0x01);
  expect(container[5]).toBe(0x01);
  expect(container[6]).toBe(comp);
  expect(container[7]).toBe(12);
  expect(container.length).toBeGreaterThanOrEqual(36);
}

describe('ENCRYPTED-FILE-FORMAT.md: Section 11 vectors', () => {
  it('the document still contains the key, IV, and every container verbatim', () => {
    // The document wraps hex at 64 columns; removing whitespace joins the lines.
    const doc = readFileSync(DOC, 'utf8').replace(/\s+/g, '');
    expect(doc).toContain(KEY.toString('hex'));
    expect(doc).toContain(IV.toString('hex'));
    expect(doc).toContain(TEXT.toString('hex'));
    for (const v of VECTORS) {
      expect(doc, `vector ${v.section}`).toContain(v.container);
    }
  });

  it('every vector decrypts to its content with the reference reader', async () => {
    for (const v of VECTORS) {
      const container = Buffer.from(v.container, 'hex');
      expectSpecHeader(container, v.comp);
      expect(container.subarray(8, 20)).toEqual(IV);
      expect(await decryptTrdeToBuffer(container, JWK), v.section).toEqual(v.content);
      expect(await collect(await decryptTrdeToStream(container, JWK)), v.section).toEqual(v.content);
    }
  });

  it('every vector decrypts with a reader written from the document', () => {
    for (const v of VECTORS) {
      expect(specRead(Buffer.from(v.container, 'hex'), KEY), v.section).toEqual(v.content);
    }
  });

  it('11.1 and 11.2 are reproduced byte-for-byte by a writer written from the document', () => {
    for (const v of VECTORS.filter((x) => x.comp === 0)) {
      expect(specWrite(v.content, KEY, 0, IV).toString('hex'), v.section).toBe(v.container);
      // Section 4.9: container = 36 + N with comp 0.
      expect(v.container.length / 2).toBe(36 + v.content.length);
    }
  });
});

describe('ENCRYPTED-FILE-FORMAT.md: reference writer vs. independent reader', () => {
  it('reference containers decode with a reader written from the document (all codes)', async () => {
    const contents = [Buffer.alloc(0), TEXT, randomBytes(100_000)];
    for (const content of contents) {
      for (let comp = 0; comp < 4; comp++) {
        const container = await collect(
          encryptTrde(Readable.from(content), JWK, COMP_NAMES[comp] as CompressionName),
        );
        expectSpecHeader(container, comp);
        if (comp === 0) expect(container.length).toBe(36 + content.length);
        expect(specRead(container, KEY)).toEqual(content);
      }
    }
  });

  it('independent containers decrypt with the reference reader (all codes, random IVs)', async () => {
    const contents = [Buffer.alloc(0), TEXT, randomBytes(100_000)];
    for (const content of contents) {
      for (let comp = 0; comp < 4; comp++) {
        const container = specWrite(content, KEY, comp, randomBytes(12));
        expect(await decryptTrdeToBuffer(container, JWK)).toEqual(content);
      }
    }
  });

  it('the reference writer uses a fresh random IV per container', async () => {
    const a = await collect(encryptTrde(Readable.from(TEXT), JWK, 'none'));
    const b = await collect(encryptTrde(Readable.from(TEXT), JWK, 'none'));
    expect(a.subarray(8, 20)).not.toEqual(b.subarray(8, 20));
    expect(a.subarray(20)).not.toEqual(b.subarray(20));
  });
});

describe('ENCRYPTED-FILE-FORMAT.md: reader rejection rules (Section 12.3)', () => {
  const good = Buffer.from((VECTORS[1] as { container: string }).container, 'hex');
  const withByte = (offset: number, value: number): Buffer => {
    const c = Buffer.from(good);
    c[offset] = value;
    return c;
  };
  const cases: [string, Buffer, RegExp][] = [
    ['bad magic', withByte(0, 0x74), /bad magic/],
    ['version 0x02', withByte(4, 0x02), /unsupported version/],
    ['enc 0x02', withByte(5, 0x02), /unsupported encryption code/],
    ['comp 0x04 (reserved zstd)', withByte(6, 0x04), /zstd/],
    ['comp 0x05 (unassigned)', withByte(6, 0x05), /unknown compression code/],
    ['comp 0xff (unassigned)', withByte(6, 0xff), /unknown compression code/],
    ['ivlen 0', withByte(7, 0x00), /zero IV length/],
    ['truncated inside the fixed header', good.subarray(0, 7), /truncated/],
    ['truncated inside the IV', good.subarray(0, 19), /truncated/],
    ['header only, no tag', good.subarray(0, 20), /truncated/],
    ['15 bytes after the header', good.subarray(0, 35), /truncated/],
    ['header byte changed to another valid code (AAD)', withByte(6, 0x01), /./],
    ['IV byte changed', withByte(8, 0x00), /./],
    ['ciphertext byte changed', withByte(20, good[20]! ^ 0x01), /./],
    ['tag byte changed', withByte(good.length - 1, good[good.length - 1]! ^ 0x01), /./],
    ['byte appended after the tag', Buffer.concat([good, Buffer.from([0])]), /./],
    ['last byte removed', good.subarray(0, good.length - 1), /./],
  ];

  it('the reference reader rejects every malformed container, with no output', async () => {
    for (const [name, container, message] of cases) {
      await expect(decryptTrdeToBuffer(container, JWK), name).rejects.toThrow(message);
    }
    await expect(decryptTrdeToBuffer(good, { k: randomBytes(32).toString('base64url') }), 'wrong key')
      .rejects.toThrow();
  });

  it('a reader written from the document rejects the same containers', () => {
    for (const [name, container] of cases) {
      expect(() => specRead(container, KEY), name).toThrow();
    }
    expect(() => specRead(good, randomBytes(32)), 'wrong key').toThrow();
  });

  it('a decompression failure rejects even when the tag verifies', async () => {
    // A correctly sealed container labelled deflate whose payload is not a zlib stream.
    const header = Buffer.concat([
      Buffer.from('TRDE', 'ascii'),
      Buffer.from([0x01, 0x01, 0x01, 12]),
      IV,
    ]);
    const cipher = createCipheriv('aes-256-gcm', KEY, IV);
    cipher.setAAD(header);
    const ct = Buffer.concat([cipher.update(Buffer.from('not a zlib stream')), cipher.final()]);
    const bad = Buffer.concat([header, ct, cipher.getAuthTag()]);
    await expect(decryptTrdeToBuffer(bad, JWK)).rejects.toThrow();
    expect(() => specRead(bad, KEY)).toThrow();
  });

  it('the reference reader accepts a non-12-byte IV, as Section 4.5 notes', async () => {
    const container = specWrite(TEXT, KEY, 0, Buffer.alloc(16, 7));
    expect(container[7]).toBe(16);
    expect(await decryptTrdeToBuffer(container, JWK)).toEqual(TEXT);
  });

  it('the content key must decode to exactly 32 bytes (Section 5.1)', async () => {
    await expect(decryptTrdeToBuffer(good, {})).rejects.toThrow(TypeError);
    await expect(decryptTrdeToBuffer(good, { k: 'AAAA' })).rejects.toThrow(TypeError);
    await expect(
      decryptTrdeToBuffer(good, { k: randomBytes(16).toString('base64url') }),
    ).rejects.toThrow(TypeError);
  });
});
