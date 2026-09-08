/**
 * Golden escrow: a complete escrow directory written by tr-data-escrow 4.0.3
 * (data items, one file per compression code, cleartext and sealed
 * references, advisory expiry), committed with its test secret key. It must
 * open and decrypt with the current reader forever — the compatibility
 * guard for the 5.0.0 codec extraction and for every later refactor.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DataEscrowDecrypt, type DataEscrowDecryptOperation } from '../src/decrypt';
import { readVaultFile, readVaultFileHeader } from './helpers';

interface Expected {
  writtenBy: string;
  escrowId: string;
  reference: string;
  encryptedReference: string;
  data: Record<string, { value: unknown; reference?: string; encryptedReference?: string }>;
  files: Record<
    string,
    { name: string; reference?: string; encryptedReference?: string; compression: string; content: string }
  >;
}

const ROOT = join(__dirname, 'fixtures', 'escrow-4.0.3');
const expected = JSON.parse(readFileSync(join(ROOT, 'expected.json'), 'utf8')) as Expected;
const keys = JSON.parse(readFileSync(join(ROOT, 'keys.json'), 'utf8')) as {
  secretKey: Record<string, unknown>;
  publicKey: Record<string, unknown>;
};
const dir = join(ROOT, 'vault', expected.escrowId.slice(0, 4), expected.escrowId);
const manifest = JSON.parse(readFileSync(join(dir, 'escrow.json'), 'utf8')) as Record<string, unknown>;
const COMP_CODES: Record<string, number> = { none: 0, deflate: 1, gzip: 2, brotli: 3 };

describe('golden escrow written by tr-data-escrow 4.0.3', () => {
  let op: DataEscrowDecryptOperation;
  let tmp: string;

  beforeAll(async () => {
    expect(expected.writtenBy).toBe('tr-data-escrow 4.0.3');
    op = await new DataEscrowDecrypt({ escrowSecretKey: keys.secretKey }).decrypt(manifest);
    tmp = mkdtempSync(join(tmpdir(), 'escrow-fixture-'));
  });

  afterAll(() => {
    op?.destroy();
    rmSync(tmp, { recursive: true, force: true });
  });

  it('metadata: id, references, and advisory expiry', () => {
    const m = op.data();
    expect(m.metadata.id).toBe(expected.escrowId);
    expect(m.metadata.kid).toBe('fixture-escrow-key');
    expect(m.metadata.ref).toBe(expected.reference);
    expect(m.metadata.payloadData.id).toBe(expected.escrowId);
    expect(m.metadata.payloadData.ref).toBe(expected.reference);
    expect(m.metadata.payloadData.cref).toBe(expected.encryptedReference);
    expect(typeof m.metadata.iat).toBe('number');
    expect(typeof m.metadata.exp).toBe('number');
    expect(m.metadata.exp!).toBeGreaterThan(m.metadata.iat);
  });

  it('data items decrypt to the recorded values and references', () => {
    const m = op.data();
    expect(Object.keys(m.data ?? {}).sort()).toEqual(Object.keys(expected.data).sort());
    for (const [id, e] of Object.entries(expected.data)) {
      const item = m.data![id]!;
      expect(item.payloadData.id).toBe(id);
      expect(item.payloadData.data).toEqual(e.value);
      expect(item.ref).toBe(e.reference);
      expect(item.payloadData.ref).toBe(e.reference);
      expect(item.payloadData.cref).toBe(e.encryptedReference);
    }
  });

  it('files decrypt through every reader method and through an independent reader', async () => {
    const m = op.data();
    expect(Object.keys(m.file ?? {}).sort()).toEqual(Object.keys(expected.files).sort());
    for (const [id, e] of Object.entries(expected.files)) {
      const item = m.file![id]!;
      const content = readFileSync(join(ROOT, e.content));
      const blob = join(dir, 'files', id);
      expect(item.payloadData.name).toBe(e.name);
      expect(item.ref).toBe(e.reference);
      expect(item.payloadData.cref).toBe(e.encryptedReference);
      expect(readVaultFileHeader(blob).comp).toBe(COMP_CODES[e.compression]);
      expect(await op.decryptFileToBuffer(id, blob), e.name).toEqual(content);
      expect(await op.decryptFileToBuffer(id, readFileSync(blob)), e.name).toEqual(content);
      const chunks: Buffer[] = [];
      for await (const chunk of await op.decryptFileToStream(id, blob)) chunks.push(chunk as Buffer);
      expect(Buffer.concat(chunks), e.name).toEqual(content);
      const dest = join(tmp, e.name);
      expect(await op.decryptFile(id, blob, dest)).toBe(true);
      expect(readFileSync(dest), e.name).toEqual(content);
      expect(readVaultFile(blob, item.payloadData.key as { k: string }), e.name).toEqual(content);
    }
  });
});
