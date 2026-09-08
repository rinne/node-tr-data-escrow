# TRDE Encrypted File Format

The symmetric file-encryption container used by tr-data-escrow.

## 1. Abstract

This document specifies the **TRDE container**: the byte format in which
tr-data-escrow stores an encrypted file (`files/<file-id>` inside an
escrow directory). A container is a single AES-256-GCM message. Its
cleartext header — authenticated as GCM additional data — carries the
format version, the cipher identifier, the compression (if any) applied to
the content before encryption, and the nonce. The content key is *not* in
the container; it is delivered separately (in an escrow, sealed inside the
manifest).

The description is intended to be complete: an implementation written from
this document alone, in any language, can decrypt every container written
by tr-data-escrow, and its own containers are decryptable by
tr-data-escrow. Section 11 provides test vectors.

## 2. Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT",
"MAY", and "OPTIONAL" in this document are to be interpreted as described
in [RFC 2119].

- **Container** — the complete byte sequence described here, normally the
  full contents of one file.
- **Writer** — the party producing a container; **reader** — the party
  decrypting one.
- **Content** — the original bytes of the file: what the writer was given
  and what the reader ultimately outputs.
- **Payload** — the bytes that are actually encrypted: the content after
  compression, or the content itself when no compression is used.
- **Header** — the cleartext prefix of the container (Section 4); it is
  the GCM additional authenticated data (AAD).
- **Content key** — the 32-byte AES-256 key of one container (Section 5).

A byte is an octet. Byte values are written in hexadecimal (`0x54`), byte
strings as hexadecimal without separators. The format contains no
multi-byte integer fields, so byte order is never a concern.

## 3. Design summary

- **One file, one AEAD message.** The whole payload is encrypted in a
  single AES-256-GCM invocation. There is no chunking, no per-block
  framing, and no length field.
- **Everything in cleartext is authenticated.** The header is the AAD, so
  a change to any header byte — including the compression code — fails
  tag verification.
- **Streamable both ways.** A writer needs no advance knowledge of the
  content length; a reader needs to buffer only the header and a 16-byte
  holdback for the trailing tag.
- **Self-describing about compression only.** The container says how to
  reverse compression, and nothing else: the file's name, size, timestamps,
  and key all live outside it.
- **Fixed algorithms.** AES-256-GCM with a 12-byte IV and a 16-byte tag.
  The version and cipher bytes exist for future agility, but this document
  defines exactly one value of each.

## 4. Container layout

| Offset       | Length  | Field        | Value                          |
|--------------|---------|--------------|--------------------------------|
| 0            | 4       | `magic`      | `54524445` — ASCII `TRDE`      |
| 4            | 1       | `version`    | `0x01`                         |
| 5            | 1       | `enc`        | `0x01` = AES-256-GCM           |
| 6            | 1       | `comp`       | compression code (Section 4.4) |
| 7            | 1       | `ivlen`      | `0x0C` (12)                    |
| 8            | `ivlen` | `iv`         | GCM nonce                      |
| 8 + `ivlen`  | *N*     | `ciphertext` | AES-256-GCM output, *N* = payload length |
| 8 + `ivlen` + *N* | 16 | `tag`       | GCM authentication tag         |

```
+--------+---------+-----+------+-------+-----------+ ...........+-----------+
| "TRDE" | version | enc | comp | ivlen | iv        | ciphertext | tag       |
| 4      | 1       | 1   | 1    | 1     | ivlen(12) | N          | 16        |
+--------+---------+-----+------+-------+-----------+ ...........+-----------+
|<------------- header = GCM AAD (8 + ivlen bytes) ------------>|
```

The first eight bytes (`magic` through `ivlen`) are the **fixed header**;
the fixed header plus the `iv` is the **header**.

### 4.1. `magic`

The four ASCII bytes `T`, `R`, `D`, `E` (`54524445`). A reader MUST reject
a container that does not begin with these bytes.

### 4.2. `version`

The format version. This document defines version `0x01`. A reader MUST
reject any other value and MUST NOT attempt to interpret the bytes that
follow it — a future version may change everything after the version byte.
A writer MUST write `0x01`.

### 4.3. `enc`

The encryption algorithm code. This document defines:

| Code   | Algorithm                                        |
|--------|--------------------------------------------------|
| `0x01` | AES-256-GCM, 128-bit (16-byte) authentication tag |

A writer MUST write `0x01`. A reader MUST reject any other value.

### 4.4. `comp`

The compression applied to the content before encryption, and therefore
the decompression a reader applies after decryption:

| Code        | Name      | Payload format                                              |
|-------------|-----------|-------------------------------------------------------------|
| `0x00`      | `none`    | The payload is the content itself.                          |
| `0x01`      | `deflate` | zlib format ([RFC 1950]) wrapping a DEFLATE stream ([RFC 1951]). **Not** raw DEFLATE: the payload begins with a zlib header (typically `78xx`) and ends with an Adler-32 checksum. |
| `0x02`      | `gzip`    | gzip format ([RFC 1952]), exactly one member.               |
| `0x03`      | `brotli`  | Brotli compressed stream ([RFC 7932]).                      |
| `0x04`      | `zstd`    | **Reserved** for Zstandard ([RFC 8878]); not enabled.       |
| `0x05`–`0xFF` | —       | Unassigned.                                                 |

A writer MUST write one of `0x00`–`0x03`. A writer MUST NOT write `0x04`
or an unassigned code. A reader MUST reject `0x04` and every unassigned
code (a future revision of this document may assign `0x04`; a reader
implemented against this revision treats it as unsupported).

The `comp` byte is the **only** place the compression is recorded. In an
escrow it appears neither in the manifest nor in any sealed payload.
Compression *parameters* (level, window size, quality, …) are never
recorded; every code names a format whose decoder needs none. See
Section 6.

### 4.5. `ivlen`

The length in bytes of the `iv` field that follows. A writer MUST write
`0x0C` (12). A reader MUST support the value 12. A reader MUST reject the
value 0. A reader MAY reject any other value; if it accepts one, it MUST
use the IV of that length exactly as GCM specifies for non-96-bit IVs
([SP 800-38D], Section 7.1). The reference reader accepts every non-zero
length.

The `ivlen` byte is what lets a reader locate the end of the header, so a
reader MUST use it rather than assuming a 20-byte header.

### 4.6. `iv`

The GCM nonce, `ivlen` bytes. A writer MUST generate it with a
cryptographically secure random number generator for every container. The
(content key, IV) pair MUST never be used for more than one GCM
invocation; see Sections 5 and 13.

### 4.7. `ciphertext`

The AES-256-GCM encryption of the payload under the content key and the
IV, with the entire header (all `8 + ivlen` bytes, exactly as they appear
in the container) as the additional authenticated data. GCM performs no
padding, so the ciphertext has exactly the payload's length, which may be
zero.

### 4.8. `tag`

The 16-byte (128-bit) GCM authentication tag over the header and the
ciphertext. It is always the **last 16 bytes** of the container; nothing
follows it. Truncated tags MUST NOT be used.

### 4.9. Sizes

- Container length = `8 + ivlen + N + 16`, where *N* is the payload
  length.
- With the mandated 12-byte IV, the container is `36 + N` bytes. The
  smallest valid container — empty content, `comp` `0x00` — is exactly 36
  bytes (Section 11.1).
- A container shorter than `8 + ivlen + 16` bytes is truncated and MUST be
  rejected.

## 5. Key material

The content key is a 32-byte (256-bit) AES key.

- A writer MUST generate a fresh random content key for every container.
  Nothing in the format identifies the key; associating a container with
  its key is the job of the surrounding system (Section 10).
- A writer MUST NOT reuse a (content key, IV) pair. Generating a fresh key
  per container satisfies this by construction. A writer that nevertheless
  reuses a key across containers MUST guarantee IV uniqueness under that
  key and SHOULD NOT encrypt more than 2^32 containers with it
  ([SP 800-38D], Section 8.3).

### 5.1. JWK representation

tr-data-escrow handles content keys as JSON Web Keys ([RFC 7517]) of the
form produced by its key generator:

```json
{
  "kty": "oct",
  "k": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
  "alg": "A256GCM",
  "key_ops": ["encrypt", "decrypt"],
  "use": "enc",
  "kid": "5c3a1d6e-0b3f-4d2e-9a7c-1f2e3d4c5b6a"
}
```

- `k` is the key bytes in base64url without padding ([RFC 7515],
  Section 2; 32 bytes encode to 43 characters). It MUST decode to exactly
  32 bytes.
- Only `k` carries information the container needs. A reader MUST reject
  a key whose `k` does not decode to 32 bytes and MAY additionally require
  `kty` `oct` and `alg` `A256GCM`. The reference reader checks only `k`.
- `kid` is a random UUID with no role in the container format.

A tool that does not use JWKs simply needs the 32 raw key bytes.

## 6. Compression

When `comp` is not `0x00`, the writer passes the content through the named
compressor and encrypts the compressor's complete output — including that
format's own framing (zlib header and Adler-32, gzip header and trailer,
brotli stream) — as the payload. The reader decrypts first, then
decompresses.

- The payload MUST be exactly one complete compressed stream (one zlib
  stream, one gzip member, one brotli stream) and nothing else. A reader
  MUST reject a payload that is not a complete, valid stream of the named
  format. Whether a reader detects bytes trailing a complete stream is
  implementation-defined; a writer MUST NOT emit any.
- Any parameters of the compressor are at the writer's discretion (level,
  window size, brotli quality and mode, and so on). A reader MUST accept
  every valid stream of the format, regardless of how it was produced.
- gzip header fields (MTIME, XFL, OS, and the optional FNAME, FCOMMENT,
  FEXTRA) carry no meaning here. A writer SHOULD leave MTIME zero and omit
  the optional fields, as the reference writer does, to avoid leaking
  metadata; a reader MUST accept any valid values.
- Empty content is compressed like any other: the payload is the
  compressor's (non-empty) encoding of the empty input.
- Because compression precedes encryption, the container reveals the
  compressed size, not the content size (Section 13).

## 7. Writing a container

1. Obtain a fresh random 32-byte content key *K*.
2. Generate a random 12-byte IV.
3. Choose a compression code *c* in `0x00`–`0x03`.
4. Form the header: `54524445` ‖ `01` ‖ `01` ‖ *c* ‖ `0C` ‖ IV
   (20 bytes).
5. Initialise AES-256-GCM with *K* and the IV, and supply the header as
   the AAD.
6. Emit the header.
7. Feed the content through the compressor named by *c* (none for
   `0x00`), then through the cipher, emitting ciphertext as it is produced.
8. Finalise the cipher and emit the 16-byte tag. Emit nothing after it.

A writer MUST encrypt the entire payload in a single GCM invocation. If
any stage fails part-way, the bytes emitted so far are not a valid
container and SHOULD be discarded (the reference writer deletes the
partial file).

## 8. Reading a container

Given a container and its 32-byte content key *K*:

1. Read the first 8 bytes. Fewer available: reject (truncated).
2. Validate the fixed header: `magic` (Section 4.1), `version` `0x01`
   (4.2), `enc` `0x01` (4.3), `comp` a supported code (4.4), `ivlen`
   non-zero and acceptable (4.5). Any failure: reject. A reader SHOULD
   perform these checks before consuming any further input.
3. Read `ivlen` more bytes as the IV. Fewer available: reject. The header
   is now complete: `8 + ivlen` bytes.
4. Everything after the header except the final 16 bytes is the
   ciphertext; the final 16 bytes are the tag. If fewer than 16 bytes
   follow the header: reject (truncated).
5. Initialise AES-256-GCM with *K* and the IV, supply the header as the
   AAD, decrypt the ciphertext, and verify the tag. Verification failure:
   reject. A reader MUST NOT deliver any output as valid content after a
   verification failure.
6. If `comp` is not `0x00`, decompress the payload per Section 6.
   Decompression failure: reject.
7. Output the content.

**Streaming readers.** Because the container carries no length field, a
reader that processes input incrementally does not know where the
ciphertext ends until the input ends. The standard technique is to hold
back the most recent 16 bytes of input, pass everything older to the
decipher, and, at end of input, treat the held-back 16 bytes as the tag.
Plaintext produced this way flows *before* the tag is verified. A
streaming reader MUST therefore treat all output as provisional until
verification succeeds, and SHOULD write to a temporary location and move
it into place only after success (the reference reader's file output
works this way: temporary file beside the destination, fsync, rename; on
any failure the temporary file is removed and nothing appears at the
destination).

**Rejection means rejection of the whole container.** No partial content
is meaningful.

## 9. Limits

- **Payload size.** AES-GCM encrypts at most 2^39 − 256 bits per
  invocation ([SP 800-38D], Section 5.2.1.1): the payload MUST NOT exceed
  2^36 − 32 = 68 719 476 704 bytes (just under 64 GiB). A writer MUST NOT
  produce a larger payload; most AES-GCM implementations refuse to. The
  limit applies to the payload, so compressible content may exceed it.
- **Header size.** At most `8 + 255` bytes; exactly 20 bytes as written by
  a conforming writer.
- **Minimum container.** 36 bytes (Section 4.9).
- There is no limit on the decompressed content size other than those of
  the compression format; see Section 13 on decompression bombs.

## 10. Use within tr-data-escrow

This section is informative; the README documents the escrow layout in
full.

- The container format is unchanged since tr-data-escrow 1.0.0: files
  written by every release decrypt with the current reader.
- Each file of an escrow is stored as one container at
  `<vault>/<prefix>/<escrow-id>/files/<file-id>`, where `file-id` is a
  random lower-case UUID. The container is complete in itself and may be
  moved or copied anywhere; the reader API accepts it as a path, a
  buffer, or a stream.
- The manifest `escrow.json` has one entry per file, `file[<file-id>]`,
  whose `payload` is a compact JWE sealed with the escrow's wrapping key.
  Its claims are `{ iat, id, ref?, cref?, name, key }`: `id` equals the
  file-id, `name` is the basename to restore the file under, and `key` is
  the container's content key as the JWK of Section 5.1. Opening that
  payload requires first opening `metadata.payload` — with the escrow
  secret key, the auto key, or the key-vault key, depending on the
  escrow's key mode — which yields the wrapping key.
- The container knows nothing about the escrow: not the file-id, not the
  name, not the manifest. Its binding to the manifest entry is the content
  key itself — every file has its own random key, so a container decrypts
  only with the entry that names its key.
- The writer selects `comp` from the `compression` option (constructor
  default `none`, overridable per escrow and per file). The reader needs
  no option: it follows the `comp` byte.
- The public reader API is `DataEscrowDecryptOperation.decryptFile`,
  `decryptFileToStream`, and `decryptFileToBuffer` on the
  `tr-data-escrow/decrypt` subpath.

## 11. Test vectors

All vectors share one content key and one IV. Real writers generate both
randomly per container; fixed values are used here only to make the
vectors reproducible.

```
key   000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
      (as JWK "k": AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8)
iv    a0a1a2a3a4a5a6a7a8a9aaab
```

The text content is the 45-byte UTF-8 string
`The quick brown fox jumps over the lazy dog.` followed by a newline:

```
54686520717569636b2062726f776e20666f78206a756d7073206f76657220
746865206c617a7920646f672e0a
```

Vectors 11.1 and 11.2 are fully deterministic: a conforming writer given
this key, IV, and content MUST produce exactly these bytes. In vectors
11.3–11.5 the payload is one valid encoding, as produced by the zlib and
brotli libraries bundled with Node.js 26 at their default settings; a
conforming writer MAY produce a different valid stream (and therefore a
different ciphertext and tag), but a conforming reader MUST decrypt these
containers to the text content. Every vector was verified against the
reference reader, and `test/trde-format.test.ts` checks them against the
reference codec and against an independent implementation written from
this document alone.

### 11.1. Empty content, no compression

`comp` = `0x00` (none). Content: empty. Payload: the content.
Container: 36 bytes.

```
payload     (0 bytes)
header      545244450101000ca0a1a2a3a4a5a6a7a8a9aaab
ciphertext  (0 bytes)
tag         b2bffa45a3c2f9489b3bf51b46d9a49b
container   (36 bytes)
            545244450101000ca0a1a2a3a4a5a6a7a8a9aaabb2bffa45a3c2f9489b3bf51b
            46d9a49b
```

### 11.2. Text content, no compression

`comp` = `0x00` (none). Content: the text (45 bytes). Payload: the content.
Container: 81 bytes.

```
payload     (45 bytes)
            54686520717569636b2062726f776e20666f78206a756d7073206f7665722074
            6865206c617a7920646f672e0a
header      545244450101000ca0a1a2a3a4a5a6a7a8a9aaab
ciphertext  (45 bytes)
            b270190d34be6bdc0945e5a1680daefe16c32130f8c22f1cef2e49f01ad95575
            ba136793ce582a1d3bf363e603
tag         8c9702f9408faeaac3c0df3a05d49c6a
container   (81 bytes)
            545244450101000ca0a1a2a3a4a5a6a7a8a9aaabb270190d34be6bdc0945e5a1
            680daefe16c32130f8c22f1cef2e49f01ad95575ba136793ce582a1d3bf363e6
            038c9702f9408faeaac3c0df3a05d49c6a
```

### 11.3. Text content, deflate

`comp` = `0x01` (deflate). Content: the text (45 bytes). Payload: 52 bytes.
Container: 88 bytes.

```
payload     (52 bytes)
            789c0bc94855282ccd4cce56482aca2fcf5348cbaf50c82acd2d2856c82f4b2d
            5228014ae72456552aa4e4a7eb7101007bf61012
header      545244450101010ca0a1a2a3a4a5a6a7a8a9aaab
ciphertext  (52 bytes)
            9e8477e40d9e2a93af2949854f500af1bfff11db3de78a4651230ed0b7843e2c
            805e46b5480605687538e06fe20b82f93ced565a
tag         b01a7af520a97c0f0cf93d3e2545d25b
container   (88 bytes)
            545244450101010ca0a1a2a3a4a5a6a7a8a9aaab9e8477e40d9e2a93af294985
            4f500af1bfff11db3de78a4651230ed0b7843e2c805e46b5480605687538e06f
            e20b82f93ced565ab01a7af520a97c0f0cf93d3e2545d25b
```

### 11.4. Text content, gzip

`comp` = `0x02` (gzip). Content: the text (45 bytes). Payload: 64 bytes.
Container: 100 bytes.

```
payload     (64 bytes)
            1f8b08000000000000130bc94855282ccd4cce56482aca2fcf5348cbaf50c82a
            cd2d2856c82f4b2d5228014ae72456552aa4e4a7eb7101006acc50eb2d000000
header      545244450101020ca0a1a2a3a4a5a6a7a8a9aaab
ciphertext  (64 bytes)
            f993742d45cb02bf62768c1a4f2fe8f2bde09746da9d8843535d6e4dd0fbbd2b
            1f5b6fa9670d18100db40582ee5ed5ac6dbfa2ef89a11b7e2b925bb5897085b0
tag         d93565535a1f1b23989a9f9e621c5ba8
container   (100 bytes)
            545244450101020ca0a1a2a3a4a5a6a7a8a9aaabf993742d45cb02bf62768c1a
            4f2fe8f2bde09746da9d8843535d6e4dd0fbbd2b1f5b6fa9670d18100db40582
            ee5ed5ac6dbfa2ef89a11b7e2b925bb5897085b0d93565535a1f1b23989a9f9e
            621c5ba8
```

### 11.5. Text content, brotli

`comp` = `0x03` (brotli). Content: the text (45 bytes). Payload: 49 bytes.
Container: 85 bytes.

```
payload     (49 bytes)
            0b168054686520717569636b2062726f776e20666f78206a756d7073206f7665
            7220746865206c617a7920646f672e0a03
header      545244450101030ca0a1a2a3a4a5a6a7a8a9aaab
ciphertext  (49 bytes)
            ed0efc792dae22ce170ce4b82718b2b107c27976fdcf6206e96356f55fc40364
            a0563397ca023f5c25e524ac661dadf344
tag         c0f288e1a78cee9c2d948bade2dd0947
container   (85 bytes)
            545244450101030ca0a1a2a3a4a5a6a7a8a9aaabed0efc792dae22ce170ce4b8
            2718b2b107c27976fdcf6206e96356f55fc40364a0563397ca023f5c25e524ac
            661dadf344c0f288e1a78cee9c2d948bade2dd0947
```

## 12. Implementation notes

This section is informative.

### 12.1. Pseudocode

```
function write(content, key, comp):
    iv     = random_bytes(12)
    header = "TRDE" || 0x01 || 0x01 || comp || 0x0C || iv
    payload = compress(comp, content)          # identity for comp = 0
    (ciphertext, tag) = aes_256_gcm_encrypt(key, iv, aad = header, payload)
    return header || ciphertext || tag

function read(container, key):
    assert len(container) >= 8
    assert container[0..4] == "TRDE"
    assert container[4] == 0x01                # version
    assert container[5] == 0x01                # enc
    comp  = container[6];  assert comp in {0, 1, 2, 3}
    ivlen = container[7];  assert ivlen != 0   # 12 from a conforming writer
    hlen  = 8 + ivlen
    assert len(container) >= hlen + 16
    header     = container[0..hlen]
    iv         = container[8..hlen]
    ciphertext = container[hlen .. len - 16]
    tag        = container[len - 16 .. len]
    payload = aes_256_gcm_decrypt(key, iv, aad = header, ciphertext, tag)
                                               # fails => reject
    return decompress(comp, payload)           # fails => reject
```

Many AEAD APIs return or accept *ciphertext ‖ tag* as one buffer (Python
`cryptography`'s `AESGCM`, Web Crypto's `AES-GCM`, Go's `cipher.AEAD`).
With such an API the container is simply
`header ‖ AESGCM(key, iv, aad = header, payload)` and the reader passes
`container[hlen..]` straight to `open`/`decrypt`.

### 12.2. Library mapping

| Code | Node.js (`node:zlib`)                          | Python                                           |
|------|------------------------------------------------|--------------------------------------------------|
| 1    | `createDeflate` / `createInflate`              | `zlib.compressobj()` / `zlib.decompressobj()` (default `wbits=15`) |
| 2    | `createGzip` / `createGunzip`                  | `zlib.compressobj(wbits=31)` / `zlib.decompressobj(wbits=31)`, or the `gzip` module |
| 3    | `createBrotliCompress` / `createBrotliDecompress` | the `brotli` package                          |

Note that Node's `createDeflateRaw` / Python's `wbits=-15` produce raw
DEFLATE, which is **not** code 1.

AES-256-GCM in Node.js: `createCipheriv('aes-256-gcm', key, iv)` with
`setAAD(header)` and `getAuthTag()` after `final()`; on the reader side
`createDecipheriv`, `setAAD(header)`, `setAuthTag(tag)` before `final()`.

### 12.3. Conformance checklist

A conforming **writer**:

- writes `TRDE`, `0x01`, `0x01`, a `comp` in `0x00`–`0x03`, `0x0C`, and a
  fresh random 12-byte IV;
- uses a fresh random 32-byte key per container;
- uses the full header as AAD and one GCM invocation for the whole
  payload;
- emits exactly one complete compressed stream as payload when `comp` is
  not `0x00`;
- ends the container with the 16-byte tag and nothing else;
- never produces a payload larger than 2^36 − 32 bytes.

A conforming **reader**:

- rejects bad magic, `version` ≠ `0x01`, `enc` ≠ `0x01`, `comp` `0x04` or
  unassigned, `ivlen` = 0, and any truncation (short header, or fewer
  than 16 bytes after the header);
- accepts `ivlen` = 12 and uses `ivlen` to find the header's end;
- uses the full header as AAD and verifies the 16-byte tag;
- delivers no content as valid until both tag verification and
  decompression have succeeded;
- rejects the whole container on any failure.

## 13. Security considerations

- **Confidentiality and integrity rest on AES-256-GCM.** The content is
  as secret as the content key; the escrow protects that key by sealing
  it to the escrow public key. Anyone holding the key decrypts the file.
- **Nonce uniqueness is essential.** Reusing a (key, IV) pair under GCM
  destroys confidentiality and allows forgery. The format relies on a
  fresh random key per container, which makes reuse impossible across
  containers; a writer that departs from this takes on the full burden of
  IV management.
- **Everything cleartext is authenticated, but visible.** The header
  reveals the compression in use and the IV. The ciphertext length reveals
  the payload length exactly: with `comp` `0x00` that is the content
  length (container length − 36); with compression it is the compressed
  length, which also leaks information about the content (highly
  compressible data is recognisably small). A writer for whom size is
  sensitive SHOULD pad content or avoid compression.
- **Compression before encryption** is a well-known side channel when an
  attacker can influence part of the content and observe sizes
  (CRIME-style attacks). In the escrow setting the writer controls the
  whole content and the file is written once, so this does not apply, but
  a tool reusing this format interactively SHOULD consider it.
- **Streamed plaintext is unverified until the end.** A reader that
  streams must not act on output before tag verification (Section 8).
  Decompression amplifies the problem: a corrupted-but-not-yet-detected
  ciphertext may drive the decompressor before the tag fails.
- **Decompression bombs.** A small container can decompress to an
  enormous content. A reader processing untrusted containers SHOULD bound
  the output size or available storage.
- **What is not bound.** The container does not authenticate its own file
  name, its file-id, or its escrow. In tr-data-escrow that binding is the
  manifest's job (a container can be opened only by the manifest entry
  holding its key). A tool using the format elsewhere must provide an
  equivalent binding if it needs one.
- **Truncation and extension are detected.** Removing or appending bytes
  moves the tag or changes the ciphertext, and verification fails. A
  reader MUST still refuse to interpret a container whose version or
  cipher code it does not know, even though such a header would in any
  case fail verification under this document's rules.
- **Key handling.** The content key JWK is as sensitive as the content.
  Escrow readers hold per-file keys only while a decrypt operation is
  alive and drop them on `destroy()`.

## 14. References

- [RFC 2119] Key words for use in RFCs to Indicate Requirement Levels
- [SP 800-38D] Recommendation for Block Cipher Modes of Operation:
  Galois/Counter Mode (GCM) and GMAC
- [RFC 1950] ZLIB Compressed Data Format Specification version 3.3
- [RFC 1951] DEFLATE Compressed Data Format Specification version 1.3
- [RFC 1952] GZIP file format specification version 4.3
- [RFC 7932] Brotli Compressed Data Format
- [RFC 8878] Zstandard Compression and the 'application/zstd' Media Type
- [RFC 7515] JSON Web Signature (JWS) — base64url encoding
- [RFC 7517] JSON Web Key (JWK)
- [RFC 7518] JSON Web Algorithms (JWA) — `A256GCM`, `oct` keys

[RFC 2119]: https://www.rfc-editor.org/rfc/rfc2119
[SP 800-38D]: https://doi.org/10.6028/NIST.SP.800-38D
[RFC 1950]: https://www.rfc-editor.org/rfc/rfc1950
[RFC 1951]: https://www.rfc-editor.org/rfc/rfc1951
[RFC 1952]: https://www.rfc-editor.org/rfc/rfc1952
[RFC 7932]: https://www.rfc-editor.org/rfc/rfc7932
[RFC 8878]: https://www.rfc-editor.org/rfc/rfc8878
[RFC 7515]: https://www.rfc-editor.org/rfc/rfc7515
[RFC 7517]: https://www.rfc-editor.org/rfc/rfc7517
[RFC 7518]: https://www.rfc-editor.org/rfc/rfc7518
