declare module 'tr-jwe' {
  export interface EncryptOptions {
    compressPayload?: boolean | 'auto';
    extendedReturn?: boolean;
  }

  export interface ExtendedResult {
    token: string;
    contentEncryptionKey: Record<string, unknown>;
  }

  /**
   * Encrypt a JSON-serializable value to a compact JWE string. `jwk.kid`, when a
   * string, is copied into the protected header. Synchronous. With
   * `extendedReturn` it returns `{ token, contentEncryptionKey }` instead.
   */
  export function encrypt(
    alg: string,
    jwk: Record<string, unknown>,
    data: unknown,
    options?: EncryptOptions,
  ): string;
  export function encrypt(
    alg: string,
    jwk: Record<string, unknown>,
    data: unknown,
    options: EncryptOptions & { extendedReturn: true },
  ): ExtendedResult;

  export interface DecryptOptions {
    /** Upper bound in bytes for an inflated `zip: "DEF"` payload (default 64 MiB). Since tr-jwe 2.2.0. */
    maxDecompressedLength?: number;
  }

  /** Decrypt a compact JWE token and return the parsed JSON payload. */
  export function decrypt(token: string, jwk: Record<string, unknown>, options?: DecryptOptions): unknown;

  /** Return the content-encryption key of a token as an `oct` JWK. */
  export function unwrap(token: string, jwk: Record<string, unknown>): Record<string, unknown>;
}
