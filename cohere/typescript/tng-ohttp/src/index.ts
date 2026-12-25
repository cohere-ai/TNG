import { Chacha20Poly1305 } from "@hpke/chacha20poly1305";
import { Aes128Gcm, Aes256Gcm, DhkemX25519HkdfSha256, HkdfSha256 } from "@hpke/core";
import { XWing } from "@hpke/hybridkem-x-wing";
import { createChunkedEncoding, createOhttpClient, OhttpError, type OhttpKeyConfig } from "@hpke/ohttp";
import { decodeResponse, encodeRequest } from "./vendor/bhttp.ts";
import { ByteReader, concat, stream } from "./vendor/streams.ts";

export { OhttpError };

const REQUEST_CONTENT_TYPE = "message/ohttp-chunked-req";
const RESPONSE_CONTENT_TYPE = "message/ohttp-chunked-res";
const HKDF_SHA256 = 0x0001;

// Most preferred first, as in TNG's ingress (`KEM_PREFERENCE`).
const KEMS = [
  { id: 0x647a, publicKeyLength: 1216, create: () => new XWing() },
  { id: 0x0020, publicKeyLength: 32, create: () => new DhkemX25519HkdfSha256() },
];

// The AEADs TNG accepts, 256-bit ones first: TNG pairs post-quantum keys with 256-bit
// ciphers, and AES-128-GCM is offered only temporarily. AES-256-GCM runs in WebCrypto.
const AEADS = [
  { id: 0x0002, create: () => new Aes256Gcm() },
  { id: 0x0003, create: () => new Chacha20Poly1305() },
  { id: 0x0001, create: () => new Aes128Gcm() },
];

// The content codings `open` decodes, as `fetch` does, mapped to `DecompressionStream` formats.
// Only those this runtime supports are used (brotli is newer). Checked on first use, since
// Workers don't allow creating streams while a module loads.
let decoders: Map<string, CompressionFormat> | undefined;
function supportedDecoders(): Map<string, CompressionFormat> {
  const all = { gzip: "gzip", "x-gzip": "gzip", deflate: "deflate", br: "brotli" };
  return (decoders ??= new Map(
    Object.entries(all).filter(([, format]) => {
      try {
        new DecompressionStream(format as CompressionFormat);
        return true;
      } catch {
        return false;
      }
    }) as [string, CompressionFormat][],
  ));
}

/** A sealed request and the means to open its response. */
export interface Sealed {
  /** The encrypted request: a POST to `/` on the inner request's origin. */
  request: Request;
  /** Decrypts the egress's response. The body is decrypted as it is read. */
  open(response: Response): Promise<Response>;
}

/** The egress answered with something other than an encrypted response, such as a 422 for an unknown key. */
export class TngGatewayError extends Error {
  readonly response: Response;
  constructor(response: Response) {
    const type = response.headers.get("content-type");
    super(`TNG egress returned HTTP ${response.status}${type ? ` (${type})` : ""}`);
    this.name = "TngGatewayError";
    this.response = response;
  }
}

/**
 * Encrypts `request` for a TNG egress. `keyConfigList` is the egress's `application/ohttp-keys`
 * key list, already verified by the caller. The request's URL is where the egress serves, and
 * its path and `Host` are what the upstream server behind the egress sees. Bodies stream in both directions.
 */
export async function seal(keyConfigList: Uint8Array, request: Request): Promise<Sealed> {
  request.signal.throwIfAborted();
  if (request.bodyUsed) throw new TypeError("Request body is already used");
  const { config, kem, aead } = selectKeyConfig(parseKeyConfigList(keyConfigList));
  const client = createOhttpClient({
    kem: kem.create(),
    kdf: new HkdfSha256(),
    aead: aead.create(),
    keyConfig: config,
    encoding: createChunkedEncoding(),
  });
  // Like `fetch`, ask only for content codings `open` decodes. Not `deflate`: some servers send
  // raw deflate under that name, which `DecompressionStream` can't read. A `deflate` response
  // that follows RFC 9110 (zlib-wrapped) is still decoded.
  const headers = new Headers(request.headers);
  const accepted = [...supportedDecoders().keys()].filter((c) => c === "gzip" || c === "br");
  headers.set("accept-encoding", accepted.join(", "));
  const encoded = encodeRequest(request, headers);
  let context;
  try {
    context = await client.encapsulateRequest(encoded);
  } catch (error) {
    // Cancelling the encoder releases the caller's body.
    if (!encoded.locked) await encoded.cancel().catch(() => {});
    throw error;
  }
  const prefix = keyHint(config.publicKey);
  // Read through a ByteReader, whose `close` cancels the encrypted stream (and so the caller's
  // body) even when the outer body is cancelled before its first read or during one.
  const sealed = new ByteReader(context.body);
  const outer = new Request(new URL("/", request.url), {
    method: "POST",
    headers: { "x-tng-ohttp-api": "/tng/tunnel", "content-type": REQUEST_CONTENT_TYPE },
    body: stream(
      (async function* () {
        yield prefix;
        yield* sealed.rest();
      })(),
      () => sealed.close(),
    ),
    signal: request.signal,
    // Following a redirect would send the routing headers elsewhere; an egress never redirects.
    // "manual" hands the 3xx to `open`, which rejects it. Workers accept "error" only with a
    // compatibility date from 2026-12-22.
    redirect: "manual",
    duplex: "half",
  } as RequestInit);
  return {
    request: outer,
    async open(response) {
      const type = response.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
      if (!response.ok || type !== RESPONSE_CONTENT_TYPE || !response.body) {
        throw new TngGatewayError(response);
      }
      return decompress(await decodeResponse(await context.decapsulateResponse(response.body), request.method));
    },
  };
}

/** Decodes a compressed body as it is read, as `fetch` does. Other codings are left as they are. */
function decompress(response: Response): Response {
  const codings = (response.headers.get("content-encoding") ?? "").split(",")
    .map((c) => c.trim().toLowerCase())
    .filter((c) => c && c !== "identity");
  const formats = supportedDecoders();
  if (!response.body || !codings.length || !codings.every((c) => formats.has(c))) return response;
  let body = response.body;
  for (const coding of codings.reverse()) {
    body = body.pipeThrough(new DecompressionStream(formats.get(coding)!));
  }
  const headers = new Headers(response.headers);
  headers.delete("content-encoding");
  headers.delete("content-length");
  return new Response(body, { status: response.status, headers });
}

/** Parses an `application/ohttp-keys` list (RFC 9458), skipping KEMs this package doesn't use. */
function parseKeyConfigList(list: Uint8Array): OhttpKeyConfig[] {
  const view = new DataView(list.buffer, list.byteOffset, list.byteLength);
  const configs: OhttpKeyConfig[] = [];
  let offset = 0;
  while (offset < list.length) {
    if (offset + 2 > list.length) throw new OhttpError("Truncated key config list");
    const start = offset + 2;
    const end = start + view.getUint16(offset);
    if (end > list.length || end < start + 3) throw new OhttpError("Truncated key config list");
    const kem = KEMS.find((k) => k.id === view.getUint16(start + 1));
    if (kem) {
      const suitesStart = start + 3 + kem.publicKeyLength + 2;
      if (suitesStart > end) throw new OhttpError("Invalid key config");
      // RFC 9458 section 3.1: a non-empty list of 4-byte suites, filling the rest of the entry.
      const suitesLength = view.getUint16(suitesStart - 2);
      if (suitesLength === 0 || suitesLength % 4 !== 0 || suitesStart + suitesLength !== end) {
        throw new OhttpError("Invalid key config");
      }
      const cipherSuites = [];
      for (let p = suitesStart; p < end; p += 4) {
        cipherSuites.push({ kdf: view.getUint16(p), aead: view.getUint16(p + 2) });
      }
      configs.push({
        keyId: list[start],
        kem: kem.id,
        publicKey: list.slice(start + 3, start + 3 + kem.publicKeyLength),
        cipherSuites,
      });
    }
    offset = end;
  }
  return configs;
}

/** Picks X-Wing, then X25519, and the first AEAD in `AEADS` the key offers with HKDF-SHA256. */
function selectKeyConfig(configs: OhttpKeyConfig[]) {
  for (const kem of KEMS) {
    for (const config of configs.filter((c) => c.kem === kem.id)) {
      const aead = AEADS.find((a) =>
        config.cipherSuites.some((s) => s.kdf === HKDF_SHA256 && s.aead === a.id)
      );
      if (aead) return { config, kem, aead };
    }
  }
  throw new OhttpError("No usable key config (X-Wing or X25519, HKDF-SHA256, AES-GCM or ChaCha20-Poly1305)");
}

/**
 * TNG's prefix before the OHTTP message: a big-endian u32 length, then the protobuf
 * `Metadata { key_config_hint (3): ServerKeyConfigHint { public_key (1) } }`, which tells the
 * egress which key to decrypt with.
 */
function keyHint(publicKey: Uint8Array): Uint8Array {
  const hint = concat([Uint8Array.of(0x0a), protobufVarint(publicKey.length), publicKey]);
  const metadata = concat([Uint8Array.of(0x1a), protobufVarint(hint.length), hint]);
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, metadata.length);
  return concat([length, metadata]);
}

function protobufVarint(n: number): Uint8Array {
  const bytes = [];
  for (; n >= 0x80; n >>>= 7) bytes.push((n & 0x7f) | 0x80);
  bytes.push(n);
  return Uint8Array.from(bytes);
}
