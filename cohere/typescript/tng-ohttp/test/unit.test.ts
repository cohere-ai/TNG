import assert from "node:assert/strict";
import { test } from "node:test";
import { Aes256Gcm, HkdfSha256 } from "@hpke/core";
import { Chacha20Poly1305 } from "@hpke/chacha20poly1305";
import { XWing } from "@hpke/hybridkem-x-wing";
import { createChunkedEncoding, createOhttpGateway, OhttpError, serializeKeyConfig } from "@hpke/ohttp";
import { seal, TngGatewayError } from "../src/index.ts";
import { encodeResponse } from "../src/vendor/bhttp.ts";
import { concat } from "../src/vendor/streams.ts";

const kem = new XWing();
const keyPair = await kem.generateKeyPair();
const publicKey = new Uint8Array(await kem.serializePublicKey(keyPair.publicKey));
const suites = [{ kdf: 1, aead: 3 }, { kdf: 1, aead: 2 }, { kdf: 1, aead: 1 }];
const xwing = serializeKeyConfig({ keyId: 7, kem: 0x647a, publicKey, cipherSuites: suites });
const x25519 = serializeKeyConfig({ keyId: 8, kem: 0x0020, publicKey: new Uint8Array(32).fill(9), cipherSuites: suites });
const p256 = Uint8Array.of(0, 7, 9, 0x00, 0x10, 0xaa, 0, 0, 0); // KEMs we don't use are skipped
const keys = concat([p256, x25519, xwing]);

async function bytes(body: ReadableStream<Uint8Array> | null): Promise<Uint8Array> {
  return new Uint8Array(await new Response(body).arrayBuffer());
}

/** Seals `request`, then answers it as an egress would, with `answer` as the inner response. */
async function roundTrip(
  answer: Response | Uint8Array,
  {
    tamper = (sealed: Uint8Array) => sealed,
    request = new Request("https://egress.test/v1/echo", { method: "POST", body: "hi" }),
    keyList = keys,
    aead = new Aes256Gcm() as Aes256Gcm | Chacha20Poly1305, // the one AEAD the gateway accepts
  } = {},
) {
  const { request: outer, open } = await seal(keyList, request);
  const body = await bytes(outer.body);
  const gateway = createOhttpGateway({
    keyId: 7,
    kem,
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
    kdfAeadPairs: [{ kdf: new HkdfSha256(), aead }],
    encoding: createChunkedEncoding(),
  });
  const prefixLength = 4 + new DataView(body.buffer).getUint32(0);
  const context = await gateway.decapsulateRequest([body.subarray(prefixLength)]);
  const inner = Array.from(await bytes(context.body), (b) => String.fromCharCode(b)).join(""); // byte for byte
  const source = answer instanceof Response ? encodeResponse(answer) : [answer];
  const sealed = await bytes((await context.encapsulateResponse(source)).body);
  const reply = new Response(tamper(sealed), {
    headers: { "content-type": "message/ohttp-chunked-res" },
  });
  return { outer, body, inner, opened: await open(reply) };
}

/** A request body that records whether it was cancelled. */
function trackedBody(chunks: Uint8Array[] = []) {
  const state = { cancelled: false };
  const body = new ReadableStream<Uint8Array>({
    start(c) {
      for (const chunk of chunks) c.enqueue(chunk);
    },
    cancel() {
      state.cancelled = true;
    },
  });
  return { state, body, request: new Request("https://egress.test/", { method: "POST", body, duplex: "half" } as RequestInit) };
}

test("prefers X-Wing and AES-256-GCM, adds TNG's key hint and outer headers, and opens the response", async () => {
  const request = new Request("https://egress.test/v1/echo", { method: "POST", headers: { authorization: "Bearer secret" }, body: "hi" });
  const big = "x".repeat(40_000); // more than one 16 KiB chunk
  const { outer, body, inner, opened } = await roundTrip(new Response(big, { status: 201 }), { request });
  assert.equal(outer.url, "https://egress.test/");
  assert.equal(outer.method, "POST");
  assert.equal(outer.redirect, "manual");
  assert.equal(outer.headers.get("x-tng-ohttp-api"), "/tng/tunnel");
  assert.equal(outer.headers.get("content-type"), "message/ohttp-chunked-req");
  assert.deepEqual([...outer.headers.keys()], ["content-type", "x-tng-ohttp-api"]); // nothing from the inner request
  assert.deepEqual(body.subarray(0, 10), Uint8Array.of(0x00, 0x00, 0x04, 0xc6, 0x1a, 0xc3, 0x09, 0x0a, 0xc0, 0x09));
  assert.deepEqual(body.subarray(10, 10 + 1216), publicKey);
  // BHTTP: indeterminate request, POST, empty scheme and authority, path, then Host first.
  assert.ok(inner.startsWith("\x02\x04POST\x00\x00\x08/v1/echo\x04host\x0begress.test"), JSON.stringify(inner));
  assert.ok(inner.includes("\x0dauthorization\x0dBearer secret"), JSON.stringify(inner));
  assert.equal(opened.status, 201);
  assert.equal(await opened.text(), big);
});

test("falls back to X25519 when the list has no usable X-Wing key", async () => {
  const unusableXWing = serializeKeyConfig({ keyId: 7, kem: 0x647a, publicKey, cipherSuites: [{ kdf: 2, aead: 2 }] });
  // A view into a larger buffer, as callers may pass, checks that offsets are respected.
  const list = concat([Uint8Array.of(0xff, 0xff), p256, unusableXWing, x25519]).subarray(2);
  const { request } = await seal(list, new Request("https://egress.test/"));
  const body = await bytes(request.body);
  assert.deepEqual(body.subarray(0, 8), Uint8Array.of(0x00, 0x00, 0x00, 0x24, 0x1a, 0x22, 0x0a, 0x20));
  assert.deepEqual(body.subarray(8, 40), new Uint8Array(32).fill(9));
});

test("a Host header the caller sets is sent instead of the URL's, once", async () => {
  const request = new Request("https://egress.test/v1/echo", { headers: { host: "api.example.com" } });
  const { inner } = await roundTrip(new Response("ok"), { request });
  assert.ok(inner.includes("\x04host\x0fapi.example.com"), JSON.stringify(inner));
  assert.equal(inner.split("\x04host").length, 2, JSON.stringify(inner));
});

test("without AES-256-GCM, ChaCha20-Poly1305 is preferred to AES-128-GCM", async () => {
  const keyList = serializeKeyConfig({ keyId: 7, kem: 0x647a, publicKey, cipherSuites: [{ kdf: 1, aead: 1 }, { kdf: 1, aead: 3 }] });
  const { opened } = await roundTrip(new Response("ok"), { keyList, aead: new Chacha20Poly1305() });
  assert.equal(await opened.text(), "ok");
});

test("exactly one Host is sent even when Connection names it", async () => {
  for (const headers of [{ connection: "host" }, { host: "api.example.com", connection: "host" }]) {
    const { inner } = await roundTrip(new Response("ok"), { request: new Request("https://egress.test/", { headers }) });
    const host = "host" in headers ? "\x04host\x0fapi.example.com" : "\x04host\x0begress.test";
    assert.ok(inner.includes(host), JSON.stringify(inner));
    assert.equal(inner.split("\x04host").length, 2, JSON.stringify(inner));
  }
});

test("header values keep their bytes both ways", async () => {
  const request = new Request("https://egress.test/", { headers: { "x-name": "\u00e9" } });
  const { inner } = await roundTrip(new Response("ok"), { request });
  assert.ok(inner.includes("\x06x-name\x01\xe9"), JSON.stringify(inner)); // E9, not UTF-8's C3 A9
});

test("hop-by-hop response fields are dropped, and others kept as they are", async () => {
  const field = (name: string, value: string) => `${String.fromCharCode(name.length)}${name}${String.fromCharCode(value.length)}${value}`;
  // Indeterminate response: status 200, fields, terminator, one 2-byte chunk, end of content and trailers.
  const raw = "\x03\x40\xc8" + field("transfer-encoding", "chunked") + field("connection", "keep-alive") + field("x-a", "b") +
    field("set-cookie", "a=1") + field("set-cookie", "b=2") +
    field("x-latin1", "\xe9") + field("x-utf8", "\xe6\x97\xa5") + // a raw E9 byte, and the UTF-8 bytes of 日
    "\x00\x02ok\x00\x00";
  const { opened } = await roundTrip(Uint8Array.from(raw, (c) => c.charCodeAt(0)));
  assert.equal(opened.headers.get("transfer-encoding"), null);
  assert.equal(opened.headers.get("connection"), null);
  assert.equal(opened.headers.get("x-a"), "b");
  assert.deepEqual(opened.headers.getSetCookie(), ["a=1", "b=2"]); // repeated fields are kept
  assert.equal(opened.headers.get("x-latin1"), "\xe9");
  assert.equal(opened.headers.get("x-utf8"), "\xe6\x97\xa5");
  assert.equal(await opened.text(), "ok");
});

test("asks for and decodes compressed responses, as fetch does", async () => {
  const request = new Request("https://egress.test/", { headers: { "accept-encoding": "zstd" } });
  for (const [coding, format] of [["gzip", "gzip"], ["deflate", "deflate"], ["br", "brotli"]] as const) {
    const body = new Response("hello").body!.pipeThrough(new CompressionStream(format as CompressionFormat));
    const answer = new Response(body, { headers: { "content-encoding": coding, "content-length": "99" } });
    const { inner, opened } = await roundTrip(answer, { request: request.clone() });
    assert.ok(inner.includes("\x0faccept-encoding\x11gzip, deflate, br"), JSON.stringify(inner));
    assert.equal(opened.headers.get("content-encoding"), null);
    assert.equal(opened.headers.get("content-length"), null);
    assert.equal(await opened.text(), "hello", coding);
  }
});

test("a 204, or the response to a HEAD, opens with no body", async () => {
  for (const [status, method] of [[204, "GET"], [200, "HEAD"]] as const) {
    const request = new Request("https://egress.test/", { method });
    const { opened } = await roundTrip(new Response(null, { status }), { request });
    assert.equal(opened.status, status);
    assert.equal(opened.body, null);
  }
});

test("a truncated or tampered response fails when its body is read", async () => {
  // The last 17 bytes are the empty final chunk, so cutting them leaves a response that is
  // complete apart from the chunk that proves it ended.
  for (const tamper of [
    (b: Uint8Array) => b.subarray(0, b.length - 1),
    (b: Uint8Array) => b.subarray(0, b.length - 17),
    (b: Uint8Array) => b.map((x, i) => (i === b.length - 20 ? x ^ 1 : x)),
  ]) {
    const { opened } = await roundTrip(new Response("hello"), { tamper });
    await assert.rejects(opened.text(), OhttpError);
  }
});

test("malformed or unusable key lists are refused", async () => {
  const unsupportedKdf = serializeKeyConfig({ keyId: 1, kem: 0x0020, publicKey: new Uint8Array(32), cipherSuites: [{ kdf: 2, aead: 3 }] });
  const withSuites = (length: number, extra: number[]) =>
    concat([Uint8Array.of(0, 3 + 32 + 2 + extra.length, 1, 0x00, 0x20), new Uint8Array(32), Uint8Array.of(0, length, ...extra)]);
  for (const [name, list] of Object.entries({
    "empty list": new Uint8Array(),
    "no usable KEM": p256,
    "unsupported KDF": unsupportedKdf,
    "truncated length": Uint8Array.of(0),
    "entry past the end": xwing.subarray(0, xwing.length - 1),
    "empty suite list": withSuites(0, []),
    "suite list not a multiple of 4": withSuites(6, [0, 1, 0, 2, 0, 0]),
  })) {
    await assert.rejects(seal(list, new Request("https://egress.test/")), OhttpError, name);
  }
});

test("an answer that isn't an encrypted response is a TngGatewayError", async () => {
  for (const response of [
    new Response("key not found", { status: 422 }),
    new Response(null, { status: 303 }),
    new Response("<html>", { headers: { "content-type": "text/html" } }), // a proxy's 200
  ]) {
    const { open } = await seal(xwing, new Request("https://egress.test/"));
    await assert.rejects(open(response), (error: unknown) => {
      assert.ok(error instanceof TngGatewayError);
      assert.equal(error.response, response);
      assert.equal(response.bodyUsed, false); // left for the caller to read
      return true;
    });
  }
});

test("cancelling the outer body before it is read cancels the caller's body", async () => {
  const { state, body, request } = trackedBody();
  const { request: outer } = await seal(xwing, request);
  await outer.body!.cancel();
  assert.ok(state.cancelled);
  assert.equal(body.locked, false);
});

test("cancelling the outer body during a read cancels the caller's body", async () => {
  const { state, request } = trackedBody([new Uint8Array(10)]);
  const { request: outer } = await seal(xwing, request);
  const reader = outer.body!.getReader();
  await reader.read(); // the key hint
  await reader.read(); // the first sealed chunk
  void reader.read().catch(() => {}); // waits on the caller's body, which sends nothing more
  await reader.cancel();
  assert.ok(state.cancelled);
});

test("a key that fails encapsulation releases the caller's body", async () => {
  // ML-KEM coefficients must be below 3329, so all-0xFF bytes are an invalid key.
  const invalid = serializeKeyConfig({ keyId: 1, kem: 0x647a, publicKey: new Uint8Array(1216).fill(0xff), cipherSuites: suites });
  const { state, body, request } = trackedBody();
  await assert.rejects(seal(invalid, request));
  assert.ok(state.cancelled);
  assert.equal(body.locked, false);
});

test("an aborted or already-read request is refused before any work", async () => {
  await assert.rejects(seal(xwing, new Request("https://egress.test/", { signal: AbortSignal.abort() })), { name: "AbortError" });
  const used = new Request("https://egress.test/", { method: "POST", body: "hi" });
  await used.text();
  await assert.rejects(seal(xwing, used), TypeError);
});
