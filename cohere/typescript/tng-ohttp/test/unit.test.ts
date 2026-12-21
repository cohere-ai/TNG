import assert from "node:assert/strict";
import { test } from "node:test";
import { Aes256Gcm, HkdfSha256 } from "@hpke/core";
import { XWing } from "@hpke/hybridkem-x-wing";
import { createChunkedEncoding, createOhttpGateway, OhttpError, serializeKeyConfig } from "@hpke/ohttp";
import { seal } from "../src/index.ts";
import { encodeResponse } from "../src/vendor/bhttp.ts";
import { concat } from "../src/vendor/streams.ts";

const kem = new XWing();
const keyPair = await kem.generateKeyPair();
const publicKey = new Uint8Array(await kem.serializePublicKey(keyPair.publicKey));
const suites = [{ kdf: 1, aead: 3 }, { kdf: 1, aead: 2 }, { kdf: 1, aead: 1 }];
const xwing = serializeKeyConfig({ keyId: 7, kem: 0x647a, publicKey, cipherSuites: suites });
const x25519 = serializeKeyConfig({ keyId: 8, kem: 0x0020, publicKey: new Uint8Array(32), cipherSuites: suites });
const p256 = Uint8Array.of(0, 7, 9, 0x00, 0x10, 0xaa, 0, 0, 0); // KEMs we don't use are skipped

async function bytes(body: ReadableStream<Uint8Array> | null): Promise<Uint8Array> {
  return new Uint8Array(await new Response(body).arrayBuffer());
}

/** Seals a request, then answers it as an egress would with `response`. */
async function roundTrip(response: Response, cut = 0) {
  const { request: outer, open } = await seal(concat([p256, x25519, xwing]), new Request("https://egress.test/v1/chat", { method: "POST", body: "hi" }));
  const body = await bytes(outer.body);
  const gateway = createOhttpGateway({
    keyId: 7,
    kem,
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
    kdfAeadPairs: [{ kdf: new HkdfSha256(), aead: new Aes256Gcm() }],
    encoding: createChunkedEncoding(),
  });
  const prefixLength = 4 + new DataView(body.buffer).getUint32(0);
  const context = await gateway.decapsulateRequest([body.subarray(prefixLength)]);
  const inner = await bytes(context.body);
  const sealed = await bytes((await context.encapsulateResponse(encodeResponse(response))).body);
  const reply = new Response(sealed.subarray(0, sealed.length - cut), {
    headers: { "content-type": "message/ohttp-chunked-res" },
  });
  return { outer, body, inner, opened: await open(reply) };
}

test("prefers X-Wing, adds TNG's key hint and outer headers, and opens the response", async () => {
  const { outer, body, inner, opened } = await roundTrip(new Response("hello", { status: 201 }));
  assert.equal(outer.url, "https://egress.test/");
  assert.equal(outer.method, "POST");
  assert.equal(outer.headers.get("x-tng-ohttp-api"), "/tng/tunnel");
  assert.equal(outer.headers.get("content-type"), "message/ohttp-chunked-req");
  assert.deepEqual(body.subarray(0, 10), Uint8Array.of(0x00, 0x00, 0x04, 0xc6, 0x1a, 0xc3, 0x09, 0x0a, 0xc0, 0x09));
  assert.deepEqual(body.subarray(10, 10 + 1216), publicKey);
  // BHTTP: indeterminate request, POST, empty scheme and authority, path, then Host first.
  const text = new TextDecoder().decode(inner);
  assert.ok(text.startsWith("\x02\x04POST\x00\x00\x08/v1/chat\x04host\x0begress.test"), JSON.stringify(text));
  assert.equal(opened.status, 201);
  assert.equal(await opened.text(), "hello");
});

test("a truncated response fails when its body is read", async () => {
  const { opened } = await roundTrip(new Response("hello"), 1);
  await assert.rejects(opened.text());
});

test("a key list with no usable config is refused", async () => {
  await assert.rejects(seal(p256, new Request("https://egress.test/")), OhttpError);
  const chachaOnly = serializeKeyConfig({ keyId: 1, kem: 0x0020, publicKey: new Uint8Array(32), cipherSuites: [{ kdf: 2, aead: 3 }] });
  await assert.rejects(seal(chachaOnly, new Request("https://egress.test/")), OhttpError);
});

test("an answer that isn't an encrypted response is a TngGatewayError", async () => {
  const { open } = await seal(xwing, new Request("https://egress.test/"));
  await assert.rejects(open(new Response("key not found", { status: 422 })), { name: "TngGatewayError" });
});
