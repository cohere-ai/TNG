// Runs `seal` against a real TNG egress, with keys from a tng-ingress's
// `GET /.well-known/ohttp-gateway`, as callers get them. TNG_BIN is the `tng` binary to launch.
// Both run with `no_ra`, so attestation isn't covered. The package is imported by name, so this
// runs the built `dist/` through `package.json`'s exports, as installs do (`npm run test:e2e`
// builds first). The streaming tests also run through a Worker in workerd, Cloudflare Workers'
// runtime (test/worker.ts).
import assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { gzipSync } from "node:zlib";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { build } from "esbuild";
import { seal, TngGatewayError } from "cohere-tng-ohttp";

const TNG_BIN = process.env.TNG_BIN;

let upstream: Server;
let tng: ChildProcess;
let workerd: ChildProcess;
let egressUrl: string;
let workerdUrl: string;
let keys: Uint8Array;
let upstreamGotData = () => {};

before(async () => {
  assert.ok(TNG_BIN, "set TNG_BIN to the tng binary");
  upstream = createServer(async (req, res) => {
    if (req.url === "/sse") {
      res.writeHead(200, { "content-type": "text/event-stream" });
      for (let i = 0; i < 3; i++) {
        res.write(`data: ${i}\n\n`);
        await new Promise((r) => setTimeout(r, 300));
      }
      return res.end();
    }
    if (req.url === "/gzip") {
      // Compressed whatever the request asked for.
      res.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip" });
      return res.end(gzipSync(JSON.stringify({ acceptEncoding: req.headers["accept-encoding"] })));
    }
    if (req.url === "/too-many") {
      res.writeHead(429, { "content-type": "application/json" });
      return res.end('{"message":"slow down"}');
    }
    let length = 0;
    for await (const chunk of req) {
      length += chunk.length;
      upstreamGotData();
    }
    res.writeHead(200, { "content-type": "application/json", "x-test": "a" });
    res.end(JSON.stringify({ line: `${req.method} ${req.url} HTTP/${req.httpVersion}`, host: req.headers.host, length }));
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const upstreamPort = (upstream.address() as AddressInfo).port;
  const egressPort = await freePort();
  const ingressPort = await freePort();
  egressUrl = `http://127.0.0.1:${egressPort}`;

  const config = {
    add_egress: [{
      mapping: { in: { host: "127.0.0.1", port: egressPort }, out: { host: "127.0.0.1", port: upstreamPort } },
      ohttp: { key: { source: "self_generated", rotation_interval: 3600 } },
      no_ra: true,
    }],
    add_ingress: [{
      mapping: { in: { host: "127.0.0.1", port: ingressPort }, out: { host: "127.0.0.1", port: egressPort } },
      ohttp: {},
      no_ra: true,
    }],
  };
  tng = spawn(TNG_BIN!, ["launch", "--config-content", JSON.stringify(config)], { stdio: "inherit" });

  const keysUrl = `http://127.0.0.1:${ingressPort}/.well-known/ohttp-gateway`;
  await retry(async () => {
    const res = await fetch(keysUrl);
    assert.equal(res.status, 200, await res.clone().text());
    assert.equal(res.headers.get("content-type"), "application/ohttp-keys");
    keys = new Uint8Array(await res.arrayBuffer());
  });

  // workerd takes one bundled module, with the egress and key URLs as bindings.
  const dir = mkdtempSync(join(tmpdir(), "tng-ohttp-workerd-"));
  await build({ entryPoints: ["test/worker.ts"], bundle: true, format: "esm", outfile: join(dir, "worker.js") });
  const workerdPort = await freePort();
  workerdUrl = `http://127.0.0.1:${workerdPort}`;
  writeFileSync(join(dir, "config.capnp"), `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "main", worker = (
      modules = [(name = "worker.js", esModule = embed "worker.js")],
      compatibilityDate = "2026-12-01",
      bindings = [(name = "EGRESS_URL", text = "${egressUrl}"), (name = "KEYS_URL", text = "${keysUrl}")],
      globalOutbound = "net",
    )),
    (name = "net", network = (allow = ["local"])),
  ],
  sockets = [(name = "http", address = "127.0.0.1:${workerdPort}", http = (), service = "main")],
);`);
  // Without install scripts, `.bin/workerd` is a Node launcher that starts the binary, so it runs
  // in its own process group, which `after` stops as a whole.
  workerd = spawn("node_modules/.bin/workerd", ["serve", join(dir, "config.capnp")], { stdio: "inherit", detached: true });
  await retry(async () => assert.equal((await fetch(`${workerdUrl}/echo`)).status, 200));
});

after(() => {
  tng?.kill();
  upstream?.close();
  try {
    if (workerd?.pid) process.kill(-workerd.pid);
  } catch {} // already exited
});

async function retry(attempt: () => Promise<void>) {
  for (let i = 0; ; i++) {
    try {
      return await attempt();
    } catch (error) {
      if (i === 50) throw error;
      await new Promise((r) => setTimeout(r, 200));
    }
  }
}

async function send(request: Request, keyList = keys): Promise<Response> {
  const { request: outer, open } = await seal(keyList, request);
  return open(await fetch(outer));
}

// Each request is sealed either here, in Node, or by the Worker in workerd.
const runtimes: Record<string, (request: Request) => Promise<Response>> = {
  node: (request) => send(request),
  workerd: (request) => {
    const { pathname, search } = new URL(request.url);
    return fetch(workerdUrl + pathname + search, request);
  },
};

for (const [runtime, via] of Object.entries(runtimes)) {
  test(`${runtime}: streams a request body; the upstream gets an origin-form request with the caller's Host`, { timeout: 10_000 }, async () => {
    // The second chunk is only produced once the upstream has received data, so this completes
    // only if the body is sealed and sent as it is read, not buffered first.
    const received = new Promise<void>((resolve) => (upstreamGotData = resolve));
    const chunks = [new Uint8Array(40_000).fill(97), new Uint8Array(40_000).fill(98)];
    let next = 0;
    const body = new ReadableStream({
      async pull(c) {
        if (next === 1) await received;
        if (next < chunks.length) c.enqueue(chunks[next++]);
        else c.close();
      },
    });
    const res = await via(
      new Request(`${egressUrl}/echo?x=1`, {
        method: "POST",
        headers: { host: "api.example.com:8080" },
        body,
        duplex: "half",
      } as RequestInit),
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("x-test"), "a");
    assert.deepEqual(await res.json(), {
      line: "POST /echo?x=1 HTTP/1.1",
      // Node's fetch sets Host from the URL, so the Worker gets, and passes on, its own address.
      host: runtime === "node" ? "api.example.com:8080" : new URL(workerdUrl).host,
      length: 80_000,
    });
  });

  test(`${runtime}: decodes a compressed response once`, async () => {
    const res = await via(new Request(`${egressUrl}/gzip`));
    assert.deepEqual(await res.json(), { acceptEncoding: "gzip, br" });
  });

  test(`${runtime}: streams the response as the upstream sends it`, async () => {
    const res = await via(new Request(`${egressUrl}/sse`));
    const reader = res.body!.getReader();
    const decoder = new TextDecoder();
    const first = await reader.read();
    assert.equal(decoder.decode(first.value), "data: 0\n\n");
    let rest = "";
    for (let r = await reader.read(); !r.done; r = await reader.read()) rest += decoder.decode(r.value);
    assert.equal(rest, "data: 1\n\ndata: 2\n\n");
  });
}

test("passes the upstream's error status through", async () => {
  const res = await send(new Request(`${egressUrl}/too-many`, { method: "POST", body: "{}" }));
  assert.equal(res.status, 429);
  assert.deepEqual(await res.json(), { message: "slow down" });
});

test("seals with each KEM and AEAD the egress offers", async () => {
  for (const kem of [0x647a, 0x0020]) {
    for (const aead of [0x0001, 0x0002, 0x0003]) {
      const res = await send(new Request(`${egressUrl}/echo`, { method: "POST", body: "hi" }), only(kem, aead));
      assert.equal((await res.json()).length, 2, `kem ${kem} aead ${aead}`);
    }
  }
});

test("an unknown key gets a TngGatewayError with the egress's 422", async () => {
  const wrong = keys.slice();
  // The X25519 half of the first (X-Wing) key: any 32 bytes are a valid X25519 key, while a
  // flipped bit in the ML-KEM half can make the key invalid, so seal would fail locally.
  wrong[5 + 1184] ^= 1;
  await assert.rejects(send(new Request(`${egressUrl}/echo`), wrong), (error: unknown) => {
    assert.ok(error instanceof TngGatewayError);
    assert.equal(error.response.status, 422);
    return true;
  });
});

/** The egress's config for `kem`, offering only `aead`. */
function only(kem: number, aead: number): Uint8Array {
  const view = new DataView(keys.buffer);
  for (let o = 0; o < keys.length; o += 2 + view.getUint16(o)) {
    if (view.getUint16(o + 3) !== kem) continue;
    const npk = kem === 0x647a ? 1216 : 32;
    const out = new Uint8Array(2 + 3 + npk + 2 + 4);
    const v = new DataView(out.buffer);
    v.setUint16(0, out.length - 2);
    out.set(keys.subarray(o + 2, o + 5 + npk), 2);
    v.setUint16(5 + npk, 4);
    v.setUint16(7 + npk, 0x0001);
    v.setUint16(9 + npk, aead);
    return out;
  }
  throw new Error(`no key with KEM ${kem}`);
}

function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = createServer().listen(0, "127.0.0.1", () => {
      const port = (s.address() as AddressInfo).port;
      s.close(() => resolve(port));
    });
  });
}
