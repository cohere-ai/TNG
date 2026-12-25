# cohere-tng-ohttp

Seals HTTP requests for a TNG egress with OHTTP and opens its streamed responses, in TNG's
tunnel format. For TypeScript code that talks to a TNG egress directly, without running
tng-ingress or keeping any key state, in environments such as Node 22.18+ and Cloudflare Workers.
Browsers aren't currently supported: most can't upload a streamed body. Use `tng-wasm` there.

**Preview.** The API may change before 1.0.

## Install

Each TNG release, from the first one after 2.1.0, attaches the package to its GitHub release.
Replace `<version>` with that release's version:

```sh
npm install https://github.com/cohere-ai/tng/releases/download/v<version>/cohere-tng-ohttp-<version>.tgz
```

## Use

```ts
import { seal, TngGatewayError } from "cohere-tng-ohttp";

// The egress's application/ohttp-keys list, verified by you (for example from tng-ingress's
// GET /.well-known/ohttp-gateway).
const keys = new Uint8Array(await keyResponse.arrayBuffer());

const { request, open } = await seal(
  keys,
  new Request("https://egress.example.com/api/items", { method: "POST", headers, body }),
);
request.headers.set("x-routing-key", "route-a"); // outer routing headers, if any
const response = await open(await fetch(request));
```

- The inner request's URL is where the egress serves. Its path, query, headers and body are
  encrypted. The upstream server behind the egress sees its path and `Host`, which you can
  override with a `host` header.
- `request` is a `POST /` to the same origin, with only TNG's tunnel headers. Add your routing
  headers to it.
- Bodies stream both ways. The request body is sealed as it is uploaded, and the response body is
  decrypted as it is read. A truncated response makes reading its body fail.
- Keys: X-Wing (post-quantum hybrid) is preferred, then X25519. AEADs: AES-256-GCM, then
  ChaCha20-Poly1305, then AES-128-GCM: the first in that order that the key offers.

`open` throws `TngGatewayError` when the egress answers with anything other than an encrypted
response. Its `response` is the egress's own, unread. A 422 means the egress doesn't have the key,
so fetch a fresh list. A streamed body can't be resent, so retrying is up to you.

## What it doesn't do

- Fetch or verify keys, or check when they expire.
- What tng-ingress does around the encryption: forwarding some paths unencrypted
  (`direct_forward`), copying body fields into routing headers (`body_field_headers`), and
  mapping errors.

## Development

```sh
npm ci
npm run build
npm test                                 # unit tests
TNG_BIN=/path/to/tng npm run test:e2e    # against a real egress
```

`src/vendor/` is copied from `@hpke/ohttp` (MIT, see `licenses/hpke-js/LICENSE.txt`), which
doesn't export its binary HTTP code. Changes are marked with `Cohere:` comments.
