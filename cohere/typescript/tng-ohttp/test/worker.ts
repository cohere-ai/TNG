// A Worker for the e2e tests, run in workerd: it seals each request it gets for the egress at
// EGRESS_URL, with keys from KEYS_URL, and returns the opened response.
import { seal } from "cohere-tng-ohttp";

export default {
  async fetch(request: Request, env: { EGRESS_URL: string; KEYS_URL: string }): Promise<Response> {
    const keys = new Uint8Array(await (await fetch(env.KEYS_URL)).arrayBuffer());
    const { pathname, search } = new URL(request.url);
    const inner = new Request(env.EGRESS_URL + pathname + search, request);
    const { request: outer, open } = await seal(keys, inner);
    return open(await fetch(outer));
  },
};
