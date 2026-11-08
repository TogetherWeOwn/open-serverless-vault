// SPDX-License-Identifier: AGPL-3.0-or-later
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createFixedCounterpartyFetch } from "../src/services/outbound-fetch";

const HOST = "api.counterparty.test";
const BASE = `https://${HOST}`;
const canary = "CANARY-SECRET-TOKEN-0123456789";
const bodyCanary = "CANARY-BODY-9876543210";

const config = {
  allowedHosts: [HOST, "other.counterparty.test"],
  endpoints: { send: `${BASE}/v1/send`, status: `${BASE}/v1/status` },
};

beforeEach(() => {
  vi.stubGlobal(
    "fetch",
    vi.fn(() => {
      throw new Error("Network disabled");
    }),
  );
});
afterEach(() => {
  try {
    expect(fetch).not.toHaveBeenCalled();
  } finally {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  }
});

type Config = Parameters<typeof createFixedCounterpartyFetch>[0];
type Step = Response | Error | ((req: Request) => Response);
function harness(steps: Step[] = [], cfg: Config = config) {
  const seen: Request[] = [];
  const queue = [...steps];
  const transport = vi.fn(async (req: Request) => {
    seen.push(req);
    const step = queue.shift() ?? new Response("ok", { status: 200 });
    if (step instanceof Error) throw step;
    return typeof step === "function" ? step(req) : step;
  });
  return { seen, transport, call: createFixedCounterpartyFetch(cfg, transport) };
}
const redirect = (status: number, location: string | null) =>
  new Response(null, { status, headers: location === null ? {} : { location } });

async function failure(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    return `${(e as Error).name} ${(e as Error).message} ${String((e as Error).cause ?? "")}`;
  }
  throw new Error("expected rejection");
}

describe("configuration", () => {
  it.each([
    ["http scheme", { allowedHosts: [HOST], endpoints: { a: `http://${HOST}/x` } }],
    ["credentials", { allowedHosts: [HOST], endpoints: { a: `https://u:p@${HOST}/x` } }],
    ["hash", { allowedHosts: [HOST], endpoints: { a: `${BASE}/x#frag` } }],
    ["non-default port", { allowedHosts: [HOST], endpoints: { a: `${BASE}:8443/x` } }],
    ["malformed url", { allowedHosts: [HOST], endpoints: { a: "not a url" } }],
    ["host not allowlisted", { allowedHosts: [HOST], endpoints: { a: "https://evil.test/x" } }],
    [
      "private ipv4 literal",
      { allowedHosts: ["10.0.0.1"], endpoints: { a: "https://10.0.0.1/x" } },
    ],
    ["ipv6 literal", { allowedHosts: ["[::1]"], endpoints: { a: "https://[::1]/x" } }],
    ["wildcard host", { allowedHosts: ["*.counterparty.test"], endpoints: { a: `${BASE}/x` } }],
    ["host with port", { allowedHosts: [`${HOST}:443`], endpoints: { a: `${BASE}/x` } }],
    ["host with url syntax", { allowedHosts: [`https://${HOST}`], endpoints: { a: `${BASE}/x` } }],
    ["host with path", { allowedHosts: [`${HOST}/x`], endpoints: { a: `${BASE}/x` } }],
    [
      "non-ascii host",
      { allowedHosts: ["bücher.test"], endpoints: { a: "https://bücher.test/x" } },
    ],
    [
      "maxRedirects too high",
      { allowedHosts: [HOST], endpoints: { a: `${BASE}/x` }, maxRedirects: 11 },
    ],
    [
      "maxRedirects negative",
      { allowedHosts: [HOST], endpoints: { a: `${BASE}/x` }, maxRedirects: -1 },
    ],
    [
      "maxRedirects fractional",
      { allowedHosts: [HOST], endpoints: { a: `${BASE}/x` }, maxRedirects: 1.5 },
    ],
  ])("rejects %s at creation", (_name, cfg) => {
    expect(() => createFixedCounterpartyFetch(cfg, vi.fn())).toThrow();
  });

  it("snapshots config so later mutation has no effect", async () => {
    const endpoints: Record<string, string> = { send: `${BASE}/v1/send` };
    const allowedHosts = [HOST];
    const { seen, transport } = harness();
    const call = createFixedCounterpartyFetch({ allowedHosts, endpoints }, transport);
    endpoints.send = "https://evil.test/steal";
    endpoints.extra = `${BASE}/extra`;
    allowedHosts.push("evil.test");
    await call("send");
    expect(seen[0]?.url).toBe(`${BASE}/v1/send`);
    await expect(call("extra")).rejects.toThrow();
    expect(seen).toHaveLength(1);
  });
});

describe("configured calls", () => {
  it("performs GET against the configured endpoint with manual redirects", async () => {
    const { seen, call } = harness([new Response("hi", { status: 200 })]);
    const res = await call("status");
    expect(await res.text()).toBe("hi");
    expect(seen[0]?.method).toBe("GET");
    expect(seen[0]?.url).toBe(`${BASE}/v1/status`);
    expect(seen[0]?.redirect).toBe("manual");
  });

  it("performs POST with headers and body", async () => {
    const { seen, call } = harness();
    await call("send", {
      method: "POST",
      headers: { "content-type": "application/json", "x-k": "v" },
      body: '{"a":1}',
    });
    expect(seen[0]?.method).toBe("POST");
    expect(seen[0]?.headers.get("x-k")).toBe("v");
    expect(await seen[0]?.text()).toBe('{"a":1}');
  });

  it("fails unknown endpoint before transport", async () => {
    const { transport, call } = harness();
    await expect(call("nope")).rejects.toThrow();
    await expect(call("__proto__")).rejects.toThrow();
    expect(transport).not.toHaveBeenCalled();
  });

  it.each([`${BASE}/other`, "https://evil.test/x", "/v1/send", "//evil.test/x"])(
    "does not accept a URL surface (%s)",
    async (target) => {
      const { transport, call } = harness();
      await expect(call(target)).rejects.toThrow();
      expect(transport).not.toHaveBeenCalled();
    },
  );
});

describe("redirects", () => {
  it.each([301, 302, 303, 307, 308])(
    "follows %i to a relative same-origin target",
    async (status) => {
      const { seen, call } = harness([redirect(status, "/v1/moved?x=1"), new Response("done")]);
      const res = await call("status");
      expect(await res.text()).toBe("done");
      expect(seen.map((r) => r.url)).toEqual([`${BASE}/v1/status`, `${BASE}/v1/moved?x=1`]);
    },
  );

  it("follows an absolute same-origin target", async () => {
    const { seen, call } = harness([redirect(302, `${BASE}/abs`), new Response("done")]);
    await call("status");
    expect(seen[1]?.url).toBe(`${BASE}/abs`);
  });

  it.each([301, 302, 303])(
    "rewrites POST to GET on %i and drops body and content headers",
    async (status) => {
      const { seen, call } = harness([redirect(status, "/next"), new Response("done")]);
      await call("send", {
        method: "POST",
        headers: { "content-type": "text/plain", "x-keep": "1" },
        body: bodyCanary,
      });
      expect(seen[1]?.method).toBe("GET");
      expect(seen[1]?.headers.get("content-type")).toBeNull();
      expect(seen[1]?.headers.get("x-keep")).toBe("1");
      expect(await seen[1]?.text()).toBe("");
    },
  );

  it.each([307, 308])("preserves POST and body on %i same-origin", async (status) => {
    const { seen, call } = harness([redirect(status, "/next"), new Response("done")]);
    await call("send", {
      method: "POST",
      headers: { "content-type": "text/plain" },
      body: "payload",
    });
    expect(seen[1]?.method).toBe("POST");
    expect(seen[1]?.headers.get("content-type")).toBe("text/plain");
    expect(await seen[1]?.text()).toBe("payload");
  });

  it.each([
    ["follows", "/next"],
    ["refuses", "https://other.counterparty.test/next"],
  ])("%s redirects while body cancellation is pending", async (outcome, location) => {
    let finishCancellation!: () => void;
    const pending = new Promise<void>((resolve) => {
      finishCancellation = resolve;
    });
    const response = new Response("unused", { status: 302, headers: { location } });
    const cancel = vi.spyOn(response.body!, "cancel").mockReturnValue(pending);
    const terminal = new Response("done");
    const { seen, call } = harness([response, terminal]);
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const result = await Promise.race([
        call("status").then(
          (value) => value,
          (error: unknown) => error,
        ),
        new Promise<string>((resolve) => {
          timer = setTimeout(() => resolve("timed out"), 100);
        }),
      ]);
      expect(cancel).toHaveBeenCalledOnce();
      if (outcome === "follows") {
        expect(result).toBe(terminal);
        expect(seen.map((r) => r.url)).toEqual([`${BASE}/v1/status`, `${BASE}/next`]);
      } else {
        expect(result).toBeInstanceOf(Error);
        expect((result as Error).message).toBe("Outbound request refused");
        expect(seen).toHaveLength(1);
      }
    } finally {
      clearTimeout(timer);
      finishCancellation();
    }
  });

  it.each(["synchronous", "asynchronous"])(
    "ignores %s redirect-body cancellation errors",
    async (mode) => {
      const response = new Response("unused", {
        status: 302,
        headers: { location: "/next" },
      });
      vi.spyOn(response.body!, "cancel").mockImplementation(() => {
        const error = new Error(canary);
        if (mode === "synchronous") throw error;
        return Promise.reject(error);
      });
      const terminal = new Response("done");
      const { call, seen } = harness([response, terminal]);
      expect(await call("status")).toBe(terminal);
      expect(seen).toHaveLength(2);
    },
  );

  it("leaves terminal response bodies owned by the caller", async () => {
    const response = new Response("done");
    const cancel = vi.spyOn(response.body!, "cancel");
    const { call } = harness([response]);
    expect(await call("status")).toBe(response);
    expect(cancel).not.toHaveBeenCalled();
    expect(await response.text()).toBe("done");
  });

  it("returns non-redirect 304 responses untouched", async () => {
    const { seen, call } = harness([new Response(null, { status: 304 })]);
    expect((await call("status")).status).toBe(304);
    expect(seen).toHaveLength(1);
  });

  it.each([
    ["allowlisted other host", "https://other.counterparty.test/x"],
    ["unlisted host", "https://evil.test/x"],
    ["protocol-relative other host", "//other.counterparty.test/x"],
    ["private ipv4 literal", "https://10.0.0.5/x"],
    ["loopback ipv4 literal", "https://127.0.0.1/x"],
    ["ipv6 literal", "https://[::1]/x"],
    ["private ipv6 literal", "https://[fd00::1]/x"],
    ["http downgrade", `http://${HOST}/x`],
    ["other port", `${BASE}:8443/x`],
    ["userinfo spoof", `https://${HOST}@evil.test/x`],
    ["userinfo credentials", `https://user:pw@${HOST}/x`],
    ["suffix spoof", `https://${HOST}.evil.test/x`],
    ["prefix spoof", `https://evil-${HOST}/x`],
    ["hash fragment", `${BASE}/x#frag`],
    ["other scheme", `ftp://${HOST}/x`],
  ])("rejects redirect to %s without dispatching it", async (_n, target) => {
    const { seen, call } = harness([redirect(302, target), new Response("must not be reached")]);
    await expect(
      call("send", { method: "POST", headers: { authorization: canary }, body: bodyCanary }),
    ).rejects.toThrow();
    expect(seen).toHaveLength(1);
  });

  it.each([
    ["missing", null],
    ["empty", ""],
    ["blank", "   "],
    ["malformed", "http://[bad"],
  ])("rejects %s Location", async (_n, location) => {
    const { seen, call } = harness([redirect(302, location)]);
    await expect(call("status")).rejects.toThrow();
    expect(seen).toHaveLength(1);
  });

  it("rejects redirect loops by normalized URL", async () => {
    const { seen, call } = harness([
      redirect(302, "/a"),
      redirect(302, `${BASE.toUpperCase()}/./a/../b`),
      redirect(302, "/a"),
      new Response("unreachable"),
    ]);
    await expect(call("status")).rejects.toThrow();
    expect(seen.length).toBeLessThanOrEqual(3);
    expect(seen.map((r) => r.url).filter((u) => u === `${BASE}/a`)).toHaveLength(1);
  });

  it("rejects an immediate self-redirect", async () => {
    const { seen, call } = harness([redirect(302, "/v1/status")]);
    await expect(call("status")).rejects.toThrow();
    expect(seen).toHaveLength(1);
  });

  it("enforces the default bound of 3 redirects", async () => {
    const hops = (n: number) => Array.from({ length: n }, (_, i) => redirect(302, `/h${i}`));
    const ok = harness([...hops(3), new Response("end")]);
    expect(await (await ok.call("status")).text()).toBe("end");
    const bad = harness([...hops(4), new Response("end")]);
    await expect(bad.call("status")).rejects.toThrow();
    expect(bad.seen).toHaveLength(4);
  });

  it("honours maxRedirects 0 and 10", async () => {
    const zero = harness([redirect(302, "/a"), new Response("end")], {
      ...config,
      maxRedirects: 0,
    });
    await expect(zero.call("status")).rejects.toThrow();
    expect(zero.seen).toHaveLength(1);

    const hops = Array.from({ length: 10 }, (_, i) => redirect(302, `/h${i}`));
    const ten = harness([...hops, new Response("end")], { ...config, maxRedirects: 10 });
    expect(await (await ten.call("status")).text()).toBe("end");
  });
});

describe("diagnostics", () => {
  it("keeps canaries and targets out of errors and logs", async () => {
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation(() => {}),
    );
    const target = "https://evil.test/leak?t=CANARY-TARGET";
    const messages: string[] = [];

    const bad = harness([redirect(302, target)]);
    messages.push(
      await failure(
        bad.call("send", {
          method: "POST",
          headers: { authorization: canary },
          body: bodyCanary,
        }),
      ),
    );
    expect(bad.seen.map((r) => r.url)).not.toContain(target);

    const boom = harness([new Error(`connect failed ${canary} ${bodyCanary} ${BASE}/v1/send`)]);
    messages.push(
      await failure(
        boom.call("send", {
          method: "POST",
          headers: { authorization: canary },
          body: bodyCanary,
        }),
      ),
    );
    messages.push(await failure(harness().call(`unknown-${canary}`)));

    for (const m of messages) {
      expect(m).not.toContain(canary);
      expect(m).not.toContain(bodyCanary);
      expect(m).not.toContain("CANARY-TARGET");
      expect(m).not.toContain("evil.test");
      expect(m).not.toContain(HOST);
    }
    for (const s of spies) {
      expect(s).not.toHaveBeenCalled();
      s.mockRestore();
    }
  });
});
