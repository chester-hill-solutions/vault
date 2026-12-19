import { describe, expect, spyOn, test } from "bun:test";
import { trace, type Span, type Tracer } from "@opentelemetry/api";
import { githubAccountLogin, inspectGitHubRepository } from "./index.js";

const token = "ghp_syntheticCredentialForTests";
const resource = "example/.github";
const invalid = { ok: false, reason: "bad_response" } as const;

function stub(reply: () => Response) {
  const requests: Request[] = [];
  const fetch = (async (input, init) => {
    requests.push(new Request(input, init));
    return reply();
  }) as typeof globalThis.fetch;
  return { fetch, requests };
}

describe("fixed GitHub credential operations", () => {
  test("binds account identity and repository metadata to separate GitHub reads", async () => {
    const options = {
      ...stub(() => Response.json({
        login: "example-user", email: token, full_name: "Example/.gitHub",
        permissions: { push: true, admin: true }, private: true,
      })),
      url: "https://untrusted.invalid/", method: "POST", redirect: "follow",
    };
    expect(await githubAccountLogin(token, options)).toEqual({ ok: true, login: "example-user" });
    expect(await inspectGitHubRepository(token, resource, options))
      .toEqual({ ok: true, accessible: true, push: true });
    expect(options.requests.map((r) => r.url)).toEqual([
      "https://api.github.com/user", "https://api.github.com/repos/example/.github",
    ]);
    for (const request of options.requests) {
      expect(request.method).toBe("GET");
      expect(request.redirect).toBe("manual");
      expect(request.headers.get("authorization")).toBe("Bearer " + token);
      expect(request.headers.get("user-agent")).toBe("chs-credential-catalog");
      expect(request.body).toBeNull();
    }
  });

  test("omits unknown permission hints and preserves explicit read-only", async () => {
    for (const push of [false, null, "true", 1, undefined]) {
      const options = stub(() => Response.json({ full_name: resource, permissions: { push } }));
      expect(await inspectGitHubRepository(token, resource, options))
        .toEqual({ ok: true, accessible: true, ...(push === false ? { push } : {}) });
    }
  });

  test("refuses malformed credentials and noncanonical resources before I/O", async () => {
    const options = stub(() => Response.json({}));
    for (const secret of ["", "bad", token + "\n", token + " ", "x".repeat(256)]) {
      expect(await githubAccountLogin(secret, options)).toEqual(invalid);
      expect(await inspectGitHubRepository(secret, resource, options)).toEqual(invalid);
    }
    for (const target of [
      "owner", "owner/", "owner/.", "owner/..", "owner/../user", "owner/repo/issues",
      "//host/repo", "https://github.com/owner/repo", "owner/%2f", "owner/repo?x",
      "owner/repo#x", "owner\\repo", "owner/repo.git", "owner/repo.", "owner/repo\n",
      "owner--a/repo", "-owner/repo", "a".repeat(40) + "/repo", "owner/" + "a".repeat(101),
    ]) {
      expect(await inspectGitHubRepository(token, target, options)).toEqual(invalid);
    }
    expect(options.requests).toHaveLength(0);
  });

  test("rejects wrong targets, malformed bodies and reflected credentials", async () => {
    for (const body of [
      {}, { login: token }, { login: "unsafe\nname" }, { login: "x".repeat(40) },
      { full_name: "other/.github", permissions: { push: true } },
    ]) {
      const options = stub(() => Response.json(body));
      expect(await githubAccountLogin(token, options)).toEqual(invalid);
      expect(await inspectGitHubRepository(token, resource, options)).toEqual(invalid);
    }
    for (const raw of ["bad json", JSON.stringify({ full_name: resource, data: "a".repeat(1024 * 1024) })]) {
      expect(await inspectGitHubRepository(token, resource, stub(() => new Response(raw)))).toEqual(invalid);
    }
  });

  test("discards failed bodies without following redirects or echoing the response", async () => {
    for (const [status, reason] of [
      [302, "bad_response"], [401, "unauthorized"], [403, "insufficient_scope"],
      [404, "not_found"], [429, "rate_limited"], [504, "timeout"], [500, "bad_response"],
    ] as const) {
      let cancelled = false;
      const options = stub(() => new Response(new ReadableStream({
        start(controller) { controller.enqueue(new TextEncoder().encode(token)); },
        cancel() { cancelled = true; },
      }), { status, headers: { location: "https://untrusted.invalid/" + token } }));
      expect(await inspectGitHubRepository(token, resource, options)).toEqual({ ok: false, reason });
      expect(options.requests).toHaveLength(1);
      expect(cancelled).toBe(true);
    }
  });

  test("keeps transport errors out of results, logs and active spans", async () => {
    const seen: unknown[] = [];
    const tracer = spyOn(trace, "getTracer").mockReturnValue({
      startActiveSpan(name: string, fn: (span: Span) => unknown) {
        seen.push(name);
        return fn({
          setStatus(value) { seen.push(value); return this; },
          recordException(error) { seen.push(error); },
          setAttribute(key, value) { seen.push(key, value); return this; },
          end() {},
        } as Span);
      },
    } as Tracer);
    const logs = (["log", "warn", "error"] as const).map((key) =>
      spyOn(console, key).mockImplementation((...args) => { seen.push(...args); }));
    try {
      const options = stub(() => { throw new Error(token); });
      expect(await inspectGitHubRepository(token, resource, options)).toEqual({ ok: false, reason: "network" });
      expect(await githubAccountLogin(token, options)).toEqual({ ok: false, reason: "network" });
    } finally {
      tracer.mockRestore();
      for (const log of logs) log.mockRestore();
    }
    expect(seen).toContain("credential.verify");
    expect(Bun.inspect(seen)).not.toContain(token);
  });
});
