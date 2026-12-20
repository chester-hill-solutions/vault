import { describe, expect, test } from "bun:test";
import { createSecretIntake, type SecretIntakeRequest, type SecretRequestAuditEvent } from "./request.js";

const BASE = "https://intake.test";

function sequenceRandom(): (size: number) => Uint8Array {
  let counter = 0;
  return (size) => {
    counter += 1;
    const bytes = new Uint8Array(size);
    for (let index = 0; index < size; index++) bytes[index] = (counter * 31 + index) % 256;
    return bytes;
  };
}

function writer() {
  const writes: Array<{ workspaceId: string; key: string; value: string }> = [];
  return {
    writes,
    setSecret(workspaceId: string, key: string, value: string) {
      writes.push({ workspaceId, key, value });
    },
  };
}

function formToken(html: string): string {
  const match = /name="token" value="([0-9a-f]+)"/.exec(html);
  if (!match) throw new Error("form token missing");
  return match[1]!;
}

function submit(path: string, token: string, value: string, extra: Record<string, string> = {}): Request {
  return new Request(`${BASE}${path}`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ token, value, ...extra }).toString(),
  });
}

function delayedSubmit(path: string, token: string, value: string, extra: Record<string, string> = {}) {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const bytes = new TextEncoder().encode(new URLSearchParams({ token, value, ...extra }).toString());
  const request = new Request(`${BASE}${path}`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new ReadableStream<Uint8Array>({
      async pull(controller) {
        await gate;
        controller.enqueue(bytes);
        controller.close();
      },
    }),
  });
  return { request, release };
}

function intake(overrides: Partial<Parameters<typeof createSecretIntake>[0]> = {}) {
  const write = writer();
  const events: SecretRequestAuditEvent[] = [];
  let clock = 1_800_000_000_000;
  const subject = createSecretIntake({
    write,
    audit: (event) => events.push(event),
    now: () => clock,
    randomBytes: sequenceRandom(),
    ...overrides,
  });
  return {
    subject,
    write,
    events,
    advance: (ms: number) => {
      clock += ms;
    },
    input: (patch: Partial<SecretIntakeRequest> = {}): SecretIntakeRequest => ({
      workspaceId: "ws-1",
      key: "github.token",
      label: "GitHub token",
      ...patch,
    }),
  };
}

describe("secret intake", () => {
  test("serves a hardened one-time form", async () => {
    const { subject, input } = intake();
    const ticket = subject.request(input({ label: "Token & <key>" }));
    const response = await subject.handle(new Request(`${BASE}${ticket.path}`));
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toContain("no-store");
    expect(response.headers.get("referrer-policy")).toBe("no-referrer");
    expect(response.headers.get("x-frame-options")).toBe("DENY");
    expect(response.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    const html = await response.text();
    expect(html).toContain("Token &amp; &lt;key&gt;");
    expect(html).toContain("github.token");
    expect(html).toContain("!doctype html");
  });

  test("stores the value without echoing it and reports one receipt", async () => {
    const { subject, write, events, input } = intake();
    const ticket = subject.request(input());
    const page = await subject.handle(new Request(`${BASE}${ticket.path}`));
    const token = formToken(await page.text());
    const response = await subject.handle(submit(ticket.path, token, "s3cr3t-value"));
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain("Secret stored");
    expect(html).not.toContain("s3cr3t-value");
    expect(write.writes).toEqual([{ workspaceId: "ws-1", key: "github.token", value: "s3cr3t-value" }]);
    expect(subject.result(ticket.id)?.stage).toBe("received");
    expect(subject.result(ticket.id)?.receipt?.key).toBe("github.token");
    expect(events.map((event) => `${event.action}:${event.outcome}`)).toEqual(["submitted:ok"]);
    const replay = await subject.handle(submit(ticket.path, token, "again"));
    expect(replay.status).toBe(410);
    expect(write.writes).toHaveLength(1);
  });

  test("refuses a wrong token and burns the link after repeated failures", async () => {
    const { subject, write, input } = intake({ maxAttempts: 3 });
    const ticket = subject.request(input());
    for (let attempt = 0; attempt < 3; attempt++) {
      const response = await subject.handle(submit(ticket.path, "00", "value"));
      expect(response.status).toBe(403);
    }
    expect(write.writes).toHaveLength(0);
    expect(subject.result(ticket.id)?.stage).toBe("expired");
    const after = await subject.handle(submit(ticket.path, "00", "value"));
    expect(after.status).toBe(410);
  });

  test("rejects a cross-site submission before writing", async () => {
    const { subject, write, input } = intake();
    const ticket = subject.request(input());
    const page = await subject.handle(new Request(`${BASE}${ticket.path}`));
    const token = formToken(await page.text());
    const request = submit(ticket.path, token, "value");
    request.headers.set("sec-fetch-site", "cross-site");
    const response = await subject.handle(request);
    expect(response.status).toBe(403);
    expect(write.writes).toHaveLength(0);
  });

  test("rejects non-form content and oversized values", async () => {
    const { subject, write, input } = intake({ maxValueBytes: 4 });
    const ticket = subject.request(input());
    const page = await subject.handle(new Request(`${BASE}${ticket.path}`));
    const token = formToken(await page.text());
    const json = await subject.handle(new Request(`${BASE}${ticket.path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token, value: "value" }),
    }));
    expect(json.status).toBe(415);
    const large = await subject.handle(submit(ticket.path, token, "12345"));
    expect(large.status).toBe(413);
    expect(write.writes).toHaveLength(0);
  });

  test("expires a link without writing", async () => {
    const { subject, write, advance, input } = intake({ ttlMs: 60_000 });
    const ticket = subject.request(input());
    advance(60_001);
    expect(subject.result(ticket.id)?.stage).toBe("expired");
    const response = await subject.handle(new Request(`${BASE}${ticket.path}`));
    expect(response.status).toBe(410);
    expect(write.writes).toHaveLength(0);
  });

  test("supports cancellation", async () => {
    const { subject, write, input } = intake();
    const ticket = subject.request(input());
    const page = await subject.handle(new Request(`${BASE}${ticket.path}`));
    const token = formToken(await page.text());
    const response = await subject.handle(submit(ticket.path, token, "", { action: "cancel" }));
    expect(response.status).toBe(200);
    expect(subject.result(ticket.id)?.stage).toBe("cancelled");
    expect(write.writes).toHaveLength(0);
    expect(subject.cancel(ticket.id)).toBe(false);
  });

  test("keeps the request usable when the vault write fails", async () => {
    const { subject, input } = intake();
    const ticket = subject.request(input());
    const page = await subject.handle(new Request(`${BASE}${ticket.path}`));
    const token = formToken(await page.text());
    const failing = createSecretIntake({
      write: { setSecret: () => Promise.reject(new Error("nope")) },
      now: () => 1_800_000_000_000,
      randomBytes: sequenceRandom(),
    });
    const failedTicket = failing.request(input());
    const failedPage = await failing.handle(new Request(`${BASE}${failedTicket.path}`));
    const failedToken = formToken(await failedPage.text());
    expect((await failing.handle(submit(failedTicket.path, failedToken, "value"))).status).toBe(500);
    expect(failing.result(failedTicket.id)?.stage).toBe("pending");
    expect((await subject.handle(submit(ticket.path, token, "value"))).status).toBe(200);
  });

  test("bounds concurrent requests and validates the mount path", () => {
    const { subject, input } = intake({ maxPending: 2 });
    subject.request(input());
    subject.request(input({ key: "second.key" }));
    expect(() => subject.request(input({ key: "third.key" }))).toThrow("Too many pending");
    expect(() => createSecretIntake({ write: writer(), pathPrefix: "secret" })).toThrow(TypeError);
    expect(() => createSecretIntake({ write: writer(), pathPrefix: "/secret/" })).toThrow(TypeError);
  });

  test("refuses cancellation while a write is in flight instead of claiming nothing was stored", async () => {
    let release!: () => void;
    const stored: string[] = [];
    const subject = createSecretIntake({
      write: {
        async setSecret(_workspaceId, _key, value) {
          await new Promise<void>((resolve) => { release = resolve; });
          stored.push(value);
        },
      },
      now: () => 1_800_000_000_000,
      randomBytes: sequenceRandom(),
    });
    const ticket = subject.request({ workspaceId: "ws-1", key: "github.token", label: "GitHub token" });
    const html = await (await subject.handle(new Request(`${BASE}${ticket.path}`))).text();
    const token = formToken(html);
    const first = subject.handle(submit(ticket.path, token, "secret-value"));
    await new Promise((resolve) => setTimeout(resolve, 5));

    expect(subject.cancel(ticket.id)).toBe(false);
    const cancel = await subject.handle(submit(ticket.path, token, "", { action: "cancel" }));
    expect(cancel.status).toBe(409);
    expect(await cancel.text()).not.toContain("Nothing was stored");
    expect(subject.result(ticket.id)?.stage).toBe("pending");

    release();
    expect((await first).status).toBe(200);
    expect(stored).toEqual(["secret-value"]);
    expect(subject.result(ticket.id)?.stage).toBe("received");
  });

  test("does not write a submission whose link was cancelled while its body was still arriving", async () => {
    const { subject, write, input } = intake();
    const ticket = subject.request(input());
    const token = formToken(await (await subject.handle(new Request(`${BASE}${ticket.path}`))).text());
    const { request, release } = delayedSubmit(ticket.path, token, "late-secret");
    const pending = subject.handle(request);
    await new Promise((resolve) => setTimeout(resolve, 5));

    expect(subject.cancel(ticket.id)).toBe(true);
    release();
    const response = await pending;
    expect(response.status).toBe(410);
    expect(await response.text()).toContain("Nothing was stored");
    expect(write.writes).toHaveLength(0);
    expect(subject.result(ticket.id)?.stage).toBe("cancelled");
  });

  test("does not report a stored secret as cancelled when another submission stored it first", async () => {
    const { subject, write, input } = intake();
    const ticket = subject.request(input());
    const token = formToken(await (await subject.handle(new Request(`${BASE}${ticket.path}`))).text());
    const { request: cancelRequest, release } = delayedSubmit(ticket.path, token, "", { action: "cancel" });
    const pendingCancel = subject.handle(cancelRequest);
    await new Promise((resolve) => setTimeout(resolve, 5));

    const stored = await subject.handle(submit(ticket.path, token, "stored-secret"));
    expect(stored.status).toBe(200);
    const cancel = await (async () => { release(); return pendingCancel; })();
    expect(cancel.status).toBe(409);
    expect(await cancel.text()).not.toContain("Nothing was stored");
    expect(write.writes).toHaveLength(1);
    expect(subject.result(ticket.id)?.stage).toBe("received");
  });
});
