import { describe, expect, it } from "bun:test";

import { createMemoryAuditSink, createNoopAuditSink } from "./audit.js";

describe("vault audit sinks", () => {
  it("records the supplied events in order on a stable events array", () => {
    const sink = createMemoryAuditSink();
    const events = sink.events;
    const first = {
      action: "secret.read" as const,
      outcome: "ok" as const,
      workspaceId: "ws",
      key: "first",
      at: "2026-11-15T00:00:00.000Z",
    };
    const second = {
      ...first,
      action: "secret.write" as const,
      key: "second",
    };

    sink.record(first);
    sink.record(second);

    expect(sink.events).toBe(events);
    expect(sink.events).toEqual([first, second]);
    expect(sink.events[0]).toBe(first);
    expect(sink.events[1]).toBe(second);
  });

  it("provides a no-op sink", () => {
    expect(() => createNoopAuditSink().record({
      action: "secret.read",
      outcome: "ok",
      workspaceId: "ws",
      key: "key",
      at: "2026-11-15T00:00:00.000Z",
    })).not.toThrow();
  });
});
