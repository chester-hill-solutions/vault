import { describe, expect, test } from "bun:test";

import {
  GITHUB_INSPECT_OPERATION,
  classifyInspectResult,
  createGitHubInspectExecutor,
  normalizeGitHubRepositoryResource,
  parseGitHubInspectRequest,
  projectInspectOutcome,
  type GitHubInspectOutcome,
} from "./agent-operations.js";
import { PILOT_REFERENCE } from "./references.js";

const workspaceId = "tenant-a:agent-1";
const valid = {
  ref: PILOT_REFERENCE,
  operation: GITHUB_INSPECT_OPERATION,
  resource: "Chester-Hill-Solutions/Vault",
};

describe("agent inspect operation", () => {
  test("accepts the exact pilot request and canonicalizes the repository", () => {
    const parsed = parseGitHubInspectRequest(valid, workspaceId);
    expect(parsed).toEqual({
      ok: true,
      request: {
        reference: {
          ref: PILOT_REFERENCE,
          provider: "github",
          workspaceId,
          credentialRef: "connection.github",
        },
        operation: GITHUB_INSPECT_OPERATION,
        resource: "chester-hill-solutions/vault",
      },
    });
    expect(normalizeGitHubRepositoryResource("chester-hill-solutions/vault")).toBe("chester-hill-solutions/vault");
    expect(normalizeGitHubRepositoryResource("a/b")).toBe("a/b");
  });

  test("rejects wrong operations, resources, extra fields and unsupported inputs before any read", () => {
    const cases: Array<[unknown, string]> = [
      [{ ...valid, operation: "github.repository.delete" }, "unsupported_operation"],
      [{ ...valid, operation: "__proto__" }, "unsupported_operation"],
      [{ ...valid, resource: "https://github.com/chester-hill-solutions/vault" }, "invalid_resource"],
      [{ ...valid, resource: "//evil.example/steal" }, "invalid_resource"],
      [{ ...valid, resource: "chester-hill-solutions/vault/extra" }, "invalid_resource"],
      [{ ...valid, resource: "chester-hill-solutions/.." }, "invalid_resource"],
      [{ ...valid, resource: "chester-hill-solutions/." }, "invalid_resource"],
      [{ ...valid, resource: "chester hill/vault" }, "invalid_resource"],
      [{ ...valid, resource: "chester-hill-solutions/vault\n" }, "invalid_resource"],
      [{ ...valid, resource: "" }, "invalid_resource"],
      [{ ...valid, resource: 42 }, "invalid_request"],
      [{ ...valid, ref: "vault://connection/gitlab" }, "unknown_reference"],
      [{ ...valid, extra: true }, "invalid_request"],
      [{ ...valid, body: "{}" }, "invalid_request"],
      [{ ...valid, headers: { authorization: "Bearer x" } }, "invalid_request"],
      [{ ref: PILOT_REFERENCE, operation: GITHUB_INSPECT_OPERATION }, "invalid_request"],
      [{ ...valid, method: "POST" }, "invalid_request"],
      [[valid], "invalid_request"],
      [null, "invalid_request"],
      ["value", "invalid_request"],
    ];
    for (const [input, reason] of cases) {
      expect(parseGitHubInspectRequest(input, workspaceId)).toEqual({ ok: false, reason });
    }
  });

  test("rejects foreign workspaces and accessor inputs without invoking getters", () => {
    expect(parseGitHubInspectRequest(valid, "other-workspace")).toMatchObject({ ok: true });
    expect(parseGitHubInspectRequest(valid, "")).toEqual({ ok: false, reason: "unknown_reference" });
    let called = false;
    const accessor = { ...valid };
    Object.defineProperty(accessor, "resource", {
      enumerable: true,
      get() { called = true; return "chester-hill-solutions/vault"; },
    });
    expect(parseGitHubInspectRequest(accessor, workspaceId)).toEqual({ ok: false, reason: "invalid_request" });
    expect(called).toBe(false);
    expect(parseGitHubInspectRequest(Object.create(valid), workspaceId)).toEqual({
      ok: false,
      reason: "invalid_request",
    });
  });

  test("projects provider outcomes onto the closed safe schema", () => {
    const secret = "github_pat_synthetic_marker";
    expect(projectInspectOutcome({ ok: true })).toEqual({ accessible: true });
    expect(Object.keys(projectInspectOutcome({ ok: true, accountLabel: secret }))).toEqual(["accessible"]);
    expect(projectInspectOutcome({ ok: false, reason: "insufficient_scope" })).toEqual({
      accessible: false,
      reason: "insufficient_scope",
    });
    for (const malformed of [
      { ok: "yes" },
      { ok: 1 },
      { accessible: true },
      { ok: false, reason: "raw upstream body " + secret },
      { ok: false },
      { ok: true, nested: { accessible: true } },
    ]) {
      const projected = projectInspectOutcome(malformed);
      expect(projected.accessible).toBe(false);
      expect(JSON.stringify(projected)).not.toContain(secret);
    }
    const providerFalse: GitHubInspectOutcome = { ok: false, reason: "not_found" };
    expect(projectInspectOutcome(providerFalse)).toEqual({ accessible: false, reason: "not_found" });
  });

  test("classifies accessible and refused results for durable attempts", () => {
    expect(classifyInspectResult({ accessible: true })).toEqual({ outcome: "succeeded" });
    expect(classifyInspectResult({ accessible: false, reason: "insufficient_scope" })).toEqual({
      outcome: "refused",
      reason: "insufficient_scope",
    });
  });

  test("binds the trusted handler contract and never exposes the secret in its result", async () => {
    const secret = "github_pat_synthetic_marker";
    let seen: unknown;
    const execute = createGitHubInspectExecutor(
      async (context) => {
        seen = { ...context, secret: undefined };
        return context.secret === secret ? { ok: true } : { ok: false, reason: "unauthorized" };
      },
      {
        operation: GITHUB_INSPECT_OPERATION,
        resource: "chester-hill-solutions/vault",
        workspaceId,
        credentialRef: "connection.github",
        revision: "rev-1",
      },
    );
    const result = await execute(secret);
    expect(result).toEqual({ accessible: true });
    expect(JSON.stringify(result)).not.toContain(secret);
    expect(seen).toEqual({
      operation: GITHUB_INSPECT_OPERATION,
      resource: "chester-hill-solutions/vault",
      workspaceId,
      credentialRef: "connection.github",
      revision: "rev-1",
      secret: undefined,
    });
    expect(await execute("other")).toEqual({ accessible: false, reason: "unauthorized" });
    expect(await execute("")).toEqual({ accessible: false, reason: "bad_response" });
  });
});
