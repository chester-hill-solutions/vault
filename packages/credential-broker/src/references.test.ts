import { describe, expect, test } from "bun:test";
import { createCredentialManifest, providerCredentialCatalog } from "@chester-hill-solutions/credential-catalog";

import {
  PILOT_OPERATION,
  PILOT_REFERENCE,
  describeCredentialReference,
  listCredentialDescriptors,
  resolveCredentialReference,
} from "./references.js";

describe("credential references", () => {
  test("registers only the pilot descriptor with catalog metadata and no storage mapping", () => {
    const descriptors = listCredentialDescriptors();
    expect(descriptors).toHaveLength(1);
    const [descriptor] = descriptors;
    expect(descriptor).toEqual({
      ref: PILOT_REFERENCE,
      provider: "github",
      operations: [PILOT_OPERATION],
      providerMetadata: createCredentialManifest({ github: providerCredentialCatalog.github })[0]!,
    });
    const serialized = JSON.stringify(descriptor);
    expect(serialized).not.toContain("connection.github");
    expect(serialized).not.toContain("api.github.com");
    expect(serialized).not.toContain("tokenHost");
    expect(serialized).not.toContain("credentialRef");
    expect(serialized).not.toContain("verify");
    expect(serialized).not.toContain("github_pat_");
    expect(Object.isFrozen(descriptor)).toBe(true);
    expect(Object.isFrozen(descriptor?.operations)).toBe(true);
    expect(Object.isFrozen(descriptor?.providerMetadata)).toBe(true);
    expect(describeCredentialReference(PILOT_REFERENCE)).toBe(descriptor);
  });

  test("resolves the exact alias inside the verified workspace only", () => {
    expect(resolveCredentialReference(PILOT_REFERENCE, "tenant-a:agent-1")).toEqual({
      ref: PILOT_REFERENCE,
      provider: "github",
      workspaceId: "tenant-a:agent-1",
      credentialRef: "connection.github",
    });
    const foreign = resolveCredentialReference(PILOT_REFERENCE, "tenant-b:agent-2");
    expect(foreign?.workspaceId).toBe("tenant-b:agent-2");
    expect(foreign?.workspaceId).not.toBe("tenant-a:agent-1");
    for (const invalid of ["", " tenant:agent", "tenant agent", "tenant\n:agent", null, 42]) {
      expect(resolveCredentialReference(PILOT_REFERENCE, invalid)).toBeNull();
    }
  });

  test("refuses missing, near-match and traversal aliases without discovery", () => {
    const missing = [
      "vault://connection/gitlab",
      "vault://connection/github/",
      "VAULT://connection/github",
      "vault://connection/github?x=1",
      "vault://connection/github#x",
      "vault://connection/github%2f..%2fother",
      "vault://workspace/other/connection/github",
      "vault://connection/../connection/github",
      " github://connection/github",
      "",
    ];
    for (const ref of missing) {
      expect(describeCredentialReference(ref)).toBeUndefined();
      expect(resolveCredentialReference(ref, "tenant-a:agent-1")).toBeNull();
    }
    for (const ref of [undefined, null, 42, {}, ["vault://connection/github"]]) {
      expect(describeCredentialReference(ref)).toBeUndefined();
      expect(resolveCredentialReference(ref, "tenant-a:agent-1")).toBeNull();
    }
    expect(listCredentialDescriptors().map((entry) => entry.ref)).toEqual([PILOT_REFERENCE]);
  });

  test("does not let callers mutate the registry or resolved binding", () => {
    const descriptor = listCredentialDescriptors()[0]!;
    expect(() => { (descriptor.operations as string[]).push("github.repository.delete"); }).toThrow();
    const resolved = resolveCredentialReference(PILOT_REFERENCE, "tenant-a:agent-1")!;
    expect(() => { (resolved as { workspaceId: string }).workspaceId = "tenant-b:agent-2"; }).toThrow();
    expect(resolveCredentialReference(PILOT_REFERENCE, "tenant-a:agent-1")?.workspaceId).toBe("tenant-a:agent-1");
  });
});
