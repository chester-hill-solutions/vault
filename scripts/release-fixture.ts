#!/usr/bin/env bun
/**
 * R2 release fixture: build uniquely versioned local archives with resolved
 * internal dependencies, install them into a clean temporary consumer without
 * workspace links, run runtime and type smoke checks, and record SHA-256 hashes.
 */

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const releaseDir = join(root, ".release");
const packageDirs = ["vault", "credential-catalog", "credential-broker"] as const;

const PINNED = {
  "credential-catalog": {
    version: "0.4.0",
    archive: "chester-hill-solutions-credential-catalog-0.4.0.tgz",
    sha256: "4d5be97909c7f9a876da12e0aaddb7ee2f2fa7878564e3bf5220df8db14a7962",
  },
  vault: {
    version: "0.9.0",
    archive: "chester-hill-solutions-vault-0.9.0.tgz",
    sha256: "17c45e1e27990a3086299e040b48075296400cc2f8a97b444ed638419842e928",
  },
} as const;

// The build lock owns both the immutable source URL and archive integrity.
// Consumers already vendor these packages, so publish exact versions in the pack.
const lock = Bun.JSONC.parse(readFileSync(join(root, "bun.lock"), "utf8"));
const foundations = ["encoding", "telemetry"].map(id => {
  const name = `@chester-hill-solutions/${id}`;
  const [spec, , integrity] = lock.packages[name];
  const url = spec.slice(name.length + 1);
  const tarball = new URL(url).pathname.split("/").at(-1)!;
  const version = tarball.match(/-(\d+\.\d+\.\d+)\.tgz$/)?.[1];
  if (!version || tarball !== `chester-hill-solutions-${id}-${version}.tgz` ||
      !/^https:\/\/raw\.githubusercontent\.com\/chester-hill-solutions\/cf-opencode\/[0-9a-f]{40}\/tools\/vendor\//.test(url)) {
    throw new Error(`Review the source pin for ${name}`);
  }
  return { name, version, tarball, url, integrity };
});

function run(command: string[], cwd: string, label: string): void {
  const result = spawnSync(command[0]!, command.slice(1), { cwd, stdio: "inherit" });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`${label} failed with exit ${result.status}`);
}

function sha256(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function sha512Base64(path: string): string {
  return createHash("sha512").update(readFileSync(path)).digest("base64");
}

const manifests = new Map<string, Record<string, unknown>>();
const versions = new Map<string, string>();
for (const dir of packageDirs) {
  const manifest = JSON.parse(
    readFileSync(join(root, "packages", dir, "package.json"), "utf8"),
  ) as Record<string, unknown>;
  const name = manifest.name;
  const version = manifest.version;
  if (typeof name !== "string" || typeof version !== "string") {
    throw new Error(`packages/${dir}/package.json is missing name or version`);
  }
  const pinned = PINNED[dir as keyof typeof PINNED];
  if (pinned && version === pinned.version) {
    throw new Error(`${name} reuses pinned version ${version}; bump before packing`);
  }
  manifests.set(dir, manifest);
  versions.set(name, version);
}

run(["bun", "run", "build"], root, "bun run build");

rmSync(releaseDir, { recursive: true, force: true });
mkdirSync(releaseDir, { recursive: true });

interface Artifact {
  directory: string;
  name: string;
  version: string;
  tarball: string;
  path: string;
  sha256: string;
  dependencies: Record<string, string>;
}

const artifacts = new Map<string, Artifact>();
for (const dir of packageDirs) {
  const source = manifests.get(dir)!;
  const name = source.name as string;
  const version = source.version as string;
  const dependencies: Record<string, string> = {};
  for (const [dependency, spec] of Object.entries(
    (source.dependencies ?? {}) as Record<string, string>,
  )) {
    const foundation = foundations.find(item => item.name === dependency);
    if (foundation) {
      if (spec !== foundation.url) throw new Error(`Stale lock for ${dependency}`);
      dependencies[dependency] = foundation.version;
    } else if (spec === "workspace:*") {
      const resolved = versions.get(dependency);
      if (!resolved) throw new Error(`Unresolved workspace dependency ${dependency}`);
      dependencies[dependency] = resolved;
    } else {
      dependencies[dependency] = spec;
    }
  }
  const packed: Record<string, unknown> = {
    name,
    version,
    description: source.description,
    type: source.type ?? "module",
    license: source.license,
    files: source.files,
    main: source.main,
    types: source.types,
    exports: source.exports,
    dependencies,
    private: source.private,
  };
  const stage = join(releaseDir, "stage", dir, "package");
  rmSync(join(releaseDir, "stage", dir), { recursive: true, force: true });
  mkdirSync(stage, { recursive: true });
  cpSync(join(root, "packages", dir, "dist"), join(stage, "dist"), { recursive: true });
  const license = join(root, "packages", dir, "LICENSE");
  cpSync(existsSync(license) ? license : join(root, "LICENSE"), join(stage, "LICENSE"));
  const readme = join(root, "packages", dir, "README.md");
  cpSync(
    existsSync(readme) ? readme : join(root, "README.md"),
    join(stage, "README.md"),
  );
  const manifestText = JSON.stringify(packed, null, 2) + "\n";
  if (manifestText.includes("workspace:")) {
    throw new Error(`Packed ${name} still contains a workspace specifier`);
  }
  writeFileSync(join(stage, "package.json"), manifestText);
  const tarball = `chester-hill-solutions-${dir}-${version}.tgz`;
  const path = join(releaseDir, tarball);
  rmSync(path, { force: true });
  // Bun's packer writes a reproducible archive (fixed entry order and
  // timestamps) while keeping package.json, README.md, LICENSE and dist/.
  run(
    ["bun", "pm", "pack", "--ignore-scripts", "--destination", releaseDir],
    stage,
    `bun pm pack ${tarball}`,
  );
  if (!existsSync(path)) throw new Error(`bun pm pack did not create ${tarball}`);
  const digest = sha256(path);
  const pinned = PINNED[dir as keyof typeof PINNED];
  if (pinned && digest === pinned.sha256) {
    throw new Error(`Packed ${name} has the pinned archive hash; new bytes expected`);
  }
  artifacts.set(dir, { directory: dir, name, version, tarball, path, sha256: digest, dependencies });
}

const tsc = join(root, "packages", "vault", "node_modules", ".bin", "tsc");
if (!existsSync(tsc)) throw new Error("TypeScript binary is missing; run bun install first");

const consumer = mkdtempSync(join(tmpdir(), "vault-release-consumer-"));
try {
  const artifactDir = join(consumer, "artifacts");
  mkdirSync(artifactDir, { recursive: true });
  for (const artifact of artifacts.values()) {
    cpSync(artifact.path, join(artifactDir, artifact.tarball));
  }
  for (const source of foundations) {
    const path = join(artifactDir, source.tarball);
    if (process.env.VENDORED) {
      cpSync(join(process.env.VENDORED, source.tarball), path);
    } else {
      const response = await fetch(source.url, { redirect: "error" });
      if (!response.ok) throw new Error(`Could not fetch ${source.name}: HTTP ${response.status}`);
      writeFileSync(path, new Uint8Array(await response.arrayBuffer()));
    }
    if (`sha512-${sha512Base64(path)}` !== source.integrity) {
      throw new Error(`Pinned archive integrity mismatch for ${source.name}`);
    }
  }
  const consumerDependencies: Record<string, string> = {
    // Vault's optional Postgres peer is needed only to import the full root
    // entry; the packed ./core entry stays driver-free.
    "drizzle-orm": "0.45.2",
  };
  const overrides: Record<string, string> = {};
  for (const artifact of [...artifacts.values(), ...foundations]) {
    const spec = `file:./artifacts/${artifact.tarball}`;
    consumerDependencies[artifact.name] = spec;
    overrides[artifact.name] = spec;
  }
  writeFileSync(
    join(consumer, "package.json"),
    JSON.stringify({
      name: "vault-release-smoke",
      private: true,
      type: "module",
      dependencies: consumerDependencies,
      overrides,
    }, null, 2) + "\n",
  );
  writeFileSync(
    join(consumer, "smoke.ts"),
    `import assert from "node:assert/strict";
import * as vault from "@chester-hill-solutions/vault";
import * as core from "@chester-hill-solutions/vault/core";
import * as request from "@chester-hill-solutions/vault/request";
import * as catalog from "@chester-hill-solutions/credential-catalog";
import * as broker from "@chester-hill-solutions/credential-broker";

assert.equal(typeof vault.Vault, "function");
assert.equal(vault.Vault, core.Vault);
assert.equal(typeof vault.createPostgresVaultStore, "function");
assert.equal(typeof core.createKeyValueVaultStore, "function");
assert.equal(typeof core.createDelegationLedger, "function");
assert.equal(typeof core.createCredentialOperation, "function");
assert.equal(typeof core.createSecretConcealer, "function");
assert.equal(typeof request.createSecretIntake, "function");
assert.equal(typeof catalog.createOAuth2TokenProvider, "function");
assert.equal(typeof catalog.requestOAuth2AccessToken, "function");
assert.equal(typeof catalog.providerCredentialCatalog.github, "object");
assert.equal(typeof broker.createCredentialBroker, "function");
assert.equal(typeof broker.parseGitHubInspectRequest, "function");
assert.equal(typeof broker.classifyInspectResult, "function");
assert.equal(broker.PILOT_REFERENCE, "vault://connection/github");
assert.equal(broker.listCredentialDescriptors().length, 1);

const masterKey = "a1".repeat(32);
const store = vault.createInMemoryVaultStore();
const writer = new vault.Vault(store, masterKey);
await writer.setSecret("tenant:agent", "connection.github", "synthetic-packed-marker");
const ciphertext = await store.get("tenant:agent", "connection.github");
assert.ok(ciphertext?.startsWith("v3:"));
assert.equal(await writer.getSecret("tenant:agent", "connection.github"), "synthetic-packed-marker");

// Compatibility: read an old unbound v2 fixture, then reencrypt upgrades it.
const derived = await vault.deriveWorkspaceKey(masterKey, "tenant:agent");
const ref = await vault.keyFingerprint(masterKey);
const legacy = await vault.encryptForWrite("legacy-v2-value", derived, ref, { mode: "reader-first", previous: null });
assert.ok(legacy.startsWith("v2:"));
await store.set("tenant:agent", "legacy", legacy);
assert.equal(await writer.getSecret("tenant:agent", "legacy"), "legacy-v2-value");
assert.equal(await writer.reencryptSecret("tenant:agent", "legacy"), true);
assert.ok((await store.get("tenant:agent", "legacy"))?.startsWith("v3:"));

// A delegated lease over the packed ledger admits once.
const fixture = core.createMemoryDelegationStore();
const ledger = core.createDelegationLedger(fixture);
const now = 2_000_000_000_000;
const identity = {
  tenantId: "tenant", workspaceId: "tenant:agent", agentId: "agent",
  userId: "user", sessionId: "session", authorityExpiresAt: now + 60_000,
};
const binding = {
  identity, approverId: "owner", issuer: "packed-consumer",
  reference: broker.PILOT_REFERENCE, credentialRef: "connection.github",
  credentialRevision: "rev-1", policyRevision: "policy-1",
  operation: broker.GITHUB_INSPECT_OPERATION, resource: "chester-hill-solutions/vault",
  credentialExpiresAt: now + 60_000,
};
const current = {
  identity: { ...identity }, credentialRevision: "rev-1", policyRevision: "policy-1",
  credentialExpiresAt: now + 60_000,
};
const issued = await ledger.issue({ id: "req-packed", binding, now });
assert.equal(issued.ok, true);
const approved = await ledger.decide({
  requestId: "req-packed", approverId: "owner", decision: "approve",
  leaseId: "lease-packed", now, current,
});
assert.equal(approved.ok, true);
const admitted = await ledger.admit({
  requestId: "req-packed", operationId: "op-packed", attemptId: "att-packed",
  now: now + 1, current,
});
assert.equal(admitted.ok, true);
if (!admitted.ok) throw new Error("admission failed");
assert.equal(admitted.kind, "admitted");
const replayed = await ledger.admit({
  requestId: "req-packed", operationId: "op-packed", attemptId: "att-other",
  now: now + 2, current,
});
assert.equal(replayed.ok && replayed.kind, "replay");

const conceal = core.createSecretConcealer({ secrets: ["abc"] });
assert.equal(conceal.redact("x abc " + btoa("abc") + " y"), "x [redacted] [redacted] y");
console.log("packed consumer smoke: ok");
`,
  );
  writeFileSync(
    join(consumer, "smoke-types.ts"),
    `import type { VaultStore, SecretStore } from "@chester-hill-solutions/vault";
import type { DelegationLedger, DelegationBinding, MemoryDelegationStore } from "@chester-hill-solutions/vault/core";
import type { SecretIntake } from "@chester-hill-solutions/vault/request";
import type { OAuth2TokenProvider, CredentialFields } from "@chester-hill-solutions/credential-catalog";
import type { CredentialReferenceDescriptor, SafeInspectResult, CredentialBroker } from "@chester-hill-solutions/credential-broker";

declare const store: VaultStore;
declare const secretStore: SecretStore;
declare const ledger: DelegationLedger;
declare const fixture: MemoryDelegationStore;
declare const binding: DelegationBinding;
declare const intake: SecretIntake;
declare const provider: OAuth2TokenProvider;
declare const field: CredentialFields<"github">;
declare const descriptor: CredentialReferenceDescriptor;
declare const result: SafeInspectResult;
declare const broker: CredentialBroker;
void store; void secretStore; void ledger; void fixture; void binding; void intake;
void provider; void field; void descriptor; void result; void broker;
`,
  );
  run(
    ["bun", "install", ...(process.env.VENDORED ? ["--offline"] : []), "--ignore-scripts"],
    consumer,
    "clean consumer bun install",
  );
  const installedRoot = realpathSync(join(consumer, "node_modules", "@chester-hill-solutions"));
  if (installedRoot.startsWith(join(root, "packages"))) {
    throw new Error("Clean consumer resolved workspace links instead of packed files");
  }
  for (const artifact of artifacts.values()) {
    const installed = JSON.parse(
      readFileSync(join(consumer, "node_modules", ...artifact.name.split("/"), "package.json"), "utf8"),
    ) as { version?: string; dependencies?: Record<string, string> };
    if (installed.version !== artifact.version) {
      throw new Error(`Consumer installed ${artifact.name}@${installed.version}, expected ${artifact.version}`);
    }
    for (const [dependency, range] of Object.entries(installed.dependencies ?? {})) {
      if (range.startsWith("workspace:")) {
        throw new Error(`Installed ${artifact.name} still references ${dependency} as workspace:`);
      }
    }
  }
  for (const source of foundations) {
    const installed = JSON.parse(
      readFileSync(join(consumer, "node_modules", ...source.name.split("/"), "package.json"), "utf8"),
    ) as { version?: string };
    if (installed.version !== source.version) {
      throw new Error(`Consumer installed ${source.name}@${installed.version}, expected ${source.version}`);
    }
  }
  run(["bun", "run", "smoke.ts"], consumer, "clean consumer smoke");
  run(
    [
      tsc,
      "--noEmit",
      "--strict",
      "--target",
      "ES2022",
      "--module",
      "ESNext",
      "--moduleResolution",
      "bundler",
      "--lib",
      "ES2022,DOM",
      "--skipLibCheck",
      "smoke-types.ts",
    ],
    consumer,
    "clean consumer typecheck",
  );
} finally {
  rmSync(consumer, { recursive: true, force: true });
}

const manifest = {
  schema: 1,
  bun: process.versions.bun,
  pinnedArchives: PINNED,
  packages: [...artifacts.values()].map((artifact) => ({
    name: artifact.name,
    version: artifact.version,
    tarball: artifact.tarball,
    sha256: artifact.sha256,
    dependencies: artifact.dependencies,
  })),
  checks: {
    build: "passed",
    packedManifestsResolved: "passed",
    cleanConsumerInstall: "passed (temporary directory removed)",
    cleanConsumerSmoke: "passed",
    cleanConsumerTypecheck: "passed",
  },
};
writeFileSync(join(releaseDir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
console.log(JSON.stringify(manifest, null, 2));
