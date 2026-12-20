import { expect, it } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

it("bundles and encrypts in a Worker-like runtime without process or persistence drivers", async () => {
  const directory = mkdtempSync(join(tmpdir(), "vault-core-worker-"));
  try {
    const output = join(directory, "core.mjs");
    const build = await Bun.build({ entrypoints: [join(import.meta.dir, "core.ts")], target: "browser", outdir: directory, naming: "core.mjs" });
    expect(build.success).toBe(true);
    const execution = Bun.spawnSync([
      "node", "--experimental-vm-modules", "--input-type=module", "--eval", `
        import assert from 'node:assert/strict';
        import { webcrypto } from 'node:crypto';
        import { readFileSync } from 'node:fs';
        import { createContext, SourceTextModule } from 'node:vm';
        const context = createContext({ crypto: webcrypto, TextEncoder, TextDecoder, btoa, atob, console });
        const code = readFileSync(process.argv[1], 'utf8') + \`\n
          globalThis.exercise = async () => {
            if (typeof process !== 'undefined') throw new Error('Unexpected process global');
            const records = new Map();
            const storage = {
              async get(key) { return records.get(key); },
              async put(key, value) { records.set(key, value); },
              async delete(key) { return records.delete(key); },
              async list({prefix}) { return new Map([...records].filter(([key]) => key.startsWith(prefix))); },
            };
            const vault = new Vault(createKeyValueVaultStore(storage), 'ab'.repeat(32));
            await vault.setSecret('worker', 'api', 'worker-secret');
            return { value: await vault.getSecret('worker', 'api'), raw: JSON.stringify([...records.values()]) };
          };
        \`;
        const module = new SourceTextModule(code, { context });
        await module.link(() => { throw new Error('Driver-free core contains an external import'); });
        await module.evaluate();
        assert.equal(module.namespace.createPostgresVaultStore, undefined);
        assert.equal(typeof module.namespace.createD1VaultStore, 'function');
        const result = await context.exercise();
        assert.equal(result.value, 'worker-secret');
        assert(!result.raw.includes('worker-secret'));
        assert(result.raw.includes('v3:'));
      `, output,
    ]);
    expect(new TextDecoder().decode(execution.stderr)).not.toContain("Driver-free core contains an external import");
    expect(execution.exitCode).toBe(0);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
