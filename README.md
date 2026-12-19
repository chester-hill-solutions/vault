# Vault

- [Vault 0.9.0](packages/vault/src) — workspace credential storage, operation policy, audit events, redaction and storage adapters. Start with [the core exports](packages/vault/src/core.ts) and [operation tests](packages/vault/src/credential-operation.test.ts).
- [Credential catalog 0.4.0](packages/credential-catalog/src) — provider descriptors, validation and verification fixtures.

Both source trees match CHS revision `1529a1e310a6b0c93b9e8ea3cadf94007dbcda62`.
[The PostgreSQL test fixture](packages/vault/test/database.ts) substitutes public PGlite
and Drizzle for the monorepo's test-only database helper. Production builds exclude it.
Vault installs the same public encoding and telemetry archives as Aboiteau;
[their source is available here](https://github.com/chester-hill-solutions/chs-foundations/tree/aboiteau-75d2f81/packages).

## Build and compare

Use Bun 1.4.4, Node.js 26 and a POSIX shell with Bash, curl, shasum, tar and diff. From a clean checkout:

```sh
bun install --frozen-lockfile --ignore-scripts
bun run verify
bun run typecheck
bun run test
```

[verify.sh](verify.sh) builds the packages, downloads their public archives from
[Aboiteau at 75d2f81](https://github.com/chester-hill-solutions/cf-opencode/tree/75d2f81e8458db0871c42ee4554e26510b5d8294/tools/vendor),
checks SHA-256 before extraction and compares every file under `dist/`.
This verifies JavaScript and declarations, not archive metadata or test provenance.
No CHS account or provider credentials are needed.

## Maintaining the mirror

Chester Hill Solutions maintains the packages in its upstream monorepo. This MIT-licensed
snapshot contains editable source and tests. The workspace manifests and lockfile are
for independent builds; `private: true` prevents accidental publication to a package registry.
For a new snapshot, import only the matching package sources and fixtures, update the
archive pins, run the checks above and tag a new revision. Report differences or propose
changes here so maintainers can apply them upstream and refresh the mirror.
