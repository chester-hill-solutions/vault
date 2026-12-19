import { expect, test } from "bun:test";

import { providerCredentialCatalog, renderCredentialTable } from "./index.js";

test("the checked-in credential table matches the catalog", async () => {
  const expected = await Bun.file(
    new URL("./credential-table.expected.md", import.meta.url),
  ).text();
  expect(renderCredentialTable()).toBe(expected);
});

test("a descriptor change changes the table", () => {
  const changed = {
    ...providerCredentialCatalog,
    github: {
      ...providerCredentialCatalog.github,
      fields: [
        ...providerCredentialCatalog.github.fields,
        { key: "extra", label: "Extra", secret: false, required: false, kind: "string" as const },
      ],
    },
  };

  expect(renderCredentialTable(changed)).not.toBe(renderCredentialTable());
});
