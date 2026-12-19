import { expect, test } from "bun:test";

test("the built entry imports when the process global is absent", async () => {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "process");
  const deleted = Reflect.deleteProperty(globalThis, "process");
  let imported = false;

  try {
    if (!deleted) throw new Error("could not remove process global for the Workers import check");
    await import("../dist/index.js");
    imported = true;
  } finally {
    if (descriptor) Object.defineProperty(globalThis, "process", descriptor);
  }

  expect(imported).toBe(true);
});
