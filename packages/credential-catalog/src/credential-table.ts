import { providerCredentialCatalog } from "./catalog.js";
import type { CredentialField, ProviderCredentialDescriptor } from "./types.js";

function cell(value: string): string {
  return value.replaceAll("|", "\\|").replaceAll("\n", " ");
}

function constraints(field: CredentialField): string {
  const parts: string[] = [];
  if (field.minLength !== undefined) parts.push(`minLength ${field.minLength}`);
  if (field.startsWith !== undefined) parts.push(`starts with \`${field.startsWith}\``);
  if (field.values !== undefined) {
    parts.push(`one of ${field.values.map((value) => `\`${value}\``).join(", ")}`);
  }
  if (field.docsUrl !== undefined) parts.push(`[docs](${field.docsUrl})`);
  return parts.join("; ");
}

/**
 * Renders the catalog as one markdown table. The checked-in expectation is
 * compared in the drift test, so a descriptor change without a regenerated
 * table fails the suite.
 */
export function renderCredentialTable(
  descriptors: Record<string, ProviderCredentialDescriptor> = providerCredentialCatalog,
): string {
  const lines = [
    "| Provider | ID | Field | Label | Secret | Required | Kind | Constraints |",
    "|---|---|---|---|---|---|---|---|",
  ];

  for (const descriptor of Object.values(descriptors)) {
    for (const field of descriptor.fields) {
      lines.push(
        `| ${[
          cell(descriptor.displayName),
          cell(descriptor.id),
          `\`${cell(field.key)}\``,
          cell(field.label),
          field.secret ? "yes" : "no",
          field.required === true ? "yes" : "no",
          field.kind ?? "string",
          cell(constraints(field)),
        ].join(" | ")} |`,
      );
    }
  }

  return `${lines.join("\n")}\n`;
}
