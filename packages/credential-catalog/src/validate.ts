import type { ProviderCredentialDescriptor } from "./types.js";

export type CredentialInputErrorReason =
  | "missing"
  | "not_string"
  | "too_short"
  | "prefix"
  | "enum";

export interface CredentialInputError {
  field: string;
  reason: CredentialInputErrorReason;
}

export type CredentialInputValidation =
  | { ok: true }
  | { ok: false; errors: CredentialInputError[] };

/**
 * Checks submitted values against a descriptor's field metadata. Reasons never
 * carry the value: a caller can show the field and the problem, not the credential.
 * An absent or empty value is "missing" for a required field and is skipped for
 * an optional one; the first failing constraint of a present value is reported.
 */
export function validateCredentialInput(
  descriptor: ProviderCredentialDescriptor,
  input: Record<string, string>,
): CredentialInputValidation {
  const errors: CredentialInputError[] = [];

  for (const field of descriptor.fields) {
    const value: unknown = input[field.key];

    if (value === undefined || value === "") {
      if (field.required === true) errors.push({ field: field.key, reason: "missing" });
      continue;
    }

    if (typeof value !== "string") {
      errors.push({ field: field.key, reason: "not_string" });
      continue;
    }

    if (field.minLength !== undefined && value.length < field.minLength) {
      errors.push({ field: field.key, reason: "too_short" });
      continue;
    }

    if (field.startsWith !== undefined && !value.startsWith(field.startsWith)) {
      errors.push({ field: field.key, reason: "prefix" });
      continue;
    }

    if (field.values !== undefined && !field.values.includes(value)) {
      errors.push({ field: field.key, reason: "enum" });
    }
  }

  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}
