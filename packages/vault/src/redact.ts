export interface RedactOptions {
  /** Exact values shorter than 8 characters are ignored to avoid shredding ordinary text. */
  known?: readonly string[];
  replacement?: string;
}

export interface Redactor {
  redact(text: unknown): string;
}

export interface CredentialFieldDescriptor {
  key: string;
  secret: boolean;
}

export interface CredentialRedactOptions {
  /** Field descriptors classifying each value in `values` as secret or not. */
  fields?: readonly CredentialFieldDescriptor[];
  /** Credential values keyed by field key. */
  values?: Readonly<Record<string, string>>;
  /** Unclassified exact values; shorter than 8 characters are ignored. */
  known?: readonly string[];
  replacement?: string;
}

function validateKnown(configuredKnown: unknown): readonly string[] {
  if (configuredKnown === undefined) return [];
  if (!Array.isArray(configuredKnown)) {
    throw new TypeError("Redact options known must be an array");
  }
  for (const value of configuredKnown) {
    if (typeof value !== "string") {
      throw new TypeError("Redact options known entries must be strings");
    }
  }
  return configuredKnown;
}

function resolveReplacement(configuredReplacement: unknown): string {
  if (configuredReplacement === undefined) return "[redacted]";
  if (typeof configuredReplacement !== "string") {
    throw new TypeError("Redact replacement must be a string");
  }
  if (configuredReplacement.trim().length === 0) {
    throw new TypeError("Redact replacement must not be empty");
  }
  return configuredReplacement;
}

function createExactMatcher(values: Iterable<string>): RegExp | undefined {
  // Longest first: a shorter value that is a prefix of a longer one must not
  // leave a fragment behind.
  const ordered = [...values].sort((left, right) => right.length - left.length);
  if (ordered.length === 0) return undefined;
  return new RegExp(
    ordered
      .map((value) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
      .join("|"),
    "g",
  );
}

function applyPatternRules(text: string, replacement: string): string {
  // Ported verbatim from packages/scriptkit/src/log.ts. That file has no
  // direct Node builtin imports, but its env.ts dependency does; the
  // scriptkit root also loads Node-only automation modules.
  return text
    // "NAME":"value" / NAME=value / NAME: value. The value has to be at least 8 characters,
    // so ordinary prose is not mangled.
    .replace(
      /("?)([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|AUTH|PRIVATE)[A-Za-z0-9_]*)("?)\s*([=:])\s*("?)([A-Za-z0-9._~+/=-]{8,})("?)/gi,
      (
        _match: string,
        openQuote: string,
        name: string,
        closeQuote: string,
        separator: string,
        valueQuote: string,
        _value: string,
        endQuote: string,
      ) =>
        `${openQuote}${name}${closeQuote}${separator}${valueQuote}${replacement}${endQuote}`,
    )
    // Authorization: Bearer <token> / Basic <credentials>
    .replace(
      /(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi,
      (_match: string, scheme: string) => `${scheme} ${replacement}`,
    )
    // NAME <value>
    .replace(
      /([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|AUTH|PRIVATE)[A-Za-z0-9_]*)\s+([A-Za-z0-9._~+/=-]{16,})/gi,
      (_match: string, name: string) => `${name} ${replacement}`,
    );
}

export function createRedactor(options?: RedactOptions): Redactor {
  if (options !== undefined && (options === null || typeof options !== "object")) {
    throw new TypeError("Redact options must be an object");
  }
  const configuredKnown = validateKnown(options?.known);
  const replacement = resolveReplacement(options?.replacement);
  const exactValues = createExactMatcher(
    configuredKnown.filter((value) => value.length >= 8),
  );

  return {
    redact(text: unknown): string {
      if (typeof text !== "string") return "";

      try {
        let redacted = text;
        if (exactValues) {
          redacted = redacted.replace(exactValues, () => replacement);
        }
        return applyPatternRules(redacted, replacement);
      } catch {
        // Redaction is a safety boundary: malformed runtime inputs fail closed.
        return "";
      }
    },
  };
}

export function createCredentialRedactor(
  options?: CredentialRedactOptions,
): Redactor {
  if (options !== undefined && (options === null || typeof options !== "object")) {
    throw new TypeError("Redact options must be an object");
  }
  const configuredFields = options?.fields;
  if (configuredFields !== undefined && !Array.isArray(configuredFields)) {
    throw new TypeError("Redact options fields must be an array");
  }
  const secretKeys = new Set<string>();
  for (const field of configuredFields ?? []) {
    if (typeof field !== "object" || field === null || Array.isArray(field)) {
      throw new TypeError("Redact options fields entries must be objects");
    }
    if (typeof field.key !== "string") {
      throw new TypeError("Redact options fields entries must have a string key");
    }
    if (typeof field.secret !== "boolean") {
      throw new TypeError(
        "Redact options fields entries must have a boolean secret",
      );
    }
    if (field.secret) secretKeys.add(field.key);
  }

  const configuredValues = options?.values;
  if (
    configuredValues !== undefined &&
    (typeof configuredValues !== "object" ||
      configuredValues === null ||
      Array.isArray(configuredValues))
  ) {
    throw new TypeError("Redact options values must be an object");
  }
  const values = configuredValues ?? {};
  for (const value of Object.values(values)) {
    if (typeof value !== "string") {
      throw new TypeError("Redact options values entries must be strings");
    }
  }

  const configuredKnown = validateKnown(options?.known);
  const replacement = resolveReplacement(options?.replacement);

  // A declared secret is redacted at any length; everything else keeps the
  // 8-character floor that protects ordinary prose.
  const anyLength = new Set<string>();
  const ordinary = new Set<string>();
  for (const [key, value] of Object.entries(values)) {
    if (value.length === 0) continue;
    if (secretKeys.has(key)) {
      anyLength.add(value);
    } else if (value.length >= 8) {
      ordinary.add(value);
    }
  }
  for (const value of configuredKnown) {
    if (value.length >= 8) ordinary.add(value);
  }
  // An overlap is a secret: never downgrade it to the length floor.
  for (const value of anyLength) ordinary.delete(value);

  const exactValues = createExactMatcher([...anyLength, ...ordinary]);

  return {
    redact(text: unknown): string {
      if (typeof text !== "string") return "";

      try {
        let redacted = text;
        if (exactValues) {
          redacted = redacted.replace(exactValues, () => replacement);
        }
        return applyPatternRules(redacted, replacement);
      } catch {
        // Redaction is a safety boundary: malformed runtime inputs fail closed.
        return "";
      }
    },
  };
}
