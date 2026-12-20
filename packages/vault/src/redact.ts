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

export interface SecretConcealerOptions {
  /** Secret values to conceal. Every listed value is treated as a secret. */
  secrets: readonly string[];
  /** Replacement text; defaults to `[redacted]`. */
  replacement?: string;
  /**
   * Also conceal URL-encoded, JSON-escaped, and base64 (standard/url-safe,
   * padded/unpadded) forms. Defaults to true.
   */
  encoded?: boolean;
  /**
   * Secrets shorter than this are ignored so short words do not shred
   * ordinary output. Defaults to 3, matching the command-masking reference.
   */
  minLength?: number;
  /**
   * Apply the KEY=value / Bearer heuristic rules after exact replacement.
   * Defaults to false: a declared secret list should not mangle prose. In
   * `push`, patterns run per emitted chunk, so a heuristic match split across
   * chunks may be missed; declared secrets stay concealed across chunks.
   */
  patterns?: boolean;
}

export interface SecretConcealer {
  /** Replace every full or encoded occurrence in a complete string. */
  redact(text: unknown): string;
  /**
   * Replace occurrences in a streamed chunk. A raw tail that could grow into
   * a secret is held until the next chunk or {@link flush}.
   */
  push(chunk: unknown): string;
  /** Emit and clear any held tail. Call when the stream ends. */
  flush(): string;
}

function base64OfBytes(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function encodedSecretVariants(secret: string): string[] {
  const variants = new Set<string>([secret]);
  const json = JSON.stringify(secret).slice(1, -1);
  if (json) variants.add(json);
  const uri = encodeURIComponent(secret);
  if (uri) {
    variants.add(uri);
    variants.add(uri.replace(/%[0-9A-F]{2}/g, (escape) => escape.toLowerCase()));
  }
  const standard = base64OfBytes(new TextEncoder().encode(secret));
  variants.add(standard);
  variants.add(standard.replace(/=+$/, ""));
  const urlSafe = standard.replace(/\+/g, "-").replace(/\//g, "_");
  variants.add(urlSafe);
  variants.add(urlSafe.replace(/=+$/, ""));
  return [...variants].filter((value) => value.length > 0);
}

/**
 * Conceals declared secrets in agent-visible output and brokered responses.
 *
 * Unlike `createRedactor`, every listed secret is masked at any length above
 * `minLength` and encoded forms are covered too, so a provider echoing the
 * value in JSON, a URL, or base64 does not leak it. `push` supports command
 * output streamed in arbitrary chunks.
 */
export function createSecretConcealer(
  options: SecretConcealerOptions,
): SecretConcealer {
  if (options === undefined || options === null || typeof options !== "object") {
    throw new TypeError("Redact options must be an object");
  }
  if (!Array.isArray(options.secrets)) {
    throw new TypeError("Secret concealer secrets must be an array");
  }
  for (const secret of options.secrets) {
    if (typeof secret !== "string") {
      throw new TypeError("Secret concealer secrets entries must be strings");
    }
  }
  const replacement = resolveReplacement(options.replacement);
  const minLength = options.minLength ?? 3;
  if (!Number.isInteger(minLength) || minLength < 1) {
    throw new TypeError("Secret concealer minLength must be a positive integer");
  }
  if (options.encoded !== undefined && typeof options.encoded !== "boolean") {
    throw new TypeError("Secret concealer encoded must be a boolean");
  }
  if (options.patterns !== undefined && typeof options.patterns !== "boolean") {
    throw new TypeError("Secret concealer patterns must be a boolean");
  }
  const encoded = options.encoded ?? true;
  const patterns = options.patterns ?? false;

  const variants = new Set<string>();
  for (const secret of options.secrets) {
    if (secret.length < minLength) continue;
    for (const variant of encoded ? encodedSecretVariants(secret) : [secret]) {
      if (variant.length >= minLength) variants.add(variant);
    }
  }
  const values = [...variants];
  const exactValues = createExactMatcher(values);
  const prefixes = new Set<string>();
  let maxLength = 0;
  for (const value of values) {
    maxLength = Math.max(maxLength, value.length);
    for (let length = 1; length < value.length; length++) {
      prefixes.add(value.slice(0, length));
    }
  }

  function maskComplete(text: string): string {
    let result = exactValues ? text.replace(exactValues, () => replacement) : text;
    if (patterns) result = applyPatternRules(result, replacement);
    return result;
  }

  function lastMatch(text: string): { start: number; end: number } | undefined {
    if (!exactValues) return undefined;
    exactValues.lastIndex = 0;
    let last: { start: number; end: number } | undefined;
    let match: RegExpExecArray | null;
    while ((match = exactValues.exec(text)) !== null) {
      if (match[0].length === 0) {
        exactValues.lastIndex += 1;
        continue;
      }
      last = { start: match.index, end: match.index + match[0].length };
    }
    exactValues.lastIndex = 0;
    return last;
  }

  let pending = "";

  function redact(text: unknown): string {
    if (typeof text !== "string") return "";
    try {
      return maskComplete(text);
    } catch {
      return "";
    }
  }

  return {
    redact,
    push(chunk: unknown): string {
      if (typeof chunk !== "string" || chunk.length === 0) return "";
      try {
        if (prefixes.size === 0) {
          const output = maskComplete(chunk);
          return pending === "" ? output : redact(pending + output);
        }
        pending += chunk;
        const matched = lastMatch(pending);
        let hold = 0;
        if (matched) {
          // A complete match at the tail may be a proper prefix of a longer
          // value (e.g. unpadded base64 before its padding arrives). Hold the
          // whole match instead of replacing the shorter form early.
          const fromMatch = pending.slice(matched.start);
          if (prefixes.has(fromMatch)) {
            hold = fromMatch.length;
          } else {
            const trailing = pending.slice(matched.end);
            const limit = Math.min(trailing.length, maxLength - 1);
            for (let length = limit; length > 0; length--) {
              if (prefixes.has(trailing.slice(trailing.length - length))) {
                hold = length;
                break;
              }
            }
          }
        } else {
          const limit = Math.min(pending.length, maxLength - 1);
          for (let length = limit; length > 0; length--) {
            if (prefixes.has(pending.slice(pending.length - length))) {
              hold = length;
              break;
            }
          }
        }
        const keep = hold === 0 ? "" : pending.slice(pending.length - hold);
        const safe = pending.slice(0, pending.length - hold);
        pending = keep;
        return maskComplete(safe);
      } catch {
        pending = "";
        return "";
      }
    },
    flush(): string {
      const rest = pending;
      pending = "";
      return redact(rest);
    },
  };
}
