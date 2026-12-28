const encoder = new TextEncoder();

function render(value: unknown): string {
  if (value === null || typeof value === "boolean") return String(value);
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value))
      throw new TypeError("canonical JSON only accepts safe integers");
    return Object.is(value, -0) ? "0" : String(value);
  }
  if (Array.isArray(value)) return `[${value.map(render).join(",")}]`;
  if (typeof value !== "object")
    throw new TypeError("unsupported canonical JSON value");
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${render(record[key])}`)
    .join(",")}}`;
}

/**
 * The JSON text the entry hash is taken over, the same in every library: keys
 * sorted, no space between tokens, and ASCII only. A character outside U+0020
 * to U+007E is escaped (`\b`, `\t`, `\n`, `\f`, `\r`, or `\uxxxx` for each
 * UTF-16 code unit); `&`, `<` and `>` are written as themselves. It is what
 * Python's `json.dumps(sort_keys=True, separators=(",", ":"))` writes, and is
 * RFC 8785 only for printable ASCII names.
 */
export const canonicalJson = (value: unknown): Uint8Array =>
  encoder.encode(
    render(value).replace(
      // JSON.stringify escapes the control characters below U+0020 itself.
      /[\u007f-\uffff]/g,
      (unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, "0")}`,
    ),
  );
