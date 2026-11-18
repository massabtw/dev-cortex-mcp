/**
 * Backend C# <-> Frontend TypeScript / JSON Contract Drift Detector.
 *
 * Parses positional C# records, C# class/record properties, TypeScript interfaces/type aliases,
 * and JSON objects/JSON Schemas; normalizes naming conventions (PascalCase, camelCase, and
 * `[JsonPropertyName]`) and canonical type groups; detects missing fields, type mismatches, and
 * nullability mismatches recursively; and generates synchronized TypeScript/C# patches.
 */

export type ContractSourceFormat = "auto" | "csharp" | "typescript" | "json";

export interface ContractGuardInput {
  backendSource: string;
  frontendSource: string;
  backendFormat?: ContractSourceFormat;
  frontendFormat?: ContractSourceFormat;
}

export interface ContractMismatch {
  id: string;
  kind:
    | "MISSING_IN_FRONTEND"
    | "MISSING_IN_BACKEND"
    | "TYPE_MISMATCH"
    | "NULLABILITY_MISMATCH";
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  fieldName: string;
  backendType?: string;
  frontendType?: string;
  message: string;
  suggestedFix: string;
}

export interface ContractGuardResult {
  compatible: boolean;
  compatibilityScore: number;
  backendName: string;
  frontendName: string;
  matchedFieldsCount: number;
  mismatches: ContractMismatch[];
  patches: {
    typescriptInterface: string;
    csharpRecord: string;
    unifiedDiffSummary: string;
  };
}

type ConcreteFormat = "csharp" | "typescript" | "json";
type CanonicalPrimitive = "string" | "number" | "boolean" | "unknown" | "null";

type TypeNode =
  | {
      kind: "primitive";
      canonical: CanonicalPrimitive;
      isDateLike?: boolean;
      isGuidLike?: boolean;
      isIntLike?: boolean;
      isEmptyArrayPlaceholder?: boolean;
    }
  | { kind: "array"; element: TypeRef }
  | { kind: "dictionary"; key: TypeRef; value: TypeRef }
  | { kind: "object"; fields: ParsedField[] }
  | { kind: "custom"; name: string; typeArgs?: TypeRef[] }
  | { kind: "union"; members: TypeRef[] };

interface TypeRef {
  node: TypeNode;
  nullable: boolean;
  optional: boolean;
  raw: string;
}

interface ParsedField {
  originalName: string;
  wireName: string;
  hasExplicitJsonName: boolean;
  typeRef: TypeRef;
  defaultValue?: string;
}

interface ParsedEnum {
  name: string;
  members: string[];
}

interface ParsedContract {
  name: string;
  format: ConcreteFormat;
  isAnonymousName: boolean;
  isExported?: boolean;
  typeParams?: string[];
  fields: ParsedField[];
  namedTypes: Map<string, ParsedContract>;
  definedEnums: Map<string, ParsedEnum>;
}

interface ComparisonContext {
  backend: ParsedContract;
  frontend: ParsedContract;
  crossLanguage: boolean;
  mismatches: ContractMismatch[];
  notes: string[];
  matchedFieldsCount: number;
  mismatchSeq: number;
  visitedPairs: Set<string>;
}

// ============================================================================
// String, Identifier & Delimiter Utilities
// ============================================================================

const CSHARP_STRING_TYPES = new Set([
  "string",
  "char",
  "guid",
  "uri",
  "datetime",
  "datetimeoffset",
  "dateonly",
  "timeonly",
  "timespan",
]);

const CSHARP_GUID_TYPES = new Set(["guid"]);
const CSHARP_DATE_TYPES = new Set([
  "datetime",
  "datetimeoffset",
  "dateonly",
  "timeonly",
]);

const CSHARP_NUMBER_TYPES = new Set([
  "int",
  "long",
  "short",
  "byte",
  "sbyte",
  "uint",
  "ulong",
  "ushort",
  "float",
  "double",
  "decimal",
  "nint",
  "nuint",
  "int16",
  "int32",
  "int64",
  "uint16",
  "uint32",
  "uint64",
  "single",
  "int128",
  "uint128",
  "half",
]);

const CSHARP_INT_TYPES = new Set([
  "int",
  "long",
  "short",
  "byte",
  "sbyte",
  "uint",
  "ulong",
  "ushort",
  "int16",
  "int32",
  "int64",
  "uint16",
  "uint32",
  "uint64",
  "int128",
  "uint128",
]);

const CSHARP_BOOLEAN_TYPES = new Set(["bool", "boolean"]);

const CSHARP_ARRAY_CONTAINERS = new Set([
  "list",
  "ilist",
  "ienumerable",
  "icollection",
  "ireadonlylist",
  "ireadonlycollection",
  "hashset",
  "iset",
  "arraysegment",
  "immutablelist",
  "immutablearray",
  "collection",
  "observablecollection",
]);

const CSHARP_DICT_CONTAINERS = new Set([
  "dictionary",
  "idictionary",
  "ireadonlydictionary",
  "concurrentdictionary",
  "sorteddictionary",
  "immutabledictionary",
]);

const CSHARP_UNKNOWN_TYPES = new Set([
  "object",
  "dynamic",
  "jsonelement",
  "jsonnode",
  "jsonobject",
  "jsonvalue",
]);

const CSHARP_MODIFIERS = new Set([
  "public",
  "private",
  "protected",
  "internal",
  "required",
  "virtual",
  "override",
  "abstract",
  "sealed",
  "new",
  "partial",
  "unsafe",
  "extern",
  "static",
  "readonly",
  "volatile",
  "const",
  "params",
  "in",
  "out",
  "ref",
  "scoped",
  "this",
  "file",
]);

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ISO_DATE_REGEX =
  /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;

/**
 * Scans a C# string/char literal starting at `index`:
 * - Raw string literals (`"""..."""`, `$"""..."""`, `$$"""..."""`)
 * - Verbatim strings (`@"..."`, `$@"..."`, `@$"..."`)
 * - Regular/interpolated strings (`"..."`, `$"..."`)
 * - Char literals (`'...'`)
 * Returns the index immediately after the closing delimiter, or `-1` if `index` is not a C# literal.
 */
function scanCSharpStringLiteral(text: string, index: number): number {
  const len = text.length;
  if (index >= len) return -1;

  // Check optional interpolation `$` prefix(es) for raw string `"""..."""`
  let p = index;
  while (p < len && text[p] === "$") p++;
  if (p < len && text[p] === '"' && text[p + 1] === '"' && text[p + 2] === '"') {
    let quoteCount = 0;
    while (p < len && text[p] === '"') {
      quoteCount++;
      p++;
    }
    while (p < len) {
      if (text[p] === '"') {
        let run = 0;
        while (p < len && text[p] === '"') {
          run++;
          p++;
        }
        if (run >= quoteCount) {
          return p;
        }
      } else {
        p++;
      }
    }
    return len;
  }

  const ch = text[index]!;
  const next = text[index + 1];
  const next2 = text[index + 2];

  // Verbatim strings: @"...", $@"...", @$"..."
  if (
    (ch === "@" && next === '"') ||
    (ch === "$" && next === "@" && next2 === '"') ||
    (ch === "@" && next === "$" && next2 === '"')
  ) {
    let i = text.indexOf('"', index) + 1;
    while (i < len) {
      if (text[i] === '"') {
        if (text[i + 1] === '"') {
          i += 2;
          continue;
        }
        return i + 1;
      }
      i++;
    }
    return len;
  }

  // Regular / interpolated string: "..." or $"..."
  if (ch === '"' || (ch === "$" && next === '"')) {
    let i = (ch === "$" ? index + 2 : index + 1);
    while (i < len) {
      if (text[i] === "\\") {
        i += 2;
        continue;
      }
      if (text[i] === '"') {
        return i + 1;
      }
      i++;
    }
    return len;
  }

  // Char literal: '...'
  if (ch === "'") {
    let i = index + 1;
    while (i < len) {
      if (text[i] === "\\") {
        i += 2;
        continue;
      }
      if (text[i] === "'") {
        return i + 1;
      }
      i++;
    }
    return len;
  }

  return -1;
}

function toCamelCase(name: string): string {
  if (!name) return name;
  if (/^[A-Z]+$/.test(name)) {
    return name.toLowerCase();
  }
  return name
    .replace(/^[A-Z]+(?=[A-Z][a-z]|$)/, (m) => m.toLowerCase())
    .replace(/^[A-Z]/, (m) => m.toLowerCase());
}

function toPascalCase(name: string): string {
  if (!name) return "Generated";
  const cleaned = name
    .replace(/[^A-Za-z0-9_]+/g, "_")
    .split("_")
    .filter((part) => part.length > 0)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join("");
  if (!cleaned) return "Generated";
  return /^[0-9]/.test(cleaned) ? `N${cleaned}` : cleaned;
}

function sanitizeIdentifier(name: string, fallback: string): string {
  const pascal = toPascalCase(name);
  return pascal || fallback;
}

function isValidJsIdentifier(name: string): boolean {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name);
}

function formatTsPropertyKey(name: string): string {
  return isValidJsIdentifier(name) ? name : JSON.stringify(name);
}

function findMatchingDelimiter(
  text: string,
  openIndex: number,
  openChar: string,
  closeChar: string,
  isCSharp = false,
): number {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let escaped = false;

  for (let i = openIndex; i < text.length; i++) {
    if (isCSharp) {
      const litEnd = scanCSharpStringLiteral(text, i);
      if (litEnd !== -1) {
        i = litEnd - 1;
        continue;
      }
    } else {
      const ch = text[i]!;
      if (escaped) {
        escaped = false;
        continue;
      }
      if (inSingle || inDouble || inTemplate) {
        if (ch === "\\") {
          escaped = true;
        } else if (inSingle && ch === "'") {
          inSingle = false;
        } else if (inDouble && ch === '"') {
          inDouble = false;
        } else if (inTemplate && ch === "`") {
          inTemplate = false;
        }
        continue;
      }

      if (ch === "'") {
        inSingle = true;
        continue;
      }
      if (ch === '"') {
        inDouble = true;
        continue;
      }
      if (ch === "`") {
        inTemplate = true;
        continue;
      }
    }

    const ch = text[i]!;
    if (ch === openChar) {
      depth++;
    } else if (ch === closeChar) {
      // Avoid mistaking `=>` for angle bracket close.
      if (closeChar === ">" && i > 0 && text[i - 1] === "=") {
        continue;
      }
      depth--;
      if (depth === 0) {
        return i;
      }
    }
  }
  return -1;
}

/**
 * Splits a string by a top-level delimiter character while respecting nested
 * parentheses, brackets, braces, angle brackets, and quoted strings.
 */
function splitTopLevel(input: string, separator: string, isCSharp = false): string[] {
  const parts: string[] = [];
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;
  let angleDepth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let escaped = false;
  let start = 0;

  for (let i = 0; i < input.length; i++) {
    if (isCSharp) {
      const litEnd = scanCSharpStringLiteral(input, i);
      if (litEnd !== -1) {
        i = litEnd - 1;
        continue;
      }
    } else {
      const ch = input[i]!;
      if (escaped) {
        escaped = false;
        continue;
      }
      if (inSingle || inDouble || inTemplate) {
        if (ch === "\\") {
          escaped = true;
        } else if (inSingle && ch === "'") {
          inSingle = false;
        } else if (inDouble && ch === '"') {
          inDouble = false;
        } else if (inTemplate && ch === "`") {
          inTemplate = false;
        }
        continue;
      }

      if (ch === "'") {
        inSingle = true;
        continue;
      }
      if (ch === '"') {
        inDouble = true;
        continue;
      }
      if (ch === "`") {
        inTemplate = true;
        continue;
      }
    }

    const ch = input[i]!;
    if (ch === "(") parenDepth++;
    else if (ch === ")" && parenDepth > 0) parenDepth--;
    else if (ch === "[") bracketDepth++;
    else if (ch === "]" && bracketDepth > 0) bracketDepth--;
    else if (ch === "{") braceDepth++;
    else if (ch === "}" && braceDepth > 0) braceDepth--;
    else if (ch === "<") angleDepth++;
    else if (ch === ">" && !(i > 0 && input[i - 1] === "=") && angleDepth > 0) {
      angleDepth--;
    } else if (
      ch === separator &&
      parenDepth === 0 &&
      bracketDepth === 0 &&
      braceDepth === 0 &&
      angleDepth === 0
    ) {
      const part = input.slice(start, i).trim();
      if (part.length > 0) {
        parts.push(part);
      }
      start = i + 1;
    }
  }

  const tail = input.slice(start).trim();
  if (tail.length > 0) {
    parts.push(tail);
  }
  return parts;
}

function unwrapOuterParens(expr: string): string {
  let current = expr.trim();
  while (current.startsWith("(") && current.endsWith(")")) {
    const closeIdx = findMatchingDelimiter(current, 0, "(", ")");
    if (closeIdx === current.length - 1) {
      current = current.slice(1, -1).trim();
    } else {
      break;
    }
  }
  return current;
}

function unquoteString(value: string): string {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
    (trimmed.startsWith("`") && trimmed.endsWith("`"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

// ============================================================================
// Format Auto-Detection
// ============================================================================

function detectContractFormat(
  source: string,
  hint: ContractSourceFormat | undefined,
  role: "backend" | "frontend",
): ConcreteFormat {
  if (hint && hint !== "auto") {
    return hint;
  }

  const trimmed = source.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (typeof parsed === "object" && parsed !== null) {
        return "json";
      }
    } catch {
      // Not valid JSON; proceed to C# / TypeScript heuristics.
    }
  }

  let csharpScore = 0;
  let tsScore = 0;

  if (/\bnamespace\s+[A-Za-z_][\w.]*[ \t]*[;{]/.test(trimmed)) csharpScore += 4;
  if (/^[ \t]*using[ \t]+[A-Za-z_][\w.]*[ \t]*;/m.test(trimmed)) csharpScore += 4;
  if (/\[\s*(?:property\s*:\s*)?(?:JsonPropertyName|JsonProperty)\s*\(/.test(trimmed)) csharpScore += 5;
  if (
    /\b(?:public|internal|private|protected)\s+(?:sealed\s+|abstract\s+|partial\s+|readonly\s+)*(?:record(?:\s+class|\s+struct)?|class|struct|interface|enum)\s+[A-Za-z_]\w*/.test(
      trimmed,
    )
  ) {
    csharpScore += 4;
  }
  if (/\binterface\s+I[A-Z]\w*\b/.test(trimmed)) csharpScore += 2;
  if (/\{[ \t]*get[ \t]*;(?:[ \t]*(?:set|init)[ \t]*;)?/.test(trimmed)) csharpScore += 5;
  if (/\b(?:Guid|decimal|DateTime|DateTimeOffset|DateOnly|TimeOnly|Int32|Int64|IEnumerable|IReadOnlyList|IList|ICollection|List|Dictionary)\b/.test(trimmed)) {
    csharpScore += 3;
  }

  if (/\b(?:export\s+)?interface\s+[A-Za-z_$][\w$]*/.test(trimmed)) tsScore += 5;
  if (/\b(?:export\s+)?type\s+[A-Za-z_$][\w$]*(?:<[^>]*>)?\s*=/.test(trimmed)) tsScore += 5;
  if (/\b(?:Array|ReadonlyArray|Record)<[^>]+>/.test(trimmed)) tsScore += 4;
  if (/\b[A-Za-z_$][\w$]*\??[ \t]*:[ \t]*(?:string|number|boolean|unknown|any|null|undefined|Date)\b/.test(trimmed)) {
    tsScore += 4;
  }
  if (/\|[ \t]*(?:null|undefined)\b/.test(trimmed)) tsScore += 3;

  if (trimmed.startsWith("{") && csharpScore === 0 && tsScore === 0) {
    return "json";
  }

  if (csharpScore > tsScore) return "csharp";
  if (tsScore > csharpScore) return "typescript";
  return role === "backend" ? "csharp" : "typescript";
}

// ============================================================================
// C# Parser
// ============================================================================

function stripCSharpComments(source: string): string {
  let out = "";
  let i = 0;
  while (i < source.length) {
    const ch = source[i]!;
    const next = source[i + 1];

    const litEnd = scanCSharpStringLiteral(source, i);
    if (litEnd !== -1) {
      out += source.slice(i, litEnd);
      i = litEnd;
      continue;
    }

    // Line comment //
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < source.length && source[i] !== "\n") {
        i++;
      }
      out += " ";
      continue;
    }

    // Block comment /* ... */
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) {
        if (source[i] === "\n") out += "\n";
        i++;
      }
      if (i < source.length) i += 2;
      out += " ";
      continue;
    }

    out += ch;
    i++;
  }
  return out;
}

interface ExtractedAttributes {
  jsonPropertyName?: string;
  jsonIgnoreAlways: boolean;
  jsonIgnoreWhenNull: boolean;
  jsonInclude: boolean;
  isRequiredAttr: boolean;
  remainder: string;
}

function extractLeadingAttributes(text: string): ExtractedAttributes {
  let cursor = 0;
  const blocks: string[] = [];

  while (cursor < text.length) {
    while (cursor < text.length && /\s/.test(text[cursor]!)) cursor++;
    if (text[cursor] === "[") {
      const end = findMatchingDelimiter(text, cursor, "[", "]", true);
      if (end === -1) break;
      blocks.push(text.slice(cursor + 1, end));
      cursor = end + 1;
    } else {
      break;
    }
  }

  let jsonPropertyName: string | undefined;
  let jsonIgnoreAlways = false;
  let jsonIgnoreWhenNull = false;
  let jsonInclude = false;
  let isRequiredAttr = false;

  for (const attrBlock of blocks) {
    const jsonNameMatch =
      /(?:JsonPropertyName|JsonProperty)\s*\(\s*(?:PropertyName\s*=\s*)?"([^"]+)"(?:\s*,[\s\S]*)?\)/.exec(
        attrBlock,
      );
    if (jsonNameMatch?.[1]) {
      jsonPropertyName = jsonNameMatch[1];
    }

    if (/\bJsonIgnore\b/.test(attrBlock)) {
      if (/WhenWritingNull|WhenWritingDefault/.test(attrBlock)) {
        jsonIgnoreWhenNull = true;
      } else if (/Condition\s*=\s*JsonIgnoreCondition\.Never/.test(attrBlock)) {
        // Explicit Never does not ignore.
      } else {
        jsonIgnoreAlways = true;
      }
    }

    if (/\bJsonInclude\b/.test(attrBlock)) {
      jsonInclude = true;
    }

    if (/\bRequired\b/.test(attrBlock)) {
      isRequiredAttr = true;
    }
  }

  return {
    jsonPropertyName,
    jsonIgnoreAlways,
    jsonIgnoreWhenNull,
    jsonInclude,
    isRequiredAttr,
    remainder: text.slice(cursor).trim(),
  };
}

function stripCSharpNamespacePrefix(typeName: string): string {
  const cleaned = typeName.replace(/^global::/, "").trim();
  let angleDepth = 0;
  let bracketDepth = 0;
  let lastTopDot = -1;
  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i]!;
    if (ch === "<") angleDepth++;
    else if (ch === ">" && angleDepth > 0) angleDepth--;
    else if (ch === "[") bracketDepth++;
    else if (ch === "]" && bracketDepth > 0) bracketDepth--;
    else if (ch === "." && angleDepth === 0 && bracketDepth === 0) {
      lastTopDot = i;
    }
  }
  if (lastTopDot === -1) return cleaned;
  return cleaned.slice(lastTopDot + 1).trim();
}

function parseCSharpTypeRef(rawType: string, optionalDefault: boolean): TypeRef {
  const originalRaw = rawType.trim();
  let working = originalRaw;
  let nullable = false;

  // Check trailing `?` outside generics/brackets (e.g. `string?`, `List<int>?`, `int[]?`)
  if (working.endsWith("?")) {
    nullable = true;
    working = working.slice(0, -1).trim();
  }

  // Handle Nullable<T> / System.Nullable<T>
  const nullableGeneric = /^(?:global::)?(?:System\.)?Nullable\s*<([\s\S]+)>$/.exec(
    working,
  );
  if (nullableGeneric?.[1]) {
    nullable = true;
    working = nullableGeneric[1].trim();
  }

  // Handle trailing array brackets `T[]` (possibly jagged `T[][]`)
  if (working.endsWith("[]")) {
    const inner = working.slice(0, -2).trim();
    const element = parseCSharpTypeRef(inner, false);
    return {
      node: { kind: "array", element },
      nullable,
      optional: optionalDefault,
      raw: originalRaw,
    };
  }

  // Handle generic types Container<Args> or CustomGeneric<Args>
  const angleIdx = working.indexOf("<");
  if (angleIdx !== -1 && working.endsWith(">")) {
    const closeAngle = findMatchingDelimiter(working, angleIdx, "<", ">", true);
    if (closeAngle === working.length - 1) {
      const containerRaw = working.slice(0, angleIdx).trim();
      const containerName = stripCSharpNamespacePrefix(containerRaw);
      const container = containerName.toLowerCase();
      const argsStr = working.slice(angleIdx + 1, closeAngle).trim();
      const args = splitTopLevel(argsStr, ",", true);

      if (CSHARP_ARRAY_CONTAINERS.has(container) && args.length === 1) {
        const element = parseCSharpTypeRef(args[0]!, false);
        return {
          node: { kind: "array", element },
          nullable,
          optional: optionalDefault,
          raw: originalRaw,
        };
      }

      if (CSHARP_DICT_CONTAINERS.has(container) && args.length === 2) {
        const key = parseCSharpTypeRef(args[0]!, false);
        const value = parseCSharpTypeRef(args[1]!, false);
        return {
          node: { kind: "dictionary", key, value },
          nullable,
          optional: optionalDefault,
          raw: originalRaw,
        };
      }

      const typeArgs = args.map((arg) => parseCSharpTypeRef(arg, false));
      return {
        node: { kind: "custom", name: containerName, typeArgs },
        nullable,
        optional: optionalDefault,
        raw: originalRaw,
      };
    }
  }

  const baseName = stripCSharpNamespacePrefix(working);
  const lower = baseName.toLowerCase();

  if (CSHARP_STRING_TYPES.has(lower)) {
    return {
      node: {
        kind: "primitive",
        canonical: "string",
        isDateLike: CSHARP_DATE_TYPES.has(lower),
        isGuidLike: CSHARP_GUID_TYPES.has(lower),
      },
      nullable,
      optional: optionalDefault,
      raw: originalRaw,
    };
  }

  if (CSHARP_NUMBER_TYPES.has(lower)) {
    return {
      node: {
        kind: "primitive",
        canonical: "number",
        isIntLike: CSHARP_INT_TYPES.has(lower),
      },
      nullable,
      optional: optionalDefault,
      raw: originalRaw,
    };
  }

  if (CSHARP_BOOLEAN_TYPES.has(lower)) {
    return {
      node: { kind: "primitive", canonical: "boolean" },
      nullable,
      optional: optionalDefault,
      raw: originalRaw,
    };
  }

  if (CSHARP_UNKNOWN_TYPES.has(lower)) {
    return {
      node: { kind: "primitive", canonical: "unknown" },
      nullable,
      optional: optionalDefault,
      raw: originalRaw,
    };
  }

  return {
    node: { kind: "custom", name: baseName },
    nullable,
    optional: optionalDefault,
    raw: originalRaw,
  };
}

function splitCSharpModifiersTypeName(decl: string): {
  modifiers: string[];
  typeExpr: string;
  name: string;
} | null {
  let working = decl.trim();
  const modifiers: string[] = [];

  while (working.length > 0) {
    const match = /^([A-Za-z_]\w*)\b\s*/.exec(working);
    if (!match) break;
    const token = match[1]!;
    if (CSHARP_MODIFIERS.has(token)) {
      modifiers.push(token);
      working = working.slice(match[0].length);
    } else {
      break;
    }
  }

  const nameMatch = /(@?[A-Za-z_]\w*)$/.exec(working.trim());
  if (!nameMatch) return null;
  const rawName = nameMatch[1]!;
  const name = rawName.startsWith("@") ? rawName.slice(1) : rawName;
  const typeExpr = working.trim().slice(0, nameMatch.index).trim();
  if (!typeExpr) return null;

  return { modifiers, typeExpr, name };
}

function parseCSharpPositionalParameters(paramListText: string): ParsedField[] {
  const fields: ParsedField[] = [];
  const params = splitTopLevel(paramListText, ",", true);

  for (const param of params) {
    const attrs = extractLeadingAttributes(param);
    if (attrs.jsonIgnoreAlways) continue;

    // Split optional `= defaultValue` at top-level.
    const eqSplit = splitTopLevel(attrs.remainder, "=", true);
    const declPart = eqSplit[0]?.trim() ?? "";
    const defaultPart = eqSplit.length > 1 ? eqSplit.slice(1).join("=").trim() : undefined;

    const parsed = splitCSharpModifiersTypeName(declPart);
    if (!parsed) continue;

    const hasNullDefault =
      defaultPart === "null" ||
      (defaultPart === "default" && parsed.typeExpr.trim().endsWith("?"));
    const optional = attrs.isRequiredAttr ? false : hasNullDefault || attrs.jsonIgnoreWhenNull;
    const typeRef = parseCSharpTypeRef(parsed.typeExpr, optional);
    if (attrs.isRequiredAttr) {
      typeRef.nullable = false;
      typeRef.optional = false;
    } else if (defaultPart === "null") {
      typeRef.nullable = true;
    }

    const wireName = attrs.jsonPropertyName ?? parsed.name;
    fields.push({
      originalName: parsed.name,
      wireName,
      hasExplicitJsonName: attrs.jsonPropertyName !== undefined,
      typeRef,
      defaultValue: defaultPart,
    });
  }

  return fields;
}

function skipCSharpStatementOrBlock(
  text: string,
  startIndex: number,
  untilSemicolonOnly = false,
): number {
  let i = startIndex;
  let parenDepth = 0;
  let braceDepth = 0;

  while (i < text.length) {
    const litEnd = scanCSharpStringLiteral(text, i);
    if (litEnd !== -1) {
      i = litEnd;
      continue;
    }
    const ch = text[i]!;
    if (ch === "(") {
      parenDepth++;
      i++;
      continue;
    }
    if (ch === ")" && parenDepth > 0) {
      parenDepth--;
      i++;
      continue;
    }
    if (ch === "{") {
      braceDepth++;
      i++;
      continue;
    }
    if (ch === "}" && braceDepth > 0) {
      braceDepth--;
      if (!untilSemicolonOnly && braceDepth === 0 && parenDepth === 0) {
        return i + 1;
      }
      i++;
      continue;
    }
    if (ch === ";" && parenDepth === 0 && braceDepth === 0) {
      return i + 1;
    }
    i++;
  }
  return text.length;
}

function parseCSharpTypeBody(
  body: string,
  namedTypes: Map<string, ParsedContract>,
  definedEnums: Map<string, ParsedEnum>,
): ParsedField[] {
  const fields: ParsedField[] = [];
  let i = 0;

  while (i < body.length) {
    while (i < body.length && (/\s/.test(body[i]!) || body[i] === ";")) i++;
    if (i >= body.length) break;

    // Collect leading attributes `[...]`
    const attrStart = i;
    while (i < body.length) {
      while (i < body.length && /\s/.test(body[i]!)) i++;
      if (body[i] === "[") {
        const end = findMatchingDelimiter(body, i, "[", "]", true);
        if (end === -1) break;
        i = end + 1;
      } else {
        break;
      }
    }
    const attrsText = body.slice(attrStart, i);

    // Check if this member starts a nested type declaration.
    const nestedSlice = body.slice(i);
    const nestedDeclMatch =
      /^(?:(?:public|private|protected|internal|sealed|abstract|partial|readonly|static|new|file)\s+)*(?:(record(?:\s+class|\s+struct)?|class|struct|interface|enum)\s+([A-Za-z_]\w*))/.exec(
        nestedSlice,
      );
    if (nestedDeclMatch) {
      const consumed = parseSingleCSharpTypeFromOffset(
        body,
        i,
        namedTypes,
        definedEnums,
      );
      if (consumed > i) {
        i = consumed;
        continue;
      }
    }

    // Scan member header until top-level `{`, `;`, `=>`, or `=`.
    const headerStart = i;
    let parenDepth = 0;
    let angleDepth = 0;
    let bracketDepth = 0;
    let stopChar = "";
    let stopIndex = -1;

    while (i < body.length) {
      const litEnd = scanCSharpStringLiteral(body, i);
      if (litEnd !== -1) {
        i = litEnd;
        continue;
      }
      const ch = body[i]!;
      if (ch === "(") parenDepth++;
      else if (ch === ")" && parenDepth > 0) parenDepth--;
      else if (ch === "[") bracketDepth++;
      else if (ch === "]" && bracketDepth > 0) bracketDepth--;
      else if (ch === "<") angleDepth++;
      else if (ch === ">" && !(i > 0 && body[i - 1] === "=") && angleDepth > 0) {
        angleDepth--;
      } else if (parenDepth === 0 && bracketDepth === 0 && angleDepth === 0) {
        if (ch === "=" && body[i + 1] === ">") {
          stopChar = "=>";
          stopIndex = i;
          break;
        }
        if (ch === "{" || ch === ";" || ch === "=") {
          stopChar = ch;
          stopIndex = i;
          break;
        }
      }
      i++;
    }

    if (stopIndex === -1) break;
    const headerText = body.slice(headerStart, stopIndex).trim();
    const headerWithoutWhere = headerText.replace(/\s+where\s+[\s\S]+$/, "").trim();

    if (stopChar === "{") {
      const blockEnd = findMatchingDelimiter(body, stopIndex, "{", "}", true);
      if (blockEnd === -1) break;
      const accessorBlock = body.slice(stopIndex + 1, blockEnd);
      i = blockEnd + 1;

      // Optional property initializer after `{ get; set; } = ...;`
      while (i < body.length && /\s/.test(body[i]!)) i++;
      let defaultPart: string | undefined;
      if (body[i] === "=") {
        const initStart = i + 1;
        const afterInit = skipCSharpStatementOrBlock(body, initStart, true);
        defaultPart = body.slice(initStart, afterInit - 1).trim();
        i = afterInit;
      }

      // Methods/constructors end with `)` before `{`; indexers end with `]`.
      if (headerWithoutWhere.endsWith(")") || headerWithoutWhere.endsWith("]")) {
        continue;
      }
      if (!/\b(?:get|init|set)\b/.test(accessorBlock)) {
        continue;
      }

      const attrs = extractLeadingAttributes(attrsText);
      if (attrs.jsonIgnoreAlways) continue;

      const parsed = splitCSharpModifiersTypeName(headerText);
      if (!parsed) continue;
      if (
        parsed.modifiers.includes("static") ||
        parsed.modifiers.includes("const")
      ) {
        continue;
      }
      if (
        (parsed.modifiers.includes("private") ||
          parsed.modifiers.includes("protected")) &&
        !attrs.jsonInclude
      ) {
        continue;
      }

      const hasNullDefault = defaultPart === "null";
      const optional = attrs.isRequiredAttr ? false : attrs.jsonIgnoreWhenNull;
      const typeRef = parseCSharpTypeRef(parsed.typeExpr, optional);
      if (attrs.isRequiredAttr) {
        typeRef.nullable = false;
        typeRef.optional = false;
      } else if (hasNullDefault) {
        typeRef.nullable = true;
      }

      fields.push({
        originalName: parsed.name,
        wireName: attrs.jsonPropertyName ?? parsed.name,
        hasExplicitJsonName: attrs.jsonPropertyName !== undefined,
        typeRef,
        defaultValue: defaultPart,
      });
    } else if (stopChar === "=>") {
      // Expression-bodied method or read-only computed property.
      const nextAfterExpr = skipCSharpStatementOrBlock(body, stopIndex + 2);
      i = nextAfterExpr;
      if (headerWithoutWhere.endsWith(")") || headerWithoutWhere.endsWith("]")) {
        continue;
      }
      const attrs = extractLeadingAttributes(attrsText);
      if (attrs.jsonIgnoreAlways) continue;
      const parsed = splitCSharpModifiersTypeName(headerText);
      if (!parsed) continue;
      if (
        parsed.modifiers.includes("static") ||
        parsed.modifiers.includes("const") ||
        parsed.modifiers.includes("private") ||
        parsed.modifiers.includes("protected")
      ) {
        continue;
      }
      const optional = attrs.isRequiredAttr ? false : attrs.jsonIgnoreWhenNull;
      const typeRef = parseCSharpTypeRef(parsed.typeExpr, optional);
      if (attrs.isRequiredAttr) {
        typeRef.nullable = false;
        typeRef.optional = false;
      }
      fields.push({
        originalName: parsed.name,
        wireName: attrs.jsonPropertyName ?? parsed.name,
        hasExplicitJsonName: attrs.jsonPropertyName !== undefined,
        typeRef,
      });
    } else if (stopChar === "=" || stopChar === ";") {
      let defaultPart: string | undefined;
      if (stopChar === "=") {
        const initStart = stopIndex + 1;
        i = skipCSharpStatementOrBlock(body, initStart, true);
        defaultPart = body.slice(initStart, i - 1).trim();
      } else {
        i = stopIndex + 1;
      }

      // Skip constructors/abstract methods ending in `)`
      if (headerWithoutWhere.endsWith(")")) continue;

      const attrs = extractLeadingAttributes(attrsText);
      if (attrs.jsonIgnoreAlways) continue;

      const parsed = splitCSharpModifiersTypeName(headerText);
      if (!parsed) continue;
      if (
        parsed.modifiers.includes("static") ||
        parsed.modifiers.includes("const") ||
        parsed.modifiers.includes("delegate") ||
        parsed.modifiers.includes("event")
      ) {
        continue;
      }
      // Only include C# fields when explicitly marked with [JsonInclude]
      if (!attrs.jsonInclude) {
        continue;
      }

      const optional = attrs.isRequiredAttr ? false : attrs.jsonIgnoreWhenNull;
      const typeRef = parseCSharpTypeRef(parsed.typeExpr, optional);
      if (attrs.isRequiredAttr) {
        typeRef.nullable = false;
        typeRef.optional = false;
      } else if (defaultPart === "null") {
        typeRef.nullable = true;
      }
      fields.push({
        originalName: parsed.name,
        wireName: attrs.jsonPropertyName ?? parsed.name,
        hasExplicitJsonName: attrs.jsonPropertyName !== undefined,
        typeRef,
        defaultValue: defaultPart,
      });
    }
  }

  return fields;
}

function parseSingleCSharpTypeFromOffset(
  text: string,
  offset: number,
  namedTypes: Map<string, ParsedContract>,
  definedEnums: Map<string, ParsedEnum>,
  extendsMap?: Map<string, string[]>,
): number {
  const slice = text.slice(offset);
  const typeMatch =
    /^(?:\s*\[[^\]]*\]\s*)*(?:(?:public|private|protected|internal|sealed|abstract|partial|readonly|static|new|file)\s+)*(record(?:\s+class|\s+struct)?|class|struct|interface|enum)\s+([A-Za-z_]\w*)/.exec(
      slice,
    );
  if (!typeMatch) return offset;

  const kind = typeMatch[1]!.replace(/\s+/g, " ");
  const name = typeMatch[2]!;
  let cursor = offset + typeMatch[0].length;

  // Capture generic type parameters `<T, U>`
  const typeParams: string[] = [];
  while (cursor < text.length && /\s/.test(text[cursor]!)) cursor++;
  if (text[cursor] === "<") {
    const closeAngle = findMatchingDelimiter(text, cursor, "<", ">", true);
    if (closeAngle !== -1) {
      const rawParams = splitTopLevel(text.slice(cursor + 1, closeAngle), ",", true);
      for (const rp of rawParams) {
        const cleanP = rp.replace(/^(?:in|out)\s+/, "").trim();
        if (/^[A-Za-z_]\w*$/.test(cleanP)) {
          typeParams.push(cleanP);
        }
      }
      cursor = closeAngle + 1;
    }
  }

  if (kind === "enum") {
    while (cursor < text.length && text[cursor] !== "{" && text[cursor] !== ";") {
      cursor++;
    }
    if (text[cursor] === "{") {
      const closeBrace = findMatchingDelimiter(text, cursor, "{", "}", true);
      if (closeBrace !== -1) {
        const enumBody = text.slice(cursor + 1, closeBrace);
        const members = splitTopLevel(enumBody, ",", true)
          .map((item) => item.split("=")[0]?.trim() ?? "")
          .filter((item) => item.length > 0 && /^[A-Za-z_]\w*$/.test(item));
        definedEnums.set(name.toLowerCase(), { name, members });
        return closeBrace + 1;
      }
    }
    return cursor + 1;
  }

  const fields: ParsedField[] = [];
  const isRecord = kind.startsWith("record");

  // Positional parameter list `(...)` creates serialized properties ONLY on records (C# 12 primary constructors on class/struct are private captures)
  while (cursor < text.length && /\s/.test(text[cursor]!)) cursor++;
  if (text[cursor] === "(") {
    const closeParen = findMatchingDelimiter(text, cursor, "(", ")", true);
    if (closeParen !== -1) {
      if (isRecord) {
        const paramText = text.slice(cursor + 1, closeParen);
        fields.push(...parseCSharpPositionalParameters(paramText));
      }
      cursor = closeParen + 1;
    }
  }

  // Extract base types `: Base(...)` and skip generic `where` clauses until `{` or `;`
  const headerTailStart = cursor;
  let parenDepth = 0;
  let angleDepth = 0;
  let headerTailEnd = cursor;
  while (cursor < text.length) {
    const litEnd = scanCSharpStringLiteral(text, cursor);
    if (litEnd !== -1) {
      cursor = litEnd;
      continue;
    }
    const ch = text[cursor]!;
    if (ch === "(") parenDepth++;
    else if (ch === ")" && parenDepth > 0) parenDepth--;
    else if (ch === "<") angleDepth++;
    else if (ch === ">" && angleDepth > 0) angleDepth--;
    else if (parenDepth === 0 && angleDepth === 0) {
      if (ch === ";") {
        headerTailEnd = cursor;
        cursor++;
        break;
      }
      if (ch === "{") {
        headerTailEnd = cursor;
        const closeBrace = findMatchingDelimiter(text, cursor, "{", "}", true);
        if (closeBrace !== -1) {
          const bodyText = text.slice(cursor + 1, closeBrace);
          const bodyFields = parseCSharpTypeBody(bodyText, namedTypes, definedEnums);
          for (const bf of bodyFields) {
            const existingIdx = isRecord
              ? fields.findIndex(
                  (pf) => pf.originalName.toLowerCase() === bf.originalName.toLowerCase(),
                )
              : -1;
            if (existingIdx !== -1) {
              fields[existingIdx] = bf;
            } else {
              fields.push(bf);
            }
          }
          cursor = closeBrace + 1;
        }
        break;
      }
    }
    cursor++;
  }

  const tailClause = text.slice(headerTailStart, headerTailEnd).trim();
  if (tailClause.startsWith(":") && extendsMap) {
    const withoutWhere = tailClause.slice(1).split(/\bwhere\b/)[0] ?? "";
    const bases = splitTopLevel(withoutWhere, ",", true)
      .map((b) => b.replace(/\([\s\S]*\)$/, "").replace(/<[\s\S]*>$/, "").trim())
      .map((b) => stripCSharpNamespacePrefix(b).toLowerCase())
      .filter((b) => b.length > 0);
    if (bases.length > 0) {
      extendsMap.set(name.toLowerCase(), bases);
    }
  }

  if (kind !== "interface" || fields.length > 0) {
    namedTypes.set(name.toLowerCase(), {
      name,
      format: "csharp",
      isAnonymousName: false,
      ...(typeParams.length > 0 ? { typeParams } : {}),
      fields,
      namedTypes,
      definedEnums,
    });
  }

  return cursor;
}

function unwrapCSharpNamespaces(cleaned: string): string {
  // Remove file-scoped namespaces & usings safely using horizontal whitespace anchors (O(N))
  let result = cleaned
    .replace(/^[ \t]*using[ \t]+(?:static[ \t]+)?[A-Za-z_][\w.=<> ]*;[ \t]*$/gm, "")
    .replace(/^[ \t]*global[ \t]+using[ \t]+[^;\n]+;[ \t]*$/gm, "")
    .replace(/^[ \t]*namespace[ \t]+[A-Za-z_][\w.]*[ \t]*;[ \t]*$/gm, "");

  // Unwrap block-scoped `namespace Foo.Bar { ... }` while skipping C# string literals
  let i = 0;
  while (i < result.length) {
    const litEnd = scanCSharpStringLiteral(result, i);
    if (litEnd !== -1) {
      i = litEnd;
      continue;
    }
    if (
      (i === 0 || !/[A-Za-z0-9_]/.test(result[i - 1]!)) &&
      result.startsWith("namespace", i) &&
      /\s/.test(result[i + 9] ?? "")
    ) {
      const m = /^namespace\s+[A-Za-z_][\w.]*\s*\{/.exec(result.slice(i));
      if (m) {
        const openBrace = i + m[0].length - 1;
        const closeBrace = findMatchingDelimiter(result, openBrace, "{", "}", true);
        if (closeBrace !== -1) {
          const inner = result.slice(openBrace + 1, closeBrace);
          result = result.slice(0, i) + inner + result.slice(closeBrace + 1);
          continue;
        }
      }
    }
    i++;
  }
  return result;
}

function collectReferencedCustomTypes(ref: TypeRef, out: Set<string>): void {
  const { node } = ref;
  if (node.kind === "custom") {
    out.add(node.name.toLowerCase());
    if (node.typeArgs) {
      for (const arg of node.typeArgs) {
        collectReferencedCustomTypes(arg, out);
      }
    }
  } else if (node.kind === "array") {
    collectReferencedCustomTypes(node.element, out);
  } else if (node.kind === "dictionary") {
    collectReferencedCustomTypes(node.key, out);
    collectReferencedCustomTypes(node.value, out);
  } else if (node.kind === "union") {
    for (const member of node.members) {
      collectReferencedCustomTypes(member, out);
    }
  } else if (node.kind === "object") {
    for (const f of node.fields) {
      collectReferencedCustomTypes(f.typeRef, out);
    }
  }
}

function mergeInheritedFields(
  namedTypes: Map<string, ParsedContract>,
  extendsMap: Map<string, string[]>,
): void {
  const resolved = new Set<string>();

  const resolveType = (key: string, stack: Set<string>): void => {
    if (resolved.has(key) || stack.has(key)) return;
    stack.add(key);

    const child = namedTypes.get(key);
    const baseKeys = extendsMap.get(key);
    if (child && baseKeys && baseKeys.length > 0) {
      const inherited: ParsedField[] = [];
      const existingNames = new Set(
        child.fields.map((f) => f.wireName.toLowerCase()),
      );
      for (const baseKey of baseKeys) {
        resolveType(baseKey, stack);
        const base = namedTypes.get(baseKey);
        if (!base) continue;
        for (const bf of base.fields) {
          if (!existingNames.has(bf.wireName.toLowerCase())) {
            inherited.push(bf);
            existingNames.add(bf.wireName.toLowerCase());
          }
        }
      }
      if (inherited.length > 0) {
        child.fields = [...inherited, ...child.fields];
      }
    }

    stack.delete(key);
    resolved.add(key);
  };

  for (const key of extendsMap.keys()) {
    resolveType(key, new Set<string>());
  }
}

function selectPrimaryContract(
  contracts: Map<string, ParsedContract>,
  enums: Map<string, ParsedEnum>,
  format: ConcreteFormat,
  fallbackName: string,
  extendsMap?: Map<string, string[]>,
): ParsedContract {
  const candidates = Array.from(contracts.values());
  if (candidates.length === 0) {
    return {
      name: fallbackName,
      format,
      isAnonymousName: true,
      fields: [],
      namedTypes: contracts,
      definedEnums: enums,
    };
  }
  if (candidates.length === 1) {
    return candidates[0]!;
  }

  // Prefer a root contract that is NOT referenced as a child type or base type by another sibling.
  const referenced = new Set<string>();
  for (const c of candidates) {
    for (const f of c.fields) {
      collectReferencedCustomTypes(f.typeRef, referenced);
    }
  }
  if (extendsMap) {
    for (const baseKeys of extendsMap.values()) {
      for (const bk of baseKeys) {
        referenced.add(bk);
      }
    }
  }

  const unreferenced = candidates.filter(
    (c) => !referenced.has(c.name.toLowerCase()) && c.fields.length > 0,
  );
  if (unreferenced.length > 0) {
    // Prefer exported types (in TS) and contracts with richer field definitions.
    const sorted = [...unreferenced].sort((a, b) => {
      const expDiff = Number(Boolean(b.isExported)) - Number(Boolean(a.isExported));
      if (expDiff !== 0) return expDiff;
      return b.fields.length - a.fields.length;
    });
    return sorted[0]!;
  }

  const nonEmpty = candidates.filter((c) => c.fields.length > 0);
  return nonEmpty[0] ?? candidates[0]!;
}

function parseCSharpContract(source: string): ParsedContract {
  const cleaned = unwrapCSharpNamespaces(stripCSharpComments(source));
  const namedTypes = new Map<string, ParsedContract>();
  const definedEnums = new Map<string, ParsedEnum>();
  const extendsMap = new Map<string, string[]>();

  let i = 0;
  while (i < cleaned.length) {
    while (i < cleaned.length && /\s/.test(cleaned[i]!)) i++;
    if (i >= cleaned.length) break;

    // Skip attribute blocks before a declaration, keeping them attached for the regex
    const slice = cleaned.slice(i);
    const declMatch =
      /^(?:\[[^\]]*\]\s*)*(?:(?:public|private|protected|internal|sealed|abstract|partial|readonly|static|new)\s+)*(?:record(?:\s+class|\s+struct)?|class|struct|interface|enum)\s+[A-Za-z_]\w*/.exec(
        slice,
      );
    if (declMatch) {
      const nextOffset = parseSingleCSharpTypeFromOffset(
        cleaned,
        i,
        namedTypes,
        definedEnums,
        extendsMap,
      );
      if (nextOffset > i) {
        i = nextOffset;
        continue;
      }
    }

    // Advance past unrecognized top-level token/line to avoid stalling.
    const nextLine = cleaned.indexOf("\n", i);
    i = nextLine === -1 ? cleaned.length : nextLine + 1;
  }

  mergeInheritedFields(namedTypes, extendsMap);
  return selectPrimaryContract(
    namedTypes,
    definedEnums,
    "csharp",
    "CSharpContract",
    extendsMap,
  );
}

// ============================================================================
// TypeScript Parser
// ============================================================================

function stripTsComments(source: string): string {
  let out = "";
  let i = 0;
  while (i < source.length) {
    const ch = source[i]!;
    const next = source[i + 1];

    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      const start = i++;
      while (i < source.length) {
        if (source[i] === "\\") {
          i += 2;
          continue;
        }
        if (source[i] === quote) {
          i++;
          break;
        }
        i++;
      }
      out += source.slice(start, i);
      continue;
    }

    if (ch === "/" && next === "/") {
      i += 2;
      while (i < source.length && source[i] !== "\n") i++;
      out += " ";
      continue;
    }

    if (ch === "/" && next === "*") {
      i += 2;
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) {
        if (source[i] === "\n") out += "\n";
        i++;
      }
      if (i < source.length) i += 2;
      out += " ";
      continue;
    }

    out += ch;
    i++;
  }
  return out;
}

function splitTsObjectBodyMembers(body: string): string[] {
  const members: string[] = [];
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;
  let angleDepth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let escaped = false;
  let seenTopColon = false;
  let start = 0;

  for (let i = 0; i < body.length; i++) {
    const ch = body[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (inSingle || inDouble || inTemplate) {
      if (ch === "\\") escaped = true;
      else if (inSingle && ch === "'") inSingle = false;
      else if (inDouble && ch === '"') inDouble = false;
      else if (inTemplate && ch === "`") inTemplate = false;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === "`") {
      inTemplate = true;
      continue;
    }

    if (ch === "(") parenDepth++;
    else if (ch === ")" && parenDepth > 0) parenDepth--;
    else if (ch === "[") bracketDepth++;
    else if (ch === "]" && bracketDepth > 0) bracketDepth--;
    else if (ch === "{") braceDepth++;
    else if (ch === "}" && braceDepth > 0) braceDepth--;
    else if (ch === "<") angleDepth++;
    else if (ch === ">" && !(i > 0 && body[i - 1] === "=") && angleDepth > 0) {
      angleDepth--;
    } else if (
      parenDepth === 0 &&
      bracketDepth === 0 &&
      braceDepth === 0 &&
      angleDepth === 0
    ) {
      if (ch === ":") {
        seenTopColon = true;
      } else if (ch === ";" || ch === ",") {
        const piece = body.slice(start, i).trim();
        if (piece.length > 0) members.push(piece);
        start = i + 1;
        seenTopColon = false;
      } else if (ch === "\n" && seenTopColon) {
        const currentChunk = body.slice(start, i).trimEnd();
        const prevChar = currentChunk[currentChunk.length - 1] ?? "";
        const rest = body.slice(i + 1).trimStart();
        const nextChar = rest[0] ?? "";
        const continuesBefore = [":", "|", "&", "?", "=", "(", "[", "<", "{"].includes(
          prevChar,
        );
        const continuesAfter = ["|", "&", "?", ":"].includes(nextChar);
        if (!continuesBefore && !continuesAfter && currentChunk.trim().length > 0) {
          members.push(currentChunk.trim());
          start = i + 1;
          seenTopColon = false;
        }
      }
    }
  }

  const tail = body.slice(start).trim();
  if (tail.length > 0) members.push(tail);
  return members;
}

function findFirstTopLevelColon(member: string): number {
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;
  let angleDepth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let escaped = false;

  for (let i = 0; i < member.length; i++) {
    const ch = member[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (inSingle || inDouble || inTemplate) {
      if (ch === "\\") escaped = true;
      else if (inSingle && ch === "'") inSingle = false;
      else if (inDouble && ch === '"') inDouble = false;
      else if (inTemplate && ch === "`") inTemplate = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === "`") inTemplate = true;
    else if (ch === "(") parenDepth++;
    else if (ch === ")" && parenDepth > 0) parenDepth--;
    else if (ch === "[") bracketDepth++;
    else if (ch === "]" && bracketDepth > 0) bracketDepth--;
    else if (ch === "{") braceDepth++;
    else if (ch === "}" && braceDepth > 0) braceDepth--;
    else if (ch === "<") angleDepth++;
    else if (ch === ">" && !(i > 0 && member[i - 1] === "=") && angleDepth > 0) {
      angleDepth--;
    } else if (
      ch === ":" &&
      parenDepth === 0 &&
      bracketDepth === 0 &&
      braceDepth === 0 &&
      angleDepth === 0
    ) {
      return i;
    }
  }
  return -1;
}

function parseSingleTsTypeNode(
  expr: string,
  optionalProp: boolean,
  originalRaw: string,
): TypeRef {
  let working = unwrapOuterParens(expr);
  if (working.startsWith("readonly ")) {
    working = working.slice("readonly ".length).trim();
  }

  // Handle `T[]` array suffix
  if (working.endsWith("[]")) {
    const inner = working.slice(0, -2).trim();
    const element = parseTsTypeExpression(inner, false);
    return {
      node: { kind: "array", element },
      nullable: false,
      optional: optionalProp,
      raw: originalRaw,
    };
  }

  // Handle inline object `{ ... }`
  if (working.startsWith("{") && working.endsWith("}")) {
    const closeBrace = findMatchingDelimiter(working, 0, "{", "}");
    if (closeBrace === working.length - 1) {
      const inner = working.slice(1, -1).trim();
      const innerNoTrailingSemi = inner.replace(/;\s*$/, "").trim();
      const indexSigMatch =
        /^\[\s*[A-Za-z_$][\w$]*\s*:\s*([^\]]+)\]\s*:\s*([\s\S]+)$/.exec(innerNoTrailingSemi);
      if (indexSigMatch && !innerNoTrailingSemi.includes(";") && !innerNoTrailingSemi.includes("\n")) {
        const key = parseTsTypeExpression(indexSigMatch[1]!.trim(), false);
        const value = parseTsTypeExpression(indexSigMatch[2]!.trim(), false);
        return {
          node: { kind: "dictionary", key, value },
          nullable: false,
          optional: optionalProp,
          raw: originalRaw,
        };
      }
      const fields = parseTsObjectBodyFields(inner);
      return {
        node: { kind: "object", fields },
        nullable: false,
        optional: optionalProp,
        raw: originalRaw,
      };
    }
  }

  // Handle generics `Array<T>`, `ReadonlyArray<T>`, `Record<K, V>`, `Map<K, V>`, `Set<T>`, and TS utility types
  const angleIdx = working.indexOf("<");
  if (angleIdx !== -1 && working.endsWith(">")) {
    const closeAngle = findMatchingDelimiter(working, angleIdx, "<", ">");
    if (closeAngle === working.length - 1) {
      const container = working.slice(0, angleIdx).trim();
      const argsStr = working.slice(angleIdx + 1, closeAngle).trim();
      const args = splitTopLevel(argsStr, ",");

      if (
        (container === "Array" ||
          container === "ReadonlyArray" ||
          container === "Set") &&
        args.length === 1
      ) {
        const element = parseTsTypeExpression(args[0]!, false);
        return {
          node: { kind: "array", element },
          nullable: false,
          optional: optionalProp,
          raw: originalRaw,
        };
      }

      if ((container === "Record" || container === "Map") && args.length === 2) {
        const key = parseTsTypeExpression(args[0]!, false);
        const value = parseTsTypeExpression(args[1]!, false);
        return {
          node: { kind: "dictionary", key, value },
          nullable: false,
          optional: optionalProp,
          raw: originalRaw,
        };
      }

      if (
        container === "Partial" ||
        container === "Required" ||
        container === "Readonly" ||
        container === "Pick" ||
        container === "Omit"
      ) {
        return {
          node: { kind: "custom", name: working },
          nullable: false,
          optional: optionalProp,
          raw: originalRaw,
        };
      }
    }
  }

  // Handle tuple `[A, B]`
  if (working.startsWith("[") && working.endsWith("]")) {
    const closeBracket = findMatchingDelimiter(working, 0, "[", "]");
    if (closeBracket === working.length - 1) {
      const items = splitTopLevel(working.slice(1, -1), ",");
      const element: TypeRef =
        items.length > 0
          ? parseTsTypeExpression(items.join(" | "), false)
          : {
              node: {
                kind: "primitive",
                canonical: "unknown",
                isEmptyArrayPlaceholder: true,
              },
              nullable: false,
              optional: false,
              raw: "unknown",
            };
      return {
        node: { kind: "array", element },
        nullable: false,
        optional: optionalProp,
        raw: originalRaw,
      };
    }
  }

  // String literal `'foo'` / `"foo"` / `` `foo` ``
  if (
    (working.startsWith('"') && working.endsWith('"')) ||
    (working.startsWith("'") && working.endsWith("'")) ||
    (working.startsWith("`") && working.endsWith("`"))
  ) {
    return {
      node: { kind: "primitive", canonical: "string" },
      nullable: false,
      optional: optionalProp,
      raw: originalRaw,
    };
  }

  // Numeric literal
  if (/^-?\d+(?:\.\d+)?$/.test(working)) {
    return {
      node: { kind: "primitive", canonical: "number" },
      nullable: false,
      optional: optionalProp,
      raw: originalRaw,
    };
  }

  if (working === "string") {
    return {
      node: { kind: "primitive", canonical: "string" },
      nullable: false,
      optional: optionalProp,
      raw: originalRaw,
    };
  }
  if (working === "Date") {
    return {
      node: { kind: "primitive", canonical: "string", isDateLike: true },
      nullable: false,
      optional: optionalProp,
      raw: originalRaw,
    };
  }
  if (working === "number" || working === "bigint") {
    return {
      node: { kind: "primitive", canonical: "number" },
      nullable: false,
      optional: optionalProp,
      raw: originalRaw,
    };
  }
  if (working === "boolean" || working === "true" || working === "false") {
    return {
      node: { kind: "primitive", canonical: "boolean" },
      nullable: false,
      optional: optionalProp,
      raw: originalRaw,
    };
  }
  if (working === "unknown" || working === "any" || working === "object") {
    return {
      node: { kind: "primitive", canonical: "unknown" },
      nullable: false,
      optional: optionalProp,
      raw: originalRaw,
    };
  }
  if (
    working === "null" ||
    working === "undefined" ||
    working === "void" ||
    working === "never"
  ) {
    return {
      node: { kind: "primitive", canonical: "null" },
      nullable: working === "null",
      optional: optionalProp || working === "undefined",
      raw: originalRaw,
    };
  }

  // Handle qualified TS enum/namespace access like `OrderStatus.Pending` -> `OrderStatus`
  const customName = working.includes(".")
    ? working.split(".")[0]!.trim()
    : working;
  return {
    node: { kind: "custom", name: customName },
    nullable: false,
    optional: optionalProp,
    raw: originalRaw,
  };
}

function parseTsTypeExpression(expr: string, optionalProp: boolean): TypeRef {
  const originalRaw = expr.trim();
  const unwrapped = unwrapOuterParens(originalRaw);

  // Leading `|` in TS union formatting like `| "A" | "B"`
  const cleaned = unwrapped.replace(/^\|\s*/, "").trim();
  const unionParts = splitTopLevel(cleaned, "|");

  let nullable = false;
  let optional = optionalProp;
  const nonNullParts: string[] = [];

  for (const part of unionParts) {
    const p = part.trim();
    if (!p) continue;
    if (p === "null") {
      nullable = true;
    } else if (p === "undefined" || p === "void") {
      optional = true;
    } else {
      nonNullParts.push(p);
    }
  }

  if (nonNullParts.length === 0) {
    return {
      node: { kind: "primitive", canonical: "null" },
      nullable,
      optional,
      raw: originalRaw,
    };
  }

  if (nonNullParts.length === 1) {
    const single = parseSingleTsTypeNode(nonNullParts[0]!, optional, originalRaw);
    single.nullable = single.nullable || nullable;
    single.optional = single.optional || optional;
    return single;
  }

  const parsedMembers = nonNullParts.map((part) =>
    parseSingleTsTypeNode(part, false, part),
  );

  // Collapse homogeneous primitive unions (e.g. `"PENDING" | "PAID"` -> `string`).
  const firstMember = parsedMembers[0]!;
  if (
    firstMember.node.kind === "primitive" &&
    parsedMembers.every(
      (m) =>
        m.node.kind === "primitive" &&
        m.node.canonical ===
          (firstMember.node as { kind: "primitive"; canonical: CanonicalPrimitive })
            .canonical,
    )
  ) {
    return {
      node: firstMember.node,
      nullable,
      optional,
      raw: originalRaw,
    };
  }

  return {
    node: { kind: "union", members: parsedMembers },
    nullable,
    optional,
    raw: originalRaw,
  };
}

function stripTsTopLevelInitializer(rhs: string): string {
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;
  let angleDepth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let escaped = false;

  for (let i = 0; i < rhs.length; i++) {
    const ch = rhs[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (inSingle || inDouble || inTemplate) {
      if (ch === "\\") escaped = true;
      else if (inSingle && ch === "'") inSingle = false;
      else if (inDouble && ch === '"') inDouble = false;
      else if (inTemplate && ch === "`") inTemplate = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === "`") inTemplate = true;
    else if (ch === "(") parenDepth++;
    else if (ch === ")" && parenDepth > 0) parenDepth--;
    else if (ch === "[") bracketDepth++;
    else if (ch === "]" && bracketDepth > 0) bracketDepth--;
    else if (ch === "{") braceDepth++;
    else if (ch === "}" && braceDepth > 0) braceDepth--;
    else if (ch === "<") angleDepth++;
    else if (ch === ">" && !(i > 0 && rhs[i - 1] === "=") && angleDepth > 0) {
      angleDepth--;
    } else if (
      ch === "=" &&
      rhs[i + 1] !== ">" &&
      rhs[i + 1] !== "=" &&
      parenDepth === 0 &&
      bracketDepth === 0 &&
      braceDepth === 0 &&
      angleDepth === 0
    ) {
      return rhs.slice(0, i).trim();
    }
  }
  return rhs;
}

function parseTsObjectBodyFields(body: string): ParsedField[] {
  const fields: ParsedField[] = [];
  const members = splitTsObjectBodyMembers(body);

  for (const rawMember of members) {
    const member = rawMember.trim();
    if (!member) continue;
    // Skip index signatures `[key: string]: unknown`
    if (member.startsWith("[")) continue;

    const colonIdx = findFirstTopLevelColon(member);
    if (colonIdx === -1) continue;

    let left = member.slice(0, colonIdx).trim();
    const rightRaw = member.slice(colonIdx + 1).trim();

    // Strip class field initializer `= <expr>` if present at top level (preserving `=>` function types).
    const right = stripTsTopLevelInitializer(rightRaw);

    // Skip method signatures like `calculate(x: number): number`
    if (left.includes("(")) continue;

    // Strip leading property modifiers
    left = left.replace(/^(?:readonly|public|private|protected)\s+/g, "").trim();

    let optionalProp = false;
    if (left.endsWith("?")) {
      optionalProp = true;
      left = left.slice(0, -1).trim();
    }

    const name = unquoteString(left);
    if (!name) continue;

    const typeRef = parseTsTypeExpression(right, optionalProp);
    fields.push({
      originalName: name,
      wireName: name,
      hasExplicitJsonName: false,
      typeRef,
    });
  }

  return fields;
}

function parseTypeScriptContract(source: string): ParsedContract {
  const cleaned = stripTsComments(source);
  const namedTypes = new Map<string, ParsedContract>();
  const definedEnums = new Map<string, ParsedEnum>();
  const extendsMap = new Map<string, string[]>();

  // Match interfaces & classes
  const blockDeclRegex =
    /\b(export\s+)?(?:declare\s+)?(interface|class|enum)\s+([A-Za-z_$][\w$]*)(?:\s*<[^>]*>)?(?:\s+(?:extends|implements)\s+([^{]+))?\s*\{/g;
  let match: RegExpExecArray | null;
  while ((match = blockDeclRegex.exec(cleaned)) !== null) {
    const isExported = Boolean(match[1]);
    const kind = match[2]!;
    const name = match[3]!;
    const extendsClause = match[4]?.trim();
    const openBrace = cleaned.indexOf("{", match.index + match[0].length - 1);
    const closeBrace = findMatchingDelimiter(cleaned, openBrace, "{", "}");
    if (closeBrace === -1) continue;

    const body = cleaned.slice(openBrace + 1, closeBrace);
    if (kind === "enum") {
      const members = splitTopLevel(body, ",")
        .map((item) => item.split("=")[0]?.trim() ?? "")
        .filter((item) => item.length > 0);
      definedEnums.set(name.toLowerCase(), { name, members });
    } else {
      const fields = parseTsObjectBodyFields(body);
      namedTypes.set(name.toLowerCase(), {
        name,
        format: "typescript",
        isAnonymousName: false,
        isExported,
        fields,
        namedTypes,
        definedEnums,
      });
      if (extendsClause) {
        const bases = splitTopLevel(extendsClause, ",")
          .map((b) => b.replace(/<[\s\S]*>$/, "").trim().toLowerCase())
          .filter((b) => b.length > 0);
        extendsMap.set(name.toLowerCase(), bases);
      }
    }
    blockDeclRegex.lastIndex = closeBrace + 1;
  }

  // Match `type Foo = { ... }`, `type Foo = A & B`, `type Foo = Partial<Pick<Base, ...>>`, and `type Foo = "A" | "B"`
  const aliasEntries = new Map<string, { name: string; isExported: boolean; rhs: string }>();
  const typeAliasRegex =
    /\b(export\s+)?(?:declare\s+)?type\s+([A-Za-z_$][\w$]*)(?:\s*<[^>]*>)?\s*=\s*/g;
  while ((match = typeAliasRegex.exec(cleaned)) !== null) {
    const isExported = Boolean(match[1]);
    const name = match[2]!;
    const cursor = match.index + match[0].length;
    let rhsEnd = cursor;

    // Scan RHS respecting braces/angles/parens until `;` or top-level declaration keyword.
    let braceDepth = 0;
    let parenDepth = 0;
    let angleDepth = 0;
    let bracketDepth = 0;
    while (rhsEnd < cleaned.length) {
      const ch = cleaned[rhsEnd]!;
      if (ch === "'" || ch === '"' || ch === "`") {
        const q = ch;
        rhsEnd++;
        while (rhsEnd < cleaned.length) {
          if (cleaned[rhsEnd] === "\\") {
            rhsEnd += 2;
            continue;
          }
          if (cleaned[rhsEnd] === q) {
            rhsEnd++;
            break;
          }
          rhsEnd++;
        }
        continue;
      }
      if (ch === "{") braceDepth++;
      else if (ch === "}" && braceDepth > 0) braceDepth--;
      else if (ch === "(") parenDepth++;
      else if (ch === ")" && parenDepth > 0) parenDepth--;
      else if (ch === "[") bracketDepth++;
      else if (ch === "]" && bracketDepth > 0) bracketDepth--;
      else if (ch === "<") angleDepth++;
      else if (
        ch === ">" &&
        !(rhsEnd > 0 && cleaned[rhsEnd - 1] === "=") &&
        angleDepth > 0
      ) {
        angleDepth--;
      } else if (
        braceDepth === 0 &&
        parenDepth === 0 &&
        bracketDepth === 0 &&
        angleDepth === 0
      ) {
        if (ch === ";") {
          break;
        }
        if (
          ch === "\n" &&
          /^\s*(?:export\s+|interface\s+|type\s+|class\s+|enum\s+)/.test(
            cleaned.slice(rhsEnd + 1),
          )
        ) {
          break;
        }
      }
      rhsEnd++;
    }

    const rhs = cleaned.slice(cursor, rhsEnd).trim();
    const unionMembers = splitTopLevel(rhs.replace(/^\|\s*/, ""), "|");
    if (
      unionMembers.length > 0 &&
      unionMembers.every(
        (m) =>
          (m.startsWith('"') && m.endsWith('"')) ||
          (m.startsWith("'") && m.endsWith("'")),
      )
    ) {
      definedEnums.set(name.toLowerCase(), {
        name,
        members: unionMembers.map(unquoteString),
      });
    } else if (rhs.length > 0) {
      aliasEntries.set(name.toLowerCase(), { name, isExported, rhs });
    }
    typeAliasRegex.lastIndex = rhsEnd + 1;
  }

  // First merge inheritance on interfaces/classes before resolving utility/intersection type aliases
  mergeInheritedFields(namedTypes, extendsMap);

  const resolveTsAliasExpr = (
    rawExpr: string,
    visiting: Set<string>,
    referencedOut?: string[],
  ): ParsedField[] => {
    const expr = unwrapOuterParens(rawExpr);
    if (!expr) return [];

    const intersections = splitTopLevel(expr, "&");
    if (intersections.length > 1) {
      const mergedMap = new Map<string, ParsedField>();
      for (const part of intersections) {
        for (const f of resolveTsAliasExpr(part, visiting, referencedOut)) {
          mergedMap.set(f.wireName.toLowerCase(), f);
        }
      }
      return Array.from(mergedMap.values());
    }

    if (expr.startsWith("{") && expr.endsWith("}")) {
      const closeBrace = findMatchingDelimiter(expr, 0, "{", "}");
      if (closeBrace === expr.length - 1) {
        return parseTsObjectBodyFields(expr.slice(1, -1));
      }
    }

    const angleIdx = expr.indexOf("<");
    if (angleIdx !== -1 && expr.endsWith(">")) {
      const closeAngle = findMatchingDelimiter(expr, angleIdx, "<", ">");
      if (closeAngle === expr.length - 1) {
        const util = expr.slice(0, angleIdx).trim();
        const args = splitTopLevel(expr.slice(angleIdx + 1, closeAngle), ",");
        if (util === "Partial" && args.length === 1) {
          return resolveTsAliasExpr(args[0]!, visiting, referencedOut).map((f) => ({
            ...f,
            typeRef: { ...f.typeRef, optional: true },
          }));
        }
        if (util === "Required" && args.length === 1) {
          return resolveTsAliasExpr(args[0]!, visiting, referencedOut).map((f) => ({
            ...f,
            typeRef: { ...f.typeRef, optional: false },
          }));
        }
        if (util === "Readonly" && args.length === 1) {
          return resolveTsAliasExpr(args[0]!, visiting, referencedOut);
        }
        if (util === "Pick" && args.length === 2) {
          const keys = new Set(
            splitTopLevel(args[1]!.replace(/^\|\s*/, ""), "|").map(unquoteString),
          );
          return resolveTsAliasExpr(args[0]!, visiting, referencedOut).filter(
            (f) => keys.has(f.wireName) || keys.has(f.originalName),
          );
        }
        if (util === "Omit" && args.length === 2) {
          const keys = new Set(
            splitTopLevel(args[1]!.replace(/^\|\s*/, ""), "|").map(unquoteString),
          );
          return resolveTsAliasExpr(args[0]!, visiting, referencedOut).filter(
            (f) => !keys.has(f.wireName) && !keys.has(f.originalName),
          );
        }
      }
    }

    if (/^[A-Za-z_$][\w$]*$/.test(expr)) {
      const key = expr.toLowerCase();
      if (referencedOut) referencedOut.push(key);
      if (visiting.has(key)) return [];
      const existing = namedTypes.get(key);
      if (existing) return existing.fields;
      const aliasDef = aliasEntries.get(key);
      if (aliasDef) {
        visiting.add(key);
        const resolvedFields = resolveTsAliasExpr(aliasDef.rhs, visiting, referencedOut);
        visiting.delete(key);
        if (resolvedFields.length > 0) {
          namedTypes.set(key, {
            name: aliasDef.name,
            format: "typescript",
            isAnonymousName: false,
            isExported: aliasDef.isExported,
            fields: resolvedFields,
            namedTypes,
            definedEnums,
          });
        }
        return resolvedFields;
      }
    }

    return [];
  };

  for (const [key, aliasDef] of aliasEntries.entries()) {
    if (namedTypes.has(key)) continue;
    const refs: string[] = [];
    const fields = resolveTsAliasExpr(aliasDef.rhs, new Set([key]), refs);
    if (fields.length > 0 || refs.length > 0) {
      namedTypes.set(key, {
        name: aliasDef.name,
        format: "typescript",
        isAnonymousName: false,
        isExported: aliasDef.isExported,
        fields,
        namedTypes,
        definedEnums,
      });
      if (refs.length > 0) {
        extendsMap.set(key, refs);
      }
    }
  }

  // Expand inline utility expressions on property types (e.g. `patch: Partial<UserDto>`)
  const expandInlineUtilityType = (ref: TypeRef): void => {
    if (ref.node.kind === "custom" && /^(?:Partial|Required|Readonly|Pick|Omit)\s*</.test(ref.node.name)) {
      const resolved = resolveTsAliasExpr(ref.node.name, new Set<string>());
      if (resolved.length > 0) {
        ref.node = { kind: "object", fields: resolved };
      }
    } else if (ref.node.kind === "array") {
      expandInlineUtilityType(ref.node.element);
    } else if (ref.node.kind === "dictionary") {
      expandInlineUtilityType(ref.node.value);
    } else if (ref.node.kind === "union") {
      for (const m of ref.node.members) expandInlineUtilityType(m);
    } else if (ref.node.kind === "object") {
      for (const f of ref.node.fields) expandInlineUtilityType(f.typeRef);
    }
  };
  for (const contract of namedTypes.values()) {
    for (const f of contract.fields) {
      expandInlineUtilityType(f.typeRef);
    }
  }

  return selectPrimaryContract(
    namedTypes,
    definedEnums,
    "typescript",
    "TypeScriptContract",
    extendsMap,
  );
}

// ============================================================================
// JSON & JSON Schema Parser
// ============================================================================

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function looksLikeJsonSchema(obj: Record<string, unknown>): boolean {
  if (typeof obj.$schema === "string") return true;
  if (obj.type === "object" && isPlainRecord(obj.properties)) return true;
  if (
    isPlainRecord(obj.properties) &&
    (Array.isArray(obj.required) ||
      isPlainRecord(obj.definitions) ||
      isPlainRecord(obj.$defs))
  ) {
    return true;
  }
  if (isPlainRecord(obj.properties)) {
    const entries = Object.values(obj.properties);
    if (
      entries.length > 0 &&
      entries.every(
        (v) =>
          isPlainRecord(v) &&
          ("type" in v || "$ref" in v || "anyOf" in v || "oneOf" in v),
      )
    ) {
      return true;
    }
  }
  return false;
}

function mergeTypeRefs(a: TypeRef, b: TypeRef): TypeRef {
  const nullable = a.nullable || b.nullable;
  const optional = a.optional || b.optional;

  if (a.node.kind === "primitive" && a.node.canonical === "null") {
    return { ...b, nullable: true, optional };
  }
  if (b.node.kind === "primitive" && b.node.canonical === "null") {
    return { ...a, nullable: true, optional };
  }
  if (a.node.kind === "primitive" && a.node.isEmptyArrayPlaceholder) {
    return { ...b, nullable, optional };
  }
  if (b.node.kind === "primitive" && b.node.isEmptyArrayPlaceholder) {
    return { ...a, nullable, optional };
  }

  if (a.node.kind === "primitive" && b.node.kind === "primitive") {
    if (a.node.canonical === b.node.canonical) {
      return {
        node: {
          kind: "primitive",
          canonical: a.node.canonical,
          isDateLike: Boolean(a.node.isDateLike && b.node.isDateLike),
          isGuidLike: Boolean(a.node.isGuidLike && b.node.isGuidLike),
          isIntLike: Boolean(a.node.isIntLike && b.node.isIntLike),
        },
        nullable,
        optional,
        raw: a.raw === b.raw ? a.raw : `${a.raw} | ${b.raw}`,
      };
    }
  }

  if (a.node.kind === "array" && b.node.kind === "array") {
    const mergedEl = mergeTypeRefs(a.node.element, b.node.element);
    return {
      node: { kind: "array", element: mergedEl },
      nullable,
      optional,
      raw: `${mergedEl.raw}[]`,
    };
  }

  if (a.node.kind === "object" && b.node.kind === "object") {
    const mergedFields = mergeObjectFieldLists(a.node.fields, b.node.fields);
    return {
      node: { kind: "object", fields: mergedFields },
      nullable,
      optional,
      raw: "object",
    };
  }

  return {
    node: { kind: "union", members: [a, b] },
    nullable,
    optional,
    raw: `${a.raw} | ${b.raw}`,
  };
}

function mergeObjectFieldLists(
  listA: ParsedField[],
  listB: ParsedField[],
): ParsedField[] {
  const mapA = new Map(listA.map((f) => [f.wireName, f]));
  const mapB = new Map(listB.map((f) => [f.wireName, f]));
  const orderedKeys = Array.from(new Set([...mapA.keys(), ...mapB.keys()]));
  const merged: ParsedField[] = [];

  for (const key of orderedKeys) {
    const fa = mapA.get(key);
    const fb = mapB.get(key);
    if (fa && fb) {
      merged.push({
        originalName: fa.originalName,
        wireName: key,
        hasExplicitJsonName: false,
        typeRef: mergeTypeRefs(fa.typeRef, fb.typeRef),
      });
    } else if (fa) {
      merged.push({
        ...fa,
        typeRef: { ...fa.typeRef, optional: true },
      });
    } else if (fb) {
      merged.push({
        ...fb,
        typeRef: { ...fb.typeRef, optional: true },
      });
    }
  }

  return merged;
}

function inferJsonValueTypeRef(value: unknown): TypeRef {
  if (value === null) {
    return {
      node: { kind: "primitive", canonical: "null" },
      nullable: true,
      optional: false,
      raw: "null",
    };
  }
  if (typeof value === "string") {
    const isUuid = UUID_REGEX.test(value);
    const isIsoDate = ISO_DATE_REGEX.test(value);
    return {
      node: {
        kind: "primitive",
        canonical: "string",
        isGuidLike: isUuid,
        isDateLike: isIsoDate,
      },
      nullable: false,
      optional: false,
      raw: "string",
    };
  }
  if (typeof value === "number") {
    return {
      node: {
        kind: "primitive",
        canonical: "number",
        isIntLike: Number.isInteger(value),
      },
      nullable: false,
      optional: false,
      raw: "number",
    };
  }
  if (typeof value === "boolean") {
    return {
      node: { kind: "primitive", canonical: "boolean" },
      nullable: false,
      optional: false,
      raw: "boolean",
    };
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      const placeholder: TypeRef = {
        node: {
          kind: "primitive",
          canonical: "unknown",
          isEmptyArrayPlaceholder: true,
        },
        nullable: false,
        optional: false,
        raw: "unknown",
      };
      return {
        node: { kind: "array", element: placeholder },
        nullable: false,
        optional: false,
        raw: "unknown[]",
      };
    }

    let elementRef = inferJsonValueTypeRef(value[0]);
    for (let i = 1; i < value.length; i++) {
      elementRef = mergeTypeRefs(elementRef, inferJsonValueTypeRef(value[i]));
    }
    return {
      node: { kind: "array", element: elementRef },
      nullable: false,
      optional: false,
      raw: `${elementRef.raw}[]`,
    };
  }
  if (isPlainRecord(value)) {
    const fields: ParsedField[] = Object.entries(value).map(([k, v]) => ({
      originalName: k,
      wireName: k,
      hasExplicitJsonName: false,
      typeRef: inferJsonValueTypeRef(v),
    }));
    return {
      node: { kind: "object", fields },
      nullable: false,
      optional: false,
      raw: "object",
    };
  }

  return {
    node: { kind: "primitive", canonical: "unknown" },
    nullable: false,
    optional: false,
    raw: "unknown",
  };
}

function parseJsonSchemaNode(
  schema: Record<string, unknown>,
  defs: Record<string, unknown>,
  optional: boolean,
): TypeRef {
  let nullable = schema.nullable === true;

  if (typeof schema.$ref === "string") {
    const refName = schema.$ref.split("/").pop() ?? "UnknownRef";
    const resolved = defs[refName];
    if (isPlainRecord(resolved)) {
      const inner = parseJsonSchemaNode(resolved, defs, optional);
      inner.nullable = inner.nullable || nullable;
      return inner;
    }
    return {
      node: { kind: "custom", name: refName },
      nullable,
      optional,
      raw: refName,
    };
  }

  // Handle `anyOf` / `oneOf` (commonly used for `string | null` in JSON Schema)
  const variants = Array.isArray(schema.anyOf)
    ? schema.anyOf
    : Array.isArray(schema.oneOf)
      ? schema.oneOf
      : null;
  if (variants) {
    const nonNullSchemas: Record<string, unknown>[] = [];
    for (const v of variants) {
      if (isPlainRecord(v)) {
        if (v.type === "null") {
          nullable = true;
        } else {
          nonNullSchemas.push(v);
        }
      }
    }
    if (nonNullSchemas.length === 1) {
      const single = parseJsonSchemaNode(nonNullSchemas[0]!, defs, optional);
      single.nullable = single.nullable || nullable;
      return single;
    }
    if (nonNullSchemas.length > 1) {
      const members = nonNullSchemas.map((s) =>
        parseJsonSchemaNode(s, defs, false),
      );
      return {
        node: { kind: "union", members },
        nullable,
        optional,
        raw: members.map((m) => m.raw).join(" | "),
      };
    }
  }

  let primaryType: string | undefined;
  if (typeof schema.type === "string") {
    primaryType = schema.type;
  } else if (Array.isArray(schema.type)) {
    const types = schema.type.filter((t): t is string => typeof t === "string");
    if (types.includes("null")) nullable = true;
    const nonNull = types.filter((t) => t !== "null");
    primaryType = nonNull[0];
    if (nonNull.length > 1) {
      const members = nonNull.map((t) =>
        parseJsonSchemaNode({ type: t }, defs, false),
      );
      return {
        node: { kind: "union", members },
        nullable,
        optional,
        raw: nonNull.join(" | "),
      };
    }
  }

  if (primaryType === "null") {
    return {
      node: { kind: "primitive", canonical: "null" },
      nullable: true,
      optional,
      raw: "null",
    };
  }

  if (primaryType === "string" || (!primaryType && Array.isArray(schema.enum))) {
    const format = typeof schema.format === "string" ? schema.format : "";
    return {
      node: {
        kind: "primitive",
        canonical: "string",
        isGuidLike: format === "uuid",
        isDateLike: format === "date-time" || format === "date" || format === "time",
      },
      nullable,
      optional,
      raw: "string",
    };
  }

  if (primaryType === "number" || primaryType === "integer") {
    return {
      node: {
        kind: "primitive",
        canonical: "number",
        isIntLike: primaryType === "integer",
      },
      nullable,
      optional,
      raw: primaryType,
    };
  }

  if (primaryType === "boolean") {
    return {
      node: { kind: "primitive", canonical: "boolean" },
      nullable,
      optional,
      raw: "boolean",
    };
  }

  if (primaryType === "array") {
    const element: TypeRef = isPlainRecord(schema.items)
      ? parseJsonSchemaNode(schema.items, defs, false)
      : {
          node: {
            kind: "primitive",
            canonical: "unknown",
            isEmptyArrayPlaceholder: true,
          },
          nullable: false,
          optional: false,
          raw: "unknown",
        };
    return {
      node: { kind: "array", element },
      nullable,
      optional,
      raw: `${element.raw}[]`,
    };
  }

  if (primaryType === "object" || isPlainRecord(schema.properties)) {
    if (
      !isPlainRecord(schema.properties) &&
      isPlainRecord(schema.additionalProperties)
    ) {
      const val = parseJsonSchemaNode(schema.additionalProperties, defs, false);
      const key: TypeRef = {
        node: { kind: "primitive", canonical: "string" },
        nullable: false,
        optional: false,
        raw: "string",
      };
      return {
        node: { kind: "dictionary", key, value: val },
        nullable,
        optional,
        raw: `Record<string, ${val.raw}>`,
      };
    }

    const props = isPlainRecord(schema.properties) ? schema.properties : {};
    const requiredList = Array.isArray(schema.required)
      ? new Set(schema.required.filter((r): r is string => typeof r === "string"))
      : null;

    const fields: ParsedField[] = Object.entries(props).map(([k, propSchema]) => {
      const isOptional = requiredList ? !requiredList.has(k) : false;
      const typeRef = isPlainRecord(propSchema)
        ? parseJsonSchemaNode(propSchema, defs, isOptional)
        : {
            node: { kind: "primitive" as const, canonical: "unknown" as const },
            nullable: false,
            optional: isOptional,
            raw: "unknown",
          };
      return {
        originalName: k,
        wireName: k,
        hasExplicitJsonName: false,
        typeRef,
      };
    });

    return {
      node: { kind: "object", fields },
      nullable,
      optional,
      raw: "object",
    };
  }

  return {
    node: { kind: "primitive", canonical: "unknown" },
    nullable,
    optional,
    raw: primaryType ?? "unknown",
  };
}

function parseJsonContract(source: string): ParsedContract {
  const namedTypes = new Map<string, ParsedContract>();
  const definedEnums = new Map<string, ParsedEnum>();

  let parsed: unknown;
  try {
    parsed = JSON.parse(source);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to parse JSON contract source: ${message}`);
  }

  if (isPlainRecord(parsed) && looksLikeJsonSchema(parsed)) {
    const title =
      typeof parsed.title === "string" && parsed.title.trim().length > 0
        ? parsed.title.trim()
        : "JsonSchema";
    const defs: Record<string, unknown> = {
      ...(isPlainRecord(parsed.definitions) ? parsed.definitions : {}),
      ...(isPlainRecord(parsed.$defs) ? parsed.$defs : {}),
    };
    const rootRef = parseJsonSchemaNode(parsed, defs, false);
    const fields = rootRef.node.kind === "object" ? rootRef.node.fields : [];
    return {
      name: title,
      format: "json",
      isAnonymousName: typeof parsed.title !== "string",
      fields,
      namedTypes,
      definedEnums,
    };
  }

  if (Array.isArray(parsed)) {
    let fields: ParsedField[] = [];
    for (const item of parsed) {
      if (isPlainRecord(item)) {
        const ref = inferJsonValueTypeRef(item);
        if (ref.node.kind === "object") {
          fields =
            fields.length === 0
              ? ref.node.fields
              : mergeObjectFieldLists(fields, ref.node.fields);
        }
      }
    }
    return {
      name: "JsonPayload",
      format: "json",
      isAnonymousName: true,
      fields,
      namedTypes,
      definedEnums,
    };
  }

  if (isPlainRecord(parsed)) {
    const ref = inferJsonValueTypeRef(parsed);
    return {
      name: "JsonPayload",
      format: "json",
      isAnonymousName: true,
      fields: ref.node.kind === "object" ? ref.node.fields : [],
      namedTypes,
      definedEnums,
    };
  }

  return {
    name: "JsonPayload",
    format: "json",
    isAnonymousName: true,
    fields: [],
    namedTypes,
    definedEnums,
  };
}

function parseContractSource(
  source: string,
  hint: ContractSourceFormat | undefined,
  role: "backend" | "frontend",
): ParsedContract {
  const format = detectContractFormat(source, hint, role);
  if (format === "csharp") return parseCSharpContract(source);
  if (format === "typescript") return parseTypeScriptContract(source);
  return parseJsonContract(source);
}

// ============================================================================
// Normalization, Recursive Comparison & Drift Detection
// ============================================================================

function formatTypeRefDisplay(ref: TypeRef, format: ConcreteFormat): string {
  if (format === "csharp") {
    return ref.raw;
  }
  if (format === "typescript") {
    return ref.optional && !ref.raw.includes("undefined")
      ? `${ref.raw} (optional)`
      : ref.raw;
  }
  let base = ref.raw;
  if (ref.nullable && !base.includes("null")) {
    base = `${base} | null`;
  }
  if (ref.optional && !base.includes("undefined")) {
    base = `${base} (optional)`;
  }
  return base;
}

function substituteGenericTypeRef(
  ref: TypeRef,
  substMap: Map<string, TypeRef>,
): TypeRef {
  const { node } = ref;
  if (node.kind === "custom") {
    const replacement = substMap.get(node.name.toLowerCase());
    if (replacement && (!node.typeArgs || node.typeArgs.length === 0)) {
      return {
        node: replacement.node,
        nullable: ref.nullable || replacement.nullable,
        optional: ref.optional || replacement.optional,
        raw: ref.nullable && !replacement.raw.endsWith("?") ? `${replacement.raw}?` : replacement.raw,
      };
    }
    if (node.typeArgs && node.typeArgs.length > 0) {
      return {
        ...ref,
        node: {
          ...node,
          typeArgs: node.typeArgs.map((a) => substituteGenericTypeRef(a, substMap)),
        },
      };
    }
    return ref;
  }
  if (node.kind === "array") {
    return {
      ...ref,
      node: { kind: "array", element: substituteGenericTypeRef(node.element, substMap) },
    };
  }
  if (node.kind === "dictionary") {
    return {
      ...ref,
      node: {
        kind: "dictionary",
        key: substituteGenericTypeRef(node.key, substMap),
        value: substituteGenericTypeRef(node.value, substMap),
      },
    };
  }
  if (node.kind === "union") {
    return {
      ...ref,
      node: {
        kind: "union",
        members: node.members.map((m) => substituteGenericTypeRef(m, substMap)),
      },
    };
  }
  if (node.kind === "object") {
    return {
      ...ref,
      node: {
        kind: "object",
        fields: node.fields.map((f) => ({
          ...f,
          typeRef: substituteGenericTypeRef(f.typeRef, substMap),
        })),
      },
    };
  }
  return ref;
}

function instantiateGenericContract(
  contract: ParsedContract,
  typeArgs?: TypeRef[],
): ParsedContract {
  if (!contract.typeParams || contract.typeParams.length === 0 || !typeArgs || typeArgs.length === 0) {
    return contract;
  }
  const substMap = new Map<string, TypeRef>();
  for (let i = 0; i < contract.typeParams.length && i < typeArgs.length; i++) {
    substMap.set(contract.typeParams[i]!.toLowerCase(), typeArgs[i]!);
  }
  return {
    ...contract,
    fields: contract.fields.map((f) => ({
      ...f,
      typeRef: substituteGenericTypeRef(f.typeRef, substMap),
    })),
  };
}

function resolveTypeNode(
  node: TypeNode,
  contract: ParsedContract,
): { node: TypeNode; resolvedContract?: ParsedContract; enumDef?: ParsedEnum } {
  if (node.kind === "custom") {
    const key = node.name.toLowerCase();
    const resolvedBase = contract.namedTypes.get(key);
    if (resolvedBase) {
      const resolvedContract = instantiateGenericContract(resolvedBase, node.typeArgs);
      return {
        node: { kind: "object", fields: resolvedContract.fields },
        resolvedContract,
      };
    }
    const enumDef = contract.definedEnums.get(key);
    if (enumDef) {
      return { node, enumDef };
    }
  }
  return { node };
}

function nextMismatchId(ctx: ComparisonContext): string {
  ctx.mismatchSeq += 1;
  return `CG-${String(ctx.mismatchSeq).padStart(3, "0")}`;
}

function isCamelPascalEquivalent(a: string, b: string): boolean {
  if (a === b) return true;
  if (toCamelCase(a) === b || toPascalCase(a) === b) return true;
  if (toCamelCase(b) === a || toPascalCase(b) === a) return true;
  return false;
}

function matchFields(
  bFields: ParsedField[],
  fFields: ParsedField[],
  crossLanguage: boolean,
): {
  pairs: Array<{ b?: ParsedField; f?: ParsedField; displayName: string }>;
} {
  const pairs: Array<{ b?: ParsedField; f?: ParsedField; displayName: string }> =
    [];
  const matchedFrontendIdx = new Set<number>();

  const allByWire = new Map<string, number[]>();
  const nonExplicitByWire = new Map<string, number[]>();
  const nonExplicitByCamelOrPascal = new Map<string, number[]>();

  const pushMap = (map: Map<string, number[]>, key: string, idx: number): void => {
    let arr = map.get(key);
    if (!arr) {
      arr = [];
      map.set(key, arr);
    }
    arr.push(idx);
  };

  const firstUnused = (arr: number[] | undefined): number => {
    if (!arr) return -1;
    for (let k = 0; k < arr.length; k++) {
      if (!matchedFrontendIdx.has(arr[k]!)) return arr[k]!;
    }
    return -1;
  };

  for (let i = 0; i < fFields.length; i++) {
    const ff = fFields[i]!;
    pushMap(allByWire, ff.wireName, i);
    if (!ff.hasExplicitJsonName) {
      pushMap(nonExplicitByWire, ff.wireName, i);
      if (crossLanguage) {
        const camel = toCamelCase(ff.wireName);
        const pascal = toPascalCase(ff.wireName);
        pushMap(nonExplicitByCamelOrPascal, camel, i);
        if (pascal !== camel) {
          pushMap(nonExplicitByCamelOrPascal, pascal, i);
        }
      }
    }
  }

  for (const bf of bFields) {
    let foundIdx = -1;

    if (bf.hasExplicitJsonName) {
      // Respect [JsonPropertyName("...")] strictly by exact wire name.
      foundIdx = firstUnused(allByWire.get(bf.wireName));
    } else {
      // Exact wire name match first
      foundIdx = firstUnused(nonExplicitByWire.get(bf.wireName));

      // Cross-language strict PascalCase <-> camelCase normalized match
      if (foundIdx === -1 && crossLanguage) {
        const candidates = [
          firstUnused(nonExplicitByCamelOrPascal.get(bf.wireName)),
          firstUnused(nonExplicitByWire.get(toCamelCase(bf.wireName))),
          firstUnused(nonExplicitByWire.get(toPascalCase(bf.wireName))),
        ];
        for (const c of candidates) {
          if (c !== -1 && (foundIdx === -1 || c < foundIdx)) {
            foundIdx = c;
          }
        }
      }
    }

    if (foundIdx !== -1) {
      matchedFrontendIdx.add(foundIdx);
      const ff = fFields[foundIdx]!;
      pairs.push({
        b: bf,
        f: ff,
        displayName: bf.hasExplicitJsonName ? bf.wireName : ff.wireName,
      });
    } else {
      const display = bf.hasExplicitJsonName
        ? bf.wireName
        : crossLanguage && ctxFormatNeedsCamel(bf.originalName)
          ? toCamelCase(bf.originalName)
          : bf.wireName;
      pairs.push({ b: bf, displayName: display });
    }
  }

  for (let i = 0; i < fFields.length; i++) {
    if (!matchedFrontendIdx.has(i)) {
      const ff = fFields[i]!;
      pairs.push({ f: ff, displayName: ff.wireName });
    }
  }

  return { pairs };
}

function ctxFormatNeedsCamel(name: string): boolean {
  return /^[A-Z]/.test(name);
}

function checkNullability(
  fieldPath: string,
  bRef: TypeRef,
  fRef: TypeRef,
  bDisplay: string,
  fDisplay: string,
  ctx: ComparisonContext,
): boolean {
  const bLoose = bRef.nullable || bRef.optional;
  const fLoose = fRef.nullable || fRef.optional;

  if (bLoose && !fLoose) {
    ctx.mismatches.push({
      id: nextMismatchId(ctx),
      kind: "NULLABILITY_MISMATCH",
      severity: "HIGH",
      fieldName: fieldPath,
      backendType: bDisplay,
      frontendType: fDisplay,
      message: `Backend field '${fieldPath}' is nullable (${bDisplay}), but frontend defines it as required non-null (${fDisplay}).`,
      suggestedFix: `Update frontend '${fieldPath}' to allow null/optional (e.g. '${toTsTypeString(bRef, ctx.backend)}').`,
    });
    return false;
  }

  if (!bLoose && fLoose) {
    ctx.mismatches.push({
      id: nextMismatchId(ctx),
      kind: "NULLABILITY_MISMATCH",
      severity: "MEDIUM",
      fieldName: fieldPath,
      backendType: bDisplay,
      frontendType: fDisplay,
      message: `Backend field '${fieldPath}' is non-nullable/required (${bDisplay}), but frontend allows null or optional (${fDisplay}).`,
      suggestedFix: `Make frontend '${fieldPath}' required non-null, or mark backend property as nullable (${toCSharpTypeString(fRef, ctx.frontend)}).`,
    });
    return false;
  }

  return true;
}

function compareTypeRefs(
  fieldPath: string,
  bRef: TypeRef,
  fRef: TypeRef,
  ctx: ComparisonContext,
  checkTopNullability: boolean,
): boolean {
  const bDisplay = formatTypeRefDisplay(bRef, ctx.backend.format);
  const fDisplay = formatTypeRefDisplay(fRef, ctx.frontend.format);

  // If either side was inferred solely as JSON `null`, treat type as compatible and enforce nullability.
  const bIsPureNull =
    bRef.node.kind === "primitive" && bRef.node.canonical === "null";
  const fIsPureNull =
    fRef.node.kind === "primitive" && fRef.node.canonical === "null";
  if (bIsPureNull || fIsPureNull) {
    if (checkTopNullability) {
      return checkNullability(fieldPath, bRef, fRef, bDisplay, fDisplay, ctx);
    }
    return true;
  }

  // If either side is an empty JSON array placeholder `[]` element, allow any element type.
  if (
    (bRef.node.kind === "primitive" && bRef.node.isEmptyArrayPlaceholder) ||
    (fRef.node.kind === "primitive" && fRef.node.isEmptyArrayPlaceholder)
  ) {
    return true;
  }

  const bRes = resolveTypeNode(bRef.node, ctx.backend);
  const fRes = resolveTypeNode(fRef.node, ctx.frontend);
  const bNode = bRes.node;
  const fNode = fRes.node;

  // Handle explicit TS `Date` vs non-date types carefully.
  if (bNode.kind === "primitive" && fNode.kind === "primitive") {
    const tsDateStrictCheck =
      (ctx.frontend.format === "typescript" &&
        fRef.raw.trim().replace(/\s*\|\s*(?:null|undefined)/g, "") === "Date" &&
        !bNode.isDateLike) ||
      (ctx.backend.format === "typescript" &&
        bRef.raw.trim().replace(/\s*\|\s*(?:null|undefined)/g, "") === "Date" &&
        !fNode.isDateLike);

    if (bNode.canonical !== fNode.canonical || tsDateStrictCheck) {
      ctx.mismatches.push({
        id: nextMismatchId(ctx),
        kind: "TYPE_MISMATCH",
        severity: "CRITICAL",
        fieldName: fieldPath,
        backendType: bDisplay,
        frontendType: fDisplay,
        message: `Incompatible types for '${fieldPath}': backend has '${bDisplay}' (${bNode.canonical}) whereas frontend has '${fDisplay}' (${fNode.canonical}).`,
        suggestedFix: `Align '${fieldPath}' to '${toTsTypeString(bRef, ctx.backend)}' on frontend or '${toCSharpTypeString(fRef, ctx.frontend)}' on backend.`,
      });
      return false;
    }

    if (
      (ctx.frontend.format === "typescript" &&
        fNode.isDateLike &&
        bNode.isDateLike &&
        fRef.raw.includes("Date")) ||
      (ctx.backend.format === "typescript" &&
        bNode.isDateLike &&
        fNode.isDateLike &&
        bRef.raw.includes("Date"))
    ) {
      ctx.notes.push(
        `Field '${fieldPath}' pairs DateTime/DateOnly with TypeScript 'Date' (ensure JSON deserialization parses ISO-8601 strings to Date instances).`,
      );
    }

    if (checkTopNullability) {
      return checkNullability(fieldPath, bRef, fRef, bDisplay, fDisplay, ctx);
    }
    return true;
  }

  // Array vs Array (recursive element check)
  if (bNode.kind === "array" && fNode.kind === "array") {
    const nullOk = checkTopNullability
      ? checkNullability(fieldPath, bRef, fRef, bDisplay, fDisplay, ctx)
      : true;
    const elemOk = compareTypeRefs(
      `${fieldPath}[]`,
      bNode.element,
      fNode.element,
      ctx,
      true,
    );
    return nullOk && elemOk;
  }

  // Dictionary vs Dictionary (recursive key & value check)
  if (bNode.kind === "dictionary" && fNode.kind === "dictionary") {
    const nullOk = checkTopNullability
      ? checkNullability(fieldPath, bRef, fRef, bDisplay, fDisplay, ctx)
      : true;
    const bKeyRes = resolveTypeNode(bNode.key.node, ctx.backend);
    const fKeyRes = resolveTypeNode(fNode.key.node, ctx.frontend);
    // JSON object keys are always serialized as strings; allow string/number/enum key equivalence for dict keys.
    const keyCompatible =
      (bNode.key.node.kind === "primitive" &&
        fNode.key.node.kind === "primitive" &&
        (bNode.key.node.canonical === fNode.key.node.canonical ||
          ((bNode.key.node.canonical === "number" ||
            bNode.key.node.canonical === "string") &&
            fNode.key.node.canonical === "string") ||
          ((fNode.key.node.canonical === "number" ||
            fNode.key.node.canonical === "string") &&
            bNode.key.node.canonical === "string"))) ||
      (bNode.key.node.kind === "custom" &&
        fNode.key.node.kind === "custom" &&
        bNode.key.node.name.toLowerCase() === fNode.key.node.name.toLowerCase()) ||
      Boolean(
        bKeyRes.enumDef &&
          fKeyRes.node.kind === "primitive" &&
          (fKeyRes.node.canonical === "string" || fKeyRes.node.canonical === "number"),
      ) ||
      Boolean(
        fKeyRes.enumDef &&
          bKeyRes.node.kind === "primitive" &&
          (bKeyRes.node.canonical === "string" || bKeyRes.node.canonical === "number"),
      );

    let keyOk = keyCompatible;
    if (!keyCompatible) {
      keyOk = compareTypeRefs(
        `${fieldPath}.<key>`,
        bNode.key,
        fNode.key,
        ctx,
        false,
      );
    }
    const valOk = compareTypeRefs(
      `${fieldPath}[*]`,
      bNode.value,
      fNode.value,
      ctx,
      true,
    );
    return nullOk && keyOk && valOk;
  }

  // Dictionary vs JSON inferred object
  if (
    (bNode.kind === "dictionary" &&
      fNode.kind === "object" &&
      ctx.frontend.format === "json") ||
    (fNode.kind === "dictionary" &&
      bNode.kind === "object" &&
      ctx.backend.format === "json")
  ) {
    const nullOk = checkTopNullability
      ? checkNullability(fieldPath, bRef, fRef, bDisplay, fDisplay, ctx)
      : true;
    const dictNode =
      bNode.kind === "dictionary"
        ? bNode
        : (fNode as { kind: "dictionary"; key: TypeRef; value: TypeRef });
    const objNode =
      bNode.kind === "object"
        ? bNode
        : (fNode as { kind: "object"; fields: ParsedField[] });
    let allOk = nullOk;
    for (const entry of objNode.fields) {
      const ok =
        bNode.kind === "dictionary"
          ? compareTypeRefs(
              `${fieldPath}.${entry.wireName}`,
              dictNode.value,
              entry.typeRef,
              ctx,
              true,
            )
          : compareTypeRefs(
              `${fieldPath}.${entry.wireName}`,
              entry.typeRef,
              dictNode.value,
              ctx,
              true,
            );
      if (!ok) allOk = false;
    }
    return allOk;
  }

  // Object vs Object (recursive field-by-field comparison)
  if (bNode.kind === "object" && fNode.kind === "object") {
    const nullOk = checkTopNullability
      ? checkNullability(fieldPath, bRef, fRef, bDisplay, fDisplay, ctx)
      : true;
    const pairKey = `${bRes.resolvedContract?.name ?? fieldPath}::${fRes.resolvedContract?.name ?? fieldPath}`;
    if (ctx.visitedPairs.has(pairKey)) {
      return nullOk;
    }
    ctx.visitedPairs.add(pairKey);
    const childrenOk = compareFieldLists(
      bNode.fields,
      fNode.fields,
      fieldPath,
      ctx,
    );
    ctx.visitedPairs.delete(pairKey);
    return nullOk && childrenOk;
  }

  // Unknown/Object compatibility (e.g. C# `object`/`JsonElement` <-> TS `unknown`/`any`/JSON object)
  if (
    (bNode.kind === "primitive" && bNode.canonical === "unknown") ||
    (fNode.kind === "primitive" && fNode.canonical === "unknown")
  ) {
    const other =
      bNode.kind === "primitive" && bNode.canonical === "unknown" ? fNode : bNode;
    if (
      other.kind === "object" ||
      other.kind === "dictionary" ||
      (other.kind === "primitive" && other.canonical === "unknown")
    ) {
      if (checkTopNullability) {
        return checkNullability(fieldPath, bRef, fRef, bDisplay, fDisplay, ctx);
      }
      return true;
    }
  }

  // Enum / Custom DTO names (compare normalized names case-insensitively)
  if (bNode.kind === "custom" && fNode.kind === "custom") {
    if (bNode.name.toLowerCase() === fNode.name.toLowerCase()) {
      if (checkTopNullability) {
        return checkNullability(fieldPath, bRef, fRef, bDisplay, fDisplay, ctx);
      }
      return true;
    }
    ctx.mismatches.push({
      id: nextMismatchId(ctx),
      kind: "TYPE_MISMATCH",
      severity: "CRITICAL",
      fieldName: fieldPath,
      backendType: bDisplay,
      frontendType: fDisplay,
      message: `Custom DTO/enum mismatch for '${fieldPath}': backend references '${bNode.name}' while frontend references '${fNode.name}'.`,
      suggestedFix: `Align the type name for '${fieldPath}' so both contracts reference the same normalized DTO/enum.`,
    });
    return false;
  }

  // Defined C#/TS enum compared against cross-language string/number/literal-union representation
  if (
    bNode.kind === "custom" &&
    bRes.enumDef &&
    fNode.kind === "primitive" &&
    (fNode.canonical === "string" || fNode.canonical === "number") &&
    (ctx.frontend.format === "json" || ctx.crossLanguage)
  ) {
    if (checkTopNullability) {
      return checkNullability(fieldPath, bRef, fRef, bDisplay, fDisplay, ctx);
    }
    return true;
  }
  if (
    fNode.kind === "custom" &&
    fRes.enumDef &&
    bNode.kind === "primitive" &&
    (bNode.canonical === "string" || bNode.canonical === "number") &&
    (ctx.backend.format === "json" || ctx.crossLanguage)
  ) {
    if (checkTopNullability) {
      return checkNullability(fieldPath, bRef, fRef, bDisplay, fDisplay, ctx);
    }
    return true;
  }

  // Union vs compatible type (symmetric mutual coverage check)
  if (bNode.kind === "union" || fNode.kind === "union") {
    const bMembers = bNode.kind === "union" ? bNode.members : [bRef];
    const fMembers = fNode.kind === "union" ? fNode.members : [fRef];
    const probeCtx: ComparisonContext = {
      ...ctx,
      mismatches: [],
      notes: [],
      matchedFieldsCount: 0,
    };
    const bCovered = bMembers.every((bm) =>
      fMembers.some((fm) => {
        probeCtx.mismatches = [];
        return compareTypeRefs(fieldPath, bm, fm, probeCtx, false);
      }),
    );
    const fCovered = fMembers.every((fm) =>
      bMembers.some((bm) => {
        probeCtx.mismatches = [];
        return compareTypeRefs(fieldPath, bm, fm, probeCtx, false);
      }),
    );
    if (bCovered && fCovered) {
      if (checkTopNullability) {
        return checkNullability(fieldPath, bRef, fRef, bDisplay, fDisplay, ctx);
      }
      return true;
    }
  }

  ctx.mismatches.push({
    id: nextMismatchId(ctx),
    kind: "TYPE_MISMATCH",
    severity: "CRITICAL",
    fieldName: fieldPath,
    backendType: bDisplay,
    frontendType: fDisplay,
    message: `Structural type mismatch for '${fieldPath}': backend defines '${bDisplay}' while frontend defines '${fDisplay}'.`,
    suggestedFix: `Update frontend '${fieldPath}' to '${toTsTypeString(bRef, ctx.backend)}' or adjust backend '${fieldPath}' to '${toCSharpTypeString(fRef, ctx.frontend)}'.`,
  });
  return false;
}

function compareFieldLists(
  bFields: ParsedField[],
  fFields: ParsedField[],
  prefix: string,
  ctx: ComparisonContext,
): boolean {
  const { pairs } = matchFields(bFields, fFields, ctx.crossLanguage);
  let allClean = true;

  for (const pair of pairs) {
    const fieldPath = prefix ? `${prefix}.${pair.displayName}` : pair.displayName;
    if (pair.b && pair.f) {
      const prevMatched = ctx.matchedFieldsCount;
      const isOk = compareTypeRefs(
        fieldPath,
        pair.b.typeRef,
        pair.f.typeRef,
        ctx,
        true,
      );
      if (!isOk) allClean = false;

      // Increment matchedFieldsCount when the field is cleanly matched and did not already
      // accumulate child field matches (e.g., leaf fields, empty objects, or cyclic refs).
      if (isOk && ctx.matchedFieldsCount === prevMatched) {
        ctx.matchedFieldsCount += 1;
      }
    } else if (pair.b && !pair.f) {
      allClean = false;
      const bDisplay = formatTypeRefDisplay(pair.b.typeRef, ctx.backend.format);
      ctx.mismatches.push({
        id: nextMismatchId(ctx),
        kind: "MISSING_IN_FRONTEND",
        severity: "HIGH",
        fieldName: fieldPath,
        backendType: bDisplay,
        message: `Backend field '${pair.b.originalName}' (${bDisplay}) is missing in frontend contract '${ctx.frontend.name}'.`,
        suggestedFix: `Add '${formatTsPropertyKey(pair.displayName)}${pair.b.typeRef.optional ? "?" : ""}: ${toTsTypeString(pair.b.typeRef, ctx.backend)};' to frontend '${ctx.frontend.name}'.`,
      });
    } else if (!pair.b && pair.f) {
      allClean = false;
      const fDisplay = formatTypeRefDisplay(pair.f.typeRef, ctx.frontend.format);
      const isOptionalInFrontend =
        pair.f.typeRef.optional || pair.f.typeRef.nullable;
      ctx.mismatches.push({
        id: nextMismatchId(ctx),
        kind: "MISSING_IN_BACKEND",
        severity: isOptionalInFrontend ? "MEDIUM" : "HIGH",
        fieldName: fieldPath,
        frontendType: fDisplay,
        message: `Frontend field '${pair.f.originalName}' (${fDisplay}) does not exist in backend contract '${ctx.backend.name}'.`,
        suggestedFix: `Add '${toCSharpTypeString(pair.f.typeRef, ctx.frontend)} ${toPascalCase(pair.f.originalName)}' to backend '${ctx.backend.name}', or remove '${pair.f.wireName}' from frontend.`,
      });
    }
  }

  return allClean;
}

// ============================================================================
// Patch & Unified Diff Generation
// ============================================================================

function toTsTypeString(
  ref: TypeRef,
  sourceContract: ParsedContract,
  nestedOut?: Map<string, string>,
  hintName?: string,
): string {
  const { node } = ref;
  let base: string;

  if (node.kind === "primitive") {
    if (node.canonical === "null") {
      return "null";
    }
    base = node.canonical;
  } else if (node.kind === "array") {
    const elemStr = toTsTypeString(
      node.element,
      sourceContract,
      nestedOut,
      hintName ? `${hintName}Item` : undefined,
    );
    const wrapped = elemStr.includes("|") ? `(${elemStr})` : elemStr;
    base = `${wrapped}[]`;
  } else if (node.kind === "dictionary") {
    const keyBase = toTsTypeString(node.key, sourceContract);
    const keyStr =
      keyBase === "number" || keyBase === "string" ? keyBase : "string";
    const valStr = toTsTypeString(
      node.value,
      sourceContract,
      nestedOut,
      hintName ? `${hintName}Value` : undefined,
    );
    base = `Record<${keyStr}, ${valStr}>`;
  } else if (node.kind === "object") {
    const childName = sanitizeIdentifier(hintName ?? "NestedObject", "NestedObject");
    if (nestedOut) {
      if (!nestedOut.has(childName)) {
        nestedOut.set(childName, "");
        nestedOut.set(
          childName,
          renderTsInterfaceBlock(childName, node.fields, sourceContract, nestedOut),
        );
      }
      base = childName;
    } else {
      const inlineFields = node.fields
        .map(
          (f) =>
            `${formatTsPropertyKey(resolveWireFieldName(f))}${f.typeRef.optional ? "?" : ""}: ${toTsTypeString(f.typeRef, sourceContract)}`,
        )
        .join("; ");
      base = inlineFields ? `{ ${inlineFields} }` : "Record<string, unknown>";
    }
  } else if (node.kind === "custom") {
    const resolvedBase = sourceContract.namedTypes.get(node.name.toLowerCase());
    if (resolvedBase && nestedOut) {
      const resolved = instantiateGenericContract(resolvedBase, node.typeArgs);
      const rawChildName =
        node.typeArgs && node.typeArgs.length > 0
          ? `${resolved.name}_${node.typeArgs.map((a) => sanitizeIdentifier(a.raw, "Item")).join("_")}`
          : resolved.name;
      const childName = sanitizeIdentifier(rawChildName, node.name);
      if (!nestedOut.has(childName)) {
        nestedOut.set(childName, "");
        nestedOut.set(
          childName,
          renderTsInterfaceBlock(
            childName,
            resolved.fields,
            sourceContract,
            nestedOut,
          ),
        );
      }
      base = childName;
    } else if (node.typeArgs && node.typeArgs.length > 0) {
      base = `${node.name}<${node.typeArgs.map((a) => toTsTypeString(a, sourceContract, nestedOut, hintName)).join(", ")}>`;
    } else {
      base = node.name;
    }
  } else {
    base = node.members
      .map((m) => toTsTypeString(m, sourceContract, nestedOut, hintName))
      .join(" | ");
  }

  if (ref.nullable && !base.split("|").map((s) => s.trim()).includes("null")) {
    base = `${base} | null`;
  }
  return base;
}

function resolveWireFieldName(field: ParsedField): string {
  if (field.hasExplicitJsonName) return field.wireName;
  return /^[A-Z]/.test(field.originalName)
    ? toCamelCase(field.originalName)
    : field.wireName;
}

function renderTsInterfaceBlock(
  interfaceName: string,
  fields: ParsedField[],
  sourceContract: ParsedContract,
  nestedOut: Map<string, string>,
): string {
  const lines = fields.map((f) => {
    const propName = resolveWireFieldName(f);
    const tsType = toTsTypeString(
      f.typeRef,
      sourceContract,
      nestedOut,
      toPascalCase(propName),
    );
    const optMark = f.typeRef.optional ? "?" : "";
    return `  ${formatTsPropertyKey(propName)}${optMark}: ${tsType};`;
  });
  return `export interface ${interfaceName} {\n${lines.join("\n")}\n}`;
}

function collectEnumBlocksForTs(
  fields: ParsedField[],
  backend: ParsedContract,
  frontend: ParsedContract,
): string[] {
  const refs = new Set<string>();
  const visitedTypes = new Set<string>();
  const scanFields = (flist: ParsedField[], owner: ParsedContract): void => {
    for (const f of flist) {
      collectReferencedCustomTypes(f.typeRef, refs);
    }
    for (const r of Array.from(refs)) {
      if (visitedTypes.has(r)) continue;
      visitedTypes.add(r);
      const nt = owner.namedTypes.get(r);
      if (nt) scanFields(nt.fields, owner);
    }
  };
  scanFields(fields, backend);

  const blocks: string[] = [];
  for (const key of refs) {
    const enumDef = backend.definedEnums.get(key) ?? frontend.definedEnums.get(key);
    if (enumDef && enumDef.members.length > 0) {
      const unionLit = enumDef.members.map((m) => JSON.stringify(m)).join(" | ");
      blocks.push(`export type ${enumDef.name} = ${unionLit};`);
    }
  }
  return blocks;
}

function generateTypescriptPatch(
  backend: ParsedContract,
  frontend: ParsedContract,
): string {
  const targetName = sanitizeIdentifier(
    backend.isAnonymousName && !frontend.isAnonymousName
      ? frontend.name
      : backend.name,
    "SyncedContract",
  );
  const nestedOut = new Map<string, string>();
  nestedOut.set(targetName, "");
  const enumBlocks = collectEnumBlocksForTs(backend.fields, backend, frontend);
  const mainBlock = renderTsInterfaceBlock(
    targetName,
    backend.fields,
    backend,
    nestedOut,
  );
  const childBlocks = Array.from(nestedOut.values()).filter(
    (block) => block.length > 0,
  );
  return [...enumBlocks, ...childBlocks, mainBlock].join("\n\n");
}

const CSHARP_RESERVED_KEYWORDS = new Set([
  "abstract", "as", "base", "bool", "break", "byte", "case", "catch", "char", "checked",
  "class", "const", "continue", "decimal", "default", "delegate", "do", "double", "else",
  "enum", "event", "explicit", "extern", "false", "finally", "fixed", "float", "for",
  "foreach", "goto", "if", "implicit", "in", "int", "interface", "internal", "is", "lock",
  "long", "namespace", "new", "null", "object", "operator", "out", "override", "params",
  "private", "protected", "public", "readonly", "ref", "return", "sbyte", "sealed",
  "short", "sizeof", "stackalloc", "static", "string", "struct", "switch", "this",
  "throw", "true", "try", "typeof", "uint", "ulong", "unchecked", "unsafe", "ushort",
  "using", "virtual", "void", "volatile", "while",
]);

function escapeCSharpIdent(name: string): string {
  const clean = name.startsWith("@") ? name.slice(1) : name;
  return CSHARP_RESERVED_KEYWORDS.has(clean) ? `@${clean}` : clean;
}

function registerCSharpNestedTypes(
  ref: TypeRef,
  sourceContract: ParsedContract,
  nestedOut?: Map<string, string>,
): void {
  if (!nestedOut) return;
  const { node } = ref;
  if (node.kind === "array") {
    registerCSharpNestedTypes(node.element, sourceContract, nestedOut);
  } else if (node.kind === "dictionary") {
    registerCSharpNestedTypes(node.key, sourceContract, nestedOut);
    registerCSharpNestedTypes(node.value, sourceContract, nestedOut);
  } else if (node.kind === "custom") {
    if (node.typeArgs) {
      for (const arg of node.typeArgs) {
        registerCSharpNestedTypes(arg, sourceContract, nestedOut);
      }
    }
    const resolvedBase = sourceContract.namedTypes.get(node.name.toLowerCase());
    if (resolvedBase) {
      const resolved = instantiateGenericContract(resolvedBase, node.typeArgs);
      const rawChildName =
        node.typeArgs && node.typeArgs.length > 0
          ? `${resolved.name}_${node.typeArgs.map((a) => sanitizeIdentifier(a.raw, "Item")).join("_")}`
          : resolved.name;
      const childName = sanitizeIdentifier(rawChildName, node.name);
      if (!nestedOut.has(childName)) {
        nestedOut.set(childName, "");
        nestedOut.set(
          childName,
          renderCSharpRecordBlock(
            childName,
            resolved.fields,
            sourceContract,
            nestedOut,
          ),
        );
      }
    }
  }
}

function isValidCSharpConstDefault(value: string): boolean {
  const trimmed = value.trim();
  if (
    trimmed === "null" ||
    trimmed === "default" ||
    trimmed === "true" ||
    trimmed === "false"
  ) {
    return true;
  }
  if (/^-?\d+(?:\.\d+)?[mMfFdDuUlL]*$/.test(trimmed)) return true;
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return true;
  }
  return false;
}

function toCSharpTypeString(
  ref: TypeRef,
  sourceContract: ParsedContract,
  nestedOut?: Map<string, string>,
  hintName?: string,
): string {
  const { node } = ref;
  const isNullable = ref.nullable || ref.optional;

  if (sourceContract.format === "csharp") {
    registerCSharpNestedTypes(ref, sourceContract, nestedOut);
    if (node.kind === "custom") {
      if (node.typeArgs && node.typeArgs.length > 0 && sourceContract.namedTypes.has(node.name.toLowerCase())) {
        const rawChildName = `${node.name}_${node.typeArgs.map((a) => sanitizeIdentifier(a.raw, "Item")).join("_")}`;
        const childName = sanitizeIdentifier(rawChildName, node.name);
        return isNullable ? `${childName}?` : childName;
      }
      const trimmedRaw = ref.raw.trim();
      return isNullable && !trimmedRaw.endsWith("?")
        ? `${node.name}?`
        : trimmedRaw;
    }
    if (
      node.kind === "primitive" ||
      node.kind === "array" ||
      node.kind === "dictionary"
    ) {
      const rawTrimmed = ref.raw.trim();
      if (
        isNullable &&
        !rawTrimmed.endsWith("?") &&
        !/^(?:global::)?(?:System\.)?Nullable\s*</i.test(rawTrimmed)
      ) {
        return `${rawTrimmed}?`;
      }
      return rawTrimmed;
    }
  }

  let base: string;
  if (node.kind === "primitive") {
    if (node.canonical === "string") {
      if (node.isGuidLike) base = "Guid";
      else if (node.isDateLike) base = "DateTimeOffset";
      else base = "string";
    } else if (node.canonical === "number") {
      base = node.isIntLike ? "int" : "decimal";
    } else if (node.canonical === "boolean") {
      base = "bool";
    } else if (node.canonical === "null") {
      base = "string";
    } else {
      base = "object";
    }
  } else if (node.kind === "array") {
    const elemType = toCSharpTypeString(
      node.element,
      sourceContract,
      nestedOut,
      hintName ? `${hintName}Item` : undefined,
    );
    base = `List<${elemType}>`;
  } else if (node.kind === "dictionary") {
    const keyType = toCSharpTypeString(node.key, sourceContract);
    const valType = toCSharpTypeString(
      node.value,
      sourceContract,
      nestedOut,
      hintName ? `${hintName}Value` : undefined,
    );
    base = `Dictionary<${keyType}, ${valType}>`;
  } else if (node.kind === "object") {
    const childName = sanitizeIdentifier(
      hintName ?? "NestedRecord",
      "NestedRecord",
    );
    if (nestedOut) {
      if (!nestedOut.has(childName)) {
        nestedOut.set(childName, "");
        nestedOut.set(
          childName,
          renderCSharpRecordBlock(
            childName,
            node.fields,
            sourceContract,
            nestedOut,
          ),
        );
      }
      base = childName;
    } else {
      base = childName;
    }
  } else if (node.kind === "custom") {
    const resolvedBase = sourceContract.namedTypes.get(node.name.toLowerCase());
    if (resolvedBase && nestedOut) {
      const resolved = instantiateGenericContract(resolvedBase, node.typeArgs);
      const rawChildName =
        node.typeArgs && node.typeArgs.length > 0
          ? `${resolved.name}_${node.typeArgs.map((a) => sanitizeIdentifier(a.raw, "Item")).join("_")}`
          : resolved.name;
      const childName = sanitizeIdentifier(rawChildName, node.name);
      if (!nestedOut.has(childName)) {
        nestedOut.set(childName, "");
        nestedOut.set(
          childName,
          renderCSharpRecordBlock(
            childName,
            resolved.fields,
            sourceContract,
            nestedOut,
          ),
        );
      }
      base = childName;
    } else if (sourceContract.definedEnums.has(node.name.toLowerCase())) {
      base = sourceContract.definedEnums.get(node.name.toLowerCase())!.name;
    } else {
      base = sanitizeIdentifier(node.name, "CustomDto");
    }
  } else {
    base = "object";
  }

  return isNullable && !base.endsWith("?") ? `${base}?` : base;
}

function renderCSharpRecordBlock(
  recordName: string,
  fields: ParsedField[],
  sourceContract: ParsedContract,
  nestedOut: Map<string, string>,
  extraFields: Array<{ field: ParsedField; source: ParsedContract }> = [],
): string {
  interface CombinedEntry {
    field: ParsedField;
    source: ParsedContract;
    addedFromFrontend: boolean;
  }

  const combined: CombinedEntry[] = [
    ...fields.map((field) => ({
      field,
      source: sourceContract,
      addedFromFrontend: false,
    })),
    ...extraFields.map((entry) => ({
      field: entry.field,
      source: entry.source,
      addedFromFrontend: true,
    })),
  ];

  if (combined.length === 0) {
    return `public record ${recordName}();`;
  }

  const preparedParams = combined.map(({ field, source, addedFromFrontend }) => {
    const rawParamName =
      source.format === "csharp"
        ? field.originalName
        : toPascalCase(field.originalName);
    const paramIdent = escapeCSharpIdent(rawParamName);
    const wire = field.hasExplicitJsonName
      ? field.wireName
      : source.format === "csharp"
        ? toCamelCase(field.originalName)
        : field.wireName;

    const needsAttr =
      field.hasExplicitJsonName || toCamelCase(rawParamName) !== wire;
    const attrPrefix = needsAttr
      ? `[property: JsonPropertyName(${JSON.stringify(wire)})] `
      : "";

    const csType = toCSharpTypeString(
      field.typeRef,
      source,
      nestedOut,
      rawParamName,
    );

    let defaultSuffix = "";
    if (
      field.defaultValue !== undefined &&
      isValidCSharpConstDefault(field.defaultValue)
    ) {
      defaultSuffix = ` = ${field.defaultValue}`;
    } else if (
      (field.typeRef.optional || (addedFromFrontend && field.typeRef.nullable)) &&
      csType.endsWith("?")
    ) {
      defaultSuffix = " = null";
    }

    return {
      hasDefault: defaultSuffix.length > 0,
      line: `    ${attrPrefix}${csType} ${paramIdent}${defaultSuffix}`,
    };
  });

  // Enforce C# CS1737: required parameters must precede parameters with default values
  const orderedParams = [
    ...preparedParams.filter((p) => !p.hasDefault),
    ...preparedParams.filter((p) => p.hasDefault),
  ];

  return `public record ${recordName}(\n${orderedParams.map((p) => p.line).join(",\n")}\n);`;
}

function generateCSharpPatch(
  backend: ParsedContract,
  frontend: ParsedContract,
  crossLanguage: boolean,
): string {
  const targetName = sanitizeIdentifier(
    backend.isAnonymousName && !frontend.isAnonymousName
      ? frontend.name
      : backend.name,
    "SyncedContract",
  );
  const { pairs } = matchFields(backend.fields, frontend.fields, crossLanguage);
  const extraFrontendFields = pairs
    .filter((p) => !p.b && p.f)
    .map((p) => ({ field: p.f!, source: frontend }));

  const nestedOut = new Map<string, string>();
  nestedOut.set(targetName, "");
  const mainRecord = renderCSharpRecordBlock(
    targetName,
    backend.fields,
    backend,
    nestedOut,
    extraFrontendFields,
  );
  const childRecords = Array.from(nestedOut.values()).filter(
    (block) => block.length > 0,
  );

  // Collect referenced enums from both backend and extra frontend fields
  const refs = new Set<string>();
  const visitedTypes = new Set<string>();
  const scanFields = (flist: ParsedField[], owner: ParsedContract): void => {
    for (const f of flist) collectReferencedCustomTypes(f.typeRef, refs);
    for (const r of Array.from(refs)) {
      if (visitedTypes.has(r)) continue;
      visitedTypes.add(r);
      const nt = owner.namedTypes.get(r);
      if (nt) scanFields(nt.fields, owner);
    }
  };
  scanFields(backend.fields, backend);
  scanFields(extraFrontendFields.map((e) => e.field), frontend);

  const enumBlocks: string[] = [];
  for (const key of refs) {
    const enumDef = backend.definedEnums.get(key) ?? frontend.definedEnums.get(key);
    if (enumDef && enumDef.members.length > 0) {
      enumBlocks.push(
        `public enum ${enumDef.name}\n{\n${enumDef.members.map((m) => `    ${m}`).join(",\n")}\n}`,
      );
    }
  }

  const allBlocks = [...enumBlocks, ...childRecords, mainRecord].join("\n\n");
  const needsSystemUsing =
    /\b(?:Guid|DateTimeOffset|DateTime|DateOnly|TimeOnly|TimeSpan|Uri|Nullable)\b/.test(
      allBlocks,
    );
  const needsJsonUsing = allBlocks.includes("JsonPropertyName");
  const needsCollectionsUsing =
    allBlocks.includes("List<") ||
    allBlocks.includes("Dictionary<") ||
    allBlocks.includes("IReadOnlyList<") ||
    allBlocks.includes("IEnumerable<");

  const usings: string[] = [];
  if (needsSystemUsing) usings.push("using System;");
  if (needsCollectionsUsing) usings.push("using System.Collections.Generic;");
  if (needsJsonUsing) usings.push("using System.Text.Json.Serialization;");

  return usings.length > 0 ? `${usings.join("\n")}\n\n${allBlocks}` : allBlocks;
}

function generateUnifiedDiffSummary(
  backend: ParsedContract,
  frontend: ParsedContract,
  mismatches: ContractMismatch[],
  matchedFieldsCount: number,
  notes: string[],
  syncedTsInterface: string,
): string {
  const header = [
    `--- backend/${backend.name} (${backend.format})`,
    `+++ frontend/${frontend.name} (${frontend.format})`,
    `@@ Contract Drift Summary: ${matchedFieldsCount} matched, ${mismatches.length} mismatch(es) @@`,
  ];

  const bodyLines: string[] = [];
  if (mismatches.length === 0) {
    bodyLines.push("  All contract fields match cleanly across backend and frontend.");
  } else {
    for (const m of mismatches) {
      if (m.kind === "MISSING_IN_FRONTEND") {
        bodyLines.push(
          `+ [${m.severity}] ${m.kind}: ${m.fieldName} (backend: ${m.backendType ?? "unknown"})`,
        );
      } else if (m.kind === "MISSING_IN_BACKEND") {
        bodyLines.push(
          `- [${m.severity}] ${m.kind}: ${m.fieldName} (frontend: ${m.frontendType ?? "unknown"})`,
        );
      } else {
        bodyLines.push(
          `- [${m.severity}] ${m.kind}: ${m.fieldName}: ${m.frontendType ?? "unknown"}`,
        );
        bodyLines.push(
          `+ [${m.severity}] ${m.kind}: ${m.fieldName}: ${m.backendType ?? "unknown"}`,
        );
      }
    }
  }

  for (const note of notes) {
    bodyLines.push(`# Note: ${note}`);
  }

  bodyLines.push("");
  bodyLines.push("@@ Synchronized Frontend TypeScript Target @@");
  for (const line of syncedTsInterface.split("\n")) {
    bodyLines.push(`+ ${line}`);
  }

  return [...header, ...bodyLines].join("\n");
}

// ============================================================================
// Score Calculation & Public Entry Point
// ============================================================================

function computeCompatibilityScore(mismatches: ContractMismatch[]): number {
  let score = 100;
  for (const m of mismatches) {
    if (m.severity === "CRITICAL") score -= 25;
    else if (m.severity === "HIGH") score -= 15;
    else score -= 8;
  }
  return Math.max(0, Math.min(100, score));
}

export function compareContracts(
  input: ContractGuardInput,
): ContractGuardResult {
  if (
    typeof input.backendSource !== "string" ||
    input.backendSource.trim().length === 0 ||
    typeof input.frontendSource !== "string" ||
    input.frontendSource.trim().length === 0
  ) {
    throw new Error("Both backendSource and frontendSource must be non-empty.");
  }

  const backend = parseContractSource(
    input.backendSource,
    input.backendFormat,
    "backend",
  );
  const frontend = parseContractSource(
    input.frontendSource,
    input.frontendFormat,
    "frontend",
  );

  const crossLanguage =
    (backend.format === "csharp" && frontend.format !== "csharp") ||
    (frontend.format === "csharp" && backend.format !== "csharp");

  const ctx: ComparisonContext = {
    backend,
    frontend,
    crossLanguage,
    mismatches: [],
    notes: [],
    matchedFieldsCount: 0,
    mismatchSeq: 0,
    visitedPairs: new Set<string>([`${backend.name}::${frontend.name}`]),
  };

  compareFieldLists(backend.fields, frontend.fields, "", ctx);

  const compatibilityScore = computeCompatibilityScore(ctx.mismatches);
  const typescriptInterface = generateTypescriptPatch(backend, frontend);
  const csharpRecord = generateCSharpPatch(backend, frontend, crossLanguage);
  const unifiedDiffSummary = generateUnifiedDiffSummary(
    backend,
    frontend,
    ctx.mismatches,
    ctx.matchedFieldsCount,
    ctx.notes,
    typescriptInterface,
  );

  return {
    compatible: ctx.mismatches.length === 0,
    compatibilityScore,
    backendName: backend.name,
    frontendName: frontend.name,
    matchedFieldsCount: ctx.matchedFieldsCount,
    mismatches: ctx.mismatches,
    patches: {
      typescriptInterface,
      csharpRecord,
      unifiedDiffSummary,
    },
  };
}
