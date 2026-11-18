export interface PolyglotForgeInput {
  inputSource: string;
  entityName?: string;
  maxStringLengthDefault?: number;
  namespace?: string;
  dialect?: "postgres" | "sqlserver" | "both";
}

export interface InferredField {
  originalName: string;
  pascalName: string;
  camelName: string;
  inferredKind:
    | "guid"
    | "datetime"
    | "decimal"
    | "int"
    | "long"
    | "boolean"
    | "string"
    | "object"
    | "array";
  nullable: boolean;
  maxLength?: number;
  csharpType: string;
  tsType: string;
  postgresType: string;
  sqlServerType: string;
  zodExpr: string;
  childEntityName?: string;
}

export interface PolyglotForgeResult {
  sourceKind: "json" | "sql-ddl";
  entityName: string;
  tableName: string;
  maxStringLengthDefault: number;
  fields: InferredField[];
  nestedEntitiesCount: number;
  artifacts: {
    csharpRecords: string;
    dapperRepository: string;
    erpSanitizer: string;
    typescriptZod: string;
    sqlDdl: string;
  };
}

type FieldKind = InferredField["inferredKind"];
type ConcreteDialect = "postgres" | "sqlserver";

interface InternalField {
  originalName: string;
  pascalName: string;
  camelName: string;
  wireName: string;
  sqlColumnName: string;
  inferredKind: FieldKind;
  nullable: boolean;
  isPrimaryKey: boolean;
  isIdentity: boolean;
  maxLength?: number;
  precision?: number;
  scale?: number;
  isDateOnly?: boolean;
  hasTimezoneOffset?: boolean;
  isUnboundedText?: boolean;
  explicitPostgresType?: string;
  explicitSqlServerType?: string;
  childEntityName?: string;
  elementTypeInfo?: ElementTypeInfo;
  csharpType: string;
  csharpBaseType: string;
  tsType: string;
  tsBaseType: string;
  postgresType: string;
  sqlServerType: string;
  zodExpr: string;
}

interface ElementTypeInfo {
  kind: FieldKind;
  nullable: boolean;
  maxLength?: number;
  isDateOnly?: boolean;
  hasTimezoneOffset?: boolean;
  childEntityName?: string;
  nestedElement?: ElementTypeInfo;
  csharpType: string;
  tsType: string;
  zodExpr: string;
}

interface EntityModel {
  entityName: string;
  tableName: string;
  schemaName?: string;
  fields: InternalField[];
}

interface JsonFieldAccumulator {
  originalName: string;
  presentCount: number;
  hasNull: boolean;
  samples: unknown[];
}

interface ParsedSqlColumn {
  name: string;
  rawType: string;
  baseType: string;
  typeArgs: string[];
  nullable: boolean;
  isPrimaryKey: boolean;
  isIdentity: boolean;
}

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const ISO_DATE_ONLY_REGEX = /^\d{4}-\d{2}-\d{2}$/;

const ISO_DATETIME_REGEX =
  /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})?$/i;

const ISO_OFFSET_REGEX = /[+-]\d{2}:?\d{2}$/;

const DECIMAL_SEMANTIC_TOKENS = new Set([
  "price",
  "amount",
  "total",
  "subtotal",
  "rate",
  "tax",
  "discount",
  "fee",
  "cost",
  "balance",
  "credit",
  "debit",
  "margin",
  "percent",
  "pct",
  "ratio",
  "weight",
  "salary",
  "wage",
  "revenue",
  "budget",
  "freight",
  "currency",
  "money",
  "valor",
  "preco",
  "saldo",
  "desconto",
  "acrescimo",
  "frete",
  "unitario",
  "peso",
  "icms",
  "ipi",
  "pis",
  "cofins",
  "iss",
]);

const INTEGER_OVERRIDE_SUFFIXES = new Set([
  "count",
  "limit",
  "index",
  "idx",
  "id",
  "version",
  "year",
  "month",
  "day",
  "age",
  "number",
  "num",
  "qty",
  "quantity",
  "qtd",
  "attempts",
  "retries",
]);

const CSHARP_RESERVED_MEMBER_NAMES = new Set([
  "Clone",
  "Equals",
  "GetHashCode",
  "GetType",
  "ToString",
  "EqualityContract",
]);

const IRREGULAR_SINGULARS: Record<string, string> = {
  addresses: "address",
  statuses: "status",
  aliases: "alias",
  batches: "batch",
  boxes: "box",
  branches: "branch",
  categories: "category",
  companies: "company",
  countries: "country",
  currencies: "currency",
  entries: "entry",
  histories: "history",
  inventories: "inventory",
  invoices: "invoice",
  orders: "order",
  people: "person",
  policies: "policy",
  queries: "query",
  responses: "response",
  salaries: "salary",
  summaries: "summary",
  taxes: "tax",
  warehouses: "warehouse",
};

const NON_SINGULAR_SUFFIXES = [
  "ss",
  "us",
  "is",
  "as",
  "os",
  "sis",
  "ics",
  "ews",
];

function splitIdentifierWords(raw: string): string[] {
  const cleaned = raw
    .trim()
    .replace(/^[^a-zA-Z0-9]+|[^a-zA-Z0-9]+$/g, "");
  if (!cleaned) return [];

  const spaced = cleaned
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .replace(/[^a-zA-Z0-9]+/g, " ");

  return spaced
    .split(/\s+/)
    .map((w) => w.trim())
    .filter((w) => w.length > 0);
}

function toPascalCase(raw: string, fallback = "GeneratedEntity"): string {
  const words = splitIdentifierWords(raw);
  if (words.length === 0) return fallback;

  const joined = words
    .map((word) => {
      if (/^\d+$/.test(word)) return word;
      return word.charAt(0).toUpperCase() + word.slice(1).toLowerCase();
    })
    .join("");

  if (/^\d/.test(joined)) {
    return `Entity${joined}`;
  }
  return joined;
}

function toCamelCase(raw: string, fallback = "field"): string {
  const pascal = toPascalCase(raw, "");
  if (!pascal) return fallback;
  const camel = pascal.charAt(0).toLowerCase() + pascal.slice(1);
  if (/^\d/.test(camel)) {
    return `_${camel}`;
  }
  return camel;
}

function toSnakeCase(raw: string, fallback = "generated_entity"): string {
  const words = splitIdentifierWords(raw);
  if (words.length === 0) return fallback;
  return words.map((w) => w.toLowerCase()).join("_");
}

function singularizeWord(word: string): string {
  const lower = word.toLowerCase();
  if (IRREGULAR_SINGULARS[lower]) {
    return IRREGULAR_SINGULARS[lower];
  }
  if (lower.length <= 3) return word;
  for (const suffix of NON_SINGULAR_SUFFIXES) {
    if (lower.endsWith(suffix)) return word;
  }
  if (lower.endsWith("ies") && lower.length > 4) {
    return word.slice(0, -3) + "y";
  }
  if (
    (lower.endsWith("ches") ||
      lower.endsWith("shes") ||
      lower.endsWith("xes") ||
      lower.endsWith("ses") ||
      lower.endsWith("zes")) &&
    lower.length > 4
  ) {
    return word.slice(0, -2);
  }
  if (lower.endsWith("s") && !lower.endsWith("ss")) {
    return word.slice(0, -1);
  }
  return word;
}

function singularizeIdentifier(raw: string): string {
  const words = splitIdentifierWords(raw);
  if (words.length === 0) return raw;
  const last = words[words.length - 1];
  words[words.length - 1] = singularizeWord(last);
  return words.join("_");
}

function pluralizeSnake(snake: string): string {
  const parts = snake.split("_").filter(Boolean);
  if (parts.length === 0) return "generated_entities";
  const last = parts[parts.length - 1].toLowerCase();
  if (last.endsWith("y") && !/[aeiou]y$/.test(last)) {
    parts[parts.length - 1] = last.slice(0, -1) + "ies";
  } else if (
    last.endsWith("s") ||
    last.endsWith("x") ||
    last.endsWith("z") ||
    last.endsWith("ch") ||
    last.endsWith("sh")
  ) {
    parts[parts.length - 1] = last + "es";
  } else {
    parts[parts.length - 1] = last + "s";
  }
  return parts.join("_");
}

function normalizeNamespace(raw?: string): string {
  if (!raw || !raw.trim()) return "DevCortex.Generated";
  const segments = raw
    .trim()
    .split(".")
    .map((seg) => toPascalCase(seg, ""))
    .filter((seg) => seg.length > 0);
  return segments.length > 0 ? segments.join(".") : "DevCortex.Generated";
}

function formatTsPropertyKey(key: string): string {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key) ? key : JSON.stringify(key);
}

function sanitizeCSharpPropertyName(
  rawName: string,
  enclosingEntityName: string,
  usedNames: Set<string>
): string {
  let candidate = toPascalCase(rawName, "Field");
  if (/^\d/.test(candidate)) {
    candidate = `Field${candidate}`;
  }
  if (
    candidate === enclosingEntityName ||
    CSHARP_RESERVED_MEMBER_NAMES.has(candidate)
  ) {
    candidate = `${candidate}Value`;
  }
  let unique = candidate;
  let suffix = 2;
  while (usedNames.has(unique)) {
    unique = `${candidate}${suffix}`;
    suffix++;
  }
  usedNames.add(unique);
  return unique;
}

function makeUniqueCamelName(
  rawName: string,
  usedNames: Set<string>,
  fallbackPrefix = "field"
): string {
  const base = toCamelCase(rawName, fallbackPrefix);
  let unique = base;
  let suffix = 2;
  while (usedNames.has(unique)) {
    unique = `${base}${suffix}`;
    suffix++;
  }
  usedNames.add(unique);
  return unique;
}

function unwrapCodeFence(source: string): string {
  const trimmed = source.trim();
  const match = trimmed.match(/^```[a-zA-Z0-9_-]*\s*\r?\n([\s\S]*?)\r?\n```$/);
  return match ? match[1].trim() : trimmed;
}

function stripSqlComments(sql: string): string {
  let result = "";
  let i = 0;
  let inSingleQuote = false;
  let inDoubleQuote = false;

  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1];

    if (!inDoubleQuote && ch === "'") {
      inSingleQuote = !inSingleQuote;
      result += ch;
      i++;
      continue;
    }

    if (!inSingleQuote && ch === '"') {
      inDoubleQuote = !inDoubleQuote;
      result += ch;
      i++;
      continue;
    }

    if (!inSingleQuote && !inDoubleQuote) {
      if (ch === "-" && next === "-") {
        while (i < sql.length && sql[i] !== "\n") {
          i++;
        }
        continue;
      }
      if (ch === "/" && next === "*") {
        i += 2;
        while (i < sql.length && !(sql[i] === "*" && sql[i + 1] === "/")) {
          i++;
        }
        i += 2;
        result += " ";
        continue;
      }
    }

    result += ch;
    i++;
  }

  return result;
}

function detectSourceKind(source: string): "json" | "sql-ddl" {
  const trimmed = source.trim();
  if (!trimmed) {
    throw new Error("inputSource cannot be empty.");
  }

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    return "json";
  }

  const stripped = stripSqlComments(trimmed);
  if (/\bCREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\b/i.test(stripped)) {
    return "sql-ddl";
  }

  try {
    JSON.parse(trimmed);
    return "json";
  } catch {
    throw new Error(
      "Unable to detect input format. Provide a valid JSON object/array or a SQL CREATE TABLE DDL statement."
    );
  }
}

function isValidIsoDateParts(datePart: string): boolean {
  const [yStr, mStr, dStr] = datePart.split("-");
  const y = Number(yStr);
  const m = Number(mStr);
  const d = Number(dStr);
  if (m < 1 || m > 12 || d < 1 || d > 31) return false;
  const parsed = new Date(Date.UTC(y, m - 1, d));
  return (
    parsed.getUTCFullYear() === y &&
    parsed.getUTCMonth() === m - 1 &&
    parsed.getUTCDate() === d
  );
}

function inferStringSampleKind(value: string): {
  kind: "guid" | "datetime" | "string";
  isDateOnly: boolean;
  hasTimezoneOffset: boolean;
} {
  const trimmed = value.trim();
  if (UUID_REGEX.test(trimmed)) {
    return { kind: "guid", isDateOnly: false, hasTimezoneOffset: false };
  }

  if (ISO_DATE_ONLY_REGEX.test(trimmed) && isValidIsoDateParts(trimmed)) {
    return { kind: "datetime", isDateOnly: true, hasTimezoneOffset: false };
  }

  if (ISO_DATETIME_REGEX.test(trimmed)) {
    const datePart = trimmed.slice(0, 10);
    if (isValidIsoDateParts(datePart) && !Number.isNaN(Date.parse(trimmed))) {
      return {
        kind: "datetime",
        isDateOnly: false,
        hasTimezoneOffset: ISO_OFFSET_REGEX.test(trimmed),
      };
    }
  }

  return { kind: "string", isDateOnly: false, hasTimezoneOffset: false };
}

function isDecimalSemanticName(fieldName: string): boolean {
  const words = splitIdentifierWords(fieldName).map((w) => w.toLowerCase());
  if (words.length === 0) return false;
  const lastWord = words[words.length - 1];
  if (INTEGER_OVERRIDE_SUFFIXES.has(lastWord)) {
    return false;
  }
  return words.some((w) => DECIMAL_SEMANTIC_TOKENS.has(w));
}

function inferNumberKind(value: number, fieldName: string): "decimal" | "int" | "long" {
  if (!Number.isFinite(value)) return "decimal";
  if (!Number.isInteger(value)) return "decimal";
  if (isDecimalSemanticName(fieldName)) return "decimal";
  if (value > 2147483647 || value < -2147483648) return "long";
  return "int";
}

function widenPrimitiveKinds(a: FieldKind, b: FieldKind): FieldKind {
  if (a === b) return a;
  const numericOrder: Record<string, number> = { int: 1, long: 2, decimal: 3 };
  if (numericOrder[a] && numericOrder[b]) {
    return numericOrder[a] >= numericOrder[b] ? a : b;
  }
  if ((a === "guid" || a === "datetime") && b === "string") return "string";
  if ((b === "guid" || b === "datetime") && a === "string") return "string";
  if (a === "guid" && b === "datetime") return "string";
  if (b === "guid" && a === "datetime") return "string";
  if (a === "object" || b === "object") return "object";
  if (a === "array" || b === "array") return "array";
  return "string";
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

class EntityRegistry {
  private readonly usedNames = new Set<string>();
  public readonly childEntities: EntityModel[] = [];

  constructor(rootEntityName: string) {
    this.usedNames.add(rootEntityName);
  }

  allocateChildName(parentName: string, rawFieldName: string, singularize: boolean): string {
    const baseSource = singularize
      ? singularizeIdentifier(rawFieldName)
      : rawFieldName;
    let candidate = toPascalCase(baseSource, "NestedItem");
    if (!this.usedNames.has(candidate)) {
      this.usedNames.add(candidate);
      return candidate;
    }

    const prefixed = `${parentName}${candidate}`;
    if (!this.usedNames.has(prefixed)) {
      this.usedNames.add(prefixed);
      return prefixed;
    }

    let suffix = 2;
    while (this.usedNames.has(`${prefixed}${suffix}`)) {
      suffix++;
    }
    const finalName = `${prefixed}${suffix}`;
    this.usedNames.add(finalName);
    return finalName;
  }
}

function formatCSharpType(baseType: string, nullable: boolean): string {
  return nullable ? `${baseType}?` : baseType;
}

function formatTsType(baseType: string, nullable: boolean): string {
  if (!nullable) return baseType;
  if (baseType.includes("|")) {
    return `${baseType} | null`;
  }
  return `${baseType} | null`;
}

function buildSqlAndCodeTypes(
  field: Omit<
    InternalField,
    | "csharpType"
    | "csharpBaseType"
    | "tsType"
    | "tsBaseType"
    | "postgresType"
    | "sqlServerType"
    | "zodExpr"
  >,
  maxStringLengthDefault: number
): InternalField {
  let csharpBaseType = "string";
  let tsBaseType = "string";
  let postgresType = `VARCHAR(${maxStringLengthDefault})`;
  let sqlServerType = `NVARCHAR(${maxStringLengthDefault})`;
  let baseZodExpr = "z.string()";

  switch (field.inferredKind) {
    case "guid":
      csharpBaseType = "Guid";
      tsBaseType = "string";
      postgresType = field.explicitPostgresType ?? "UUID";
      sqlServerType = field.explicitSqlServerType ?? "UNIQUEIDENTIFIER";
      baseZodExpr = "z.string().uuid()";
      break;

    case "datetime":
      csharpBaseType = field.hasTimezoneOffset ? "DateTimeOffset" : "DateTime";
      tsBaseType = "string";
      if (field.isDateOnly) {
        postgresType = field.explicitPostgresType ?? "DATE";
        sqlServerType = field.explicitSqlServerType ?? "DATE";
        baseZodExpr = "z.string().date()";
      } else if (field.hasTimezoneOffset) {
        postgresType = field.explicitPostgresType ?? "TIMESTAMPTZ";
        sqlServerType = field.explicitSqlServerType ?? "DATETIMEOFFSET(3)";
        baseZodExpr = "z.string().datetime({ offset: true })";
      } else {
        postgresType = field.explicitPostgresType ?? "TIMESTAMPTZ";
        sqlServerType = field.explicitSqlServerType ?? "DATETIME2(3)";
        baseZodExpr = "z.string().datetime()";
      }
      break;

    case "decimal": {
      const p = field.precision ?? 18;
      const s = field.scale ?? 2;
      csharpBaseType = "decimal";
      tsBaseType = "number";
      postgresType = field.explicitPostgresType ?? `NUMERIC(${p}, ${s})`;
      sqlServerType = field.explicitSqlServerType ?? `DECIMAL(${p}, ${s})`;
      baseZodExpr = "z.number()";
      break;
    }

    case "int":
      csharpBaseType = "int";
      tsBaseType = "number";
      postgresType = field.explicitPostgresType ?? "INTEGER";
      sqlServerType = field.explicitSqlServerType ?? "INT";
      baseZodExpr = "z.number().int()";
      break;

    case "long":
      csharpBaseType = "long";
      tsBaseType = "number";
      postgresType = field.explicitPostgresType ?? "BIGINT";
      sqlServerType = field.explicitSqlServerType ?? "BIGINT";
      baseZodExpr = "z.number().int()";
      break;

    case "boolean":
      csharpBaseType = "bool";
      tsBaseType = "boolean";
      postgresType = field.explicitPostgresType ?? "BOOLEAN";
      sqlServerType = field.explicitSqlServerType ?? "BIT";
      baseZodExpr = "z.boolean()";
      break;

    case "string":
      csharpBaseType = "string";
      tsBaseType = "string";
      if (field.isUnboundedText) {
        postgresType = field.explicitPostgresType ?? "TEXT";
        sqlServerType = field.explicitSqlServerType ?? "NVARCHAR(MAX)";
        baseZodExpr = "z.string()";
      } else {
        const len = field.maxLength ?? maxStringLengthDefault;
        postgresType = field.explicitPostgresType ?? `VARCHAR(${len})`;
        sqlServerType = field.explicitSqlServerType ?? `NVARCHAR(${len})`;
        baseZodExpr = `z.string().max(${len})`;
      }
      break;

    case "object":
      if (field.childEntityName) {
        csharpBaseType = field.childEntityName;
        tsBaseType = field.childEntityName;
        baseZodExpr = `${field.childEntityName}Schema`;
      } else {
        csharpBaseType = "Dictionary<string, object?>";
        tsBaseType = "Record<string, unknown>";
        baseZodExpr = "z.record(z.string(), z.unknown())";
      }
      postgresType = field.explicitPostgresType ?? "JSONB";
      sqlServerType = field.explicitSqlServerType ?? "NVARCHAR(MAX)";
      break;

    case "array":
      if (field.elementTypeInfo) {
        csharpBaseType = `List<${field.elementTypeInfo.csharpType}>`;
        const tsElem = field.elementTypeInfo.tsType;
        tsBaseType = tsElem.includes("|") || tsElem.includes(" ")
          ? `(${tsElem})[]`
          : `${tsElem}[]`;
        baseZodExpr = `z.array(${field.elementTypeInfo.zodExpr})`;
      } else {
        csharpBaseType = "List<object>";
        tsBaseType = "unknown[]";
        baseZodExpr = "z.array(z.unknown())";
      }
      postgresType = field.explicitPostgresType ?? "JSONB";
      sqlServerType = field.explicitSqlServerType ?? "NVARCHAR(MAX)";
      break;
  }

  const csharpType = formatCSharpType(csharpBaseType, field.nullable);
  const tsType = formatTsType(tsBaseType, field.nullable);
  const zodExpr = field.nullable
    ? `${baseZodExpr}.nullable().optional()`
    : baseZodExpr;

  return {
    ...field,
    csharpType,
    csharpBaseType,
    tsType,
    tsBaseType,
    postgresType,
    sqlServerType,
    zodExpr,
  };
}

function inferArrayElementInfo(
  samples: unknown[],
  parentEntityName: string,
  fieldName: string,
  maxStringLengthDefault: number,
  registry: EntityRegistry
): ElementTypeInfo {
  const flatItems: unknown[] = [];
  for (const sample of samples) {
    if (Array.isArray(sample)) {
      for (const item of sample) {
        flatItems.push(item);
      }
    }
  }

  const hasNull = flatItems.some((item) => item === null || item === undefined);
  const nonNullItems = flatItems.filter(
    (item) => item !== null && item !== undefined
  );

  if (nonNullItems.length === 0) {
    const csharpType = hasNull ? "string?" : "object";
    const tsType = hasNull ? "string | null" : "unknown";
    const zodExpr = hasNull ? "z.string().nullable()" : "z.unknown()";
    return {
      kind: hasNull ? "string" : "object",
      nullable: hasNull,
      csharpType,
      tsType,
      zodExpr,
    };
  }

  if (nonNullItems.every((item) => isPlainObject(item))) {
    const childObjects = nonNullItems as Record<string, unknown>[];
    const hasAnyKey = childObjects.some((obj) => Object.keys(obj).length > 0);
    if (!hasAnyKey) {
      return {
        kind: "object",
        nullable: hasNull,
        csharpType: hasNull
          ? "Dictionary<string, object?>?"
          : "Dictionary<string, object?>",
        tsType: hasNull
          ? "Record<string, unknown> | null"
          : "Record<string, unknown>",
        zodExpr: hasNull
          ? "z.record(z.string(), z.unknown()).nullable()"
          : "z.record(z.string(), z.unknown())",
      };
    }

    const childEntityName = registry.allocateChildName(
      parentEntityName,
      fieldName,
      true
    );
    const childModel = buildEntityFromJsonObjects(
      childEntityName,
      childObjects,
      maxStringLengthDefault,
      registry,
      false
    );
    registry.childEntities.push(childModel);

    return {
      kind: "object",
      nullable: hasNull,
      childEntityName,
      csharpType: formatCSharpType(childEntityName, hasNull),
      tsType: formatTsType(childEntityName, hasNull),
      zodExpr: hasNull ? `${childEntityName}Schema.nullable()` : `${childEntityName}Schema`,
    };
  }

  if (nonNullItems.every((item) => Array.isArray(item))) {
    const nestedInfo = inferArrayElementInfo(
      nonNullItems,
      parentEntityName,
      fieldName,
      maxStringLengthDefault,
      registry
    );
    const baseCsharp = `List<${nestedInfo.csharpType}>`;
    const baseTs = nestedInfo.tsType.includes("|")
      ? `(${nestedInfo.tsType})[]`
      : `${nestedInfo.tsType}[]`;
    const baseZod = `z.array(${nestedInfo.zodExpr})`;

    return {
      kind: "array",
      nullable: hasNull,
      nestedElement: nestedInfo,
      csharpType: formatCSharpType(baseCsharp, hasNull),
      tsType: formatTsType(baseTs, hasNull),
      zodExpr: hasNull ? `${baseZod}.nullable()` : baseZod,
    };
  }

  let inferredKind: FieldKind | null = null;
  let allDateOnly = true;
  let anyOffset = false;

  for (const item of nonNullItems) {
    let itemKind: FieldKind = "string";
    if (typeof item === "boolean") {
      itemKind = "boolean";
    } else if (typeof item === "number") {
      itemKind = inferNumberKind(item, singularizeIdentifier(fieldName));
    } else if (typeof item === "string") {
      const strInfo = inferStringSampleKind(item);
      itemKind = strInfo.kind;
      if (itemKind === "datetime") {
        if (!strInfo.isDateOnly) allDateOnly = false;
        if (strInfo.hasTimezoneOffset) anyOffset = true;
      }
    } else if (isPlainObject(item)) {
      itemKind = "object";
    }

    inferredKind = inferredKind
      ? widenPrimitiveKinds(inferredKind, itemKind)
      : itemKind;
  }

  const finalKind = inferredKind ?? "string";
  const maxLength =
    finalKind === "string" ? maxStringLengthDefault : undefined;
  const dummy = buildSqlAndCodeTypes(
    {
      originalName: fieldName,
      pascalName: toPascalCase(fieldName),
      camelName: toCamelCase(fieldName),
      wireName: fieldName,
      sqlColumnName: toSnakeCase(fieldName),
      inferredKind: finalKind,
      nullable: hasNull,
      isPrimaryKey: false,
      isIdentity: false,
      maxLength,
      isDateOnly: finalKind === "datetime" ? allDateOnly : undefined,
      hasTimezoneOffset: finalKind === "datetime" ? anyOffset : undefined,
    },
    maxStringLengthDefault
  );

  const zodExpr = hasNull
    ? dummy.zodExpr.replace(/\.nullable\(\)\.optional\(\)$/, ".nullable()")
    : dummy.zodExpr;

  return {
    kind: finalKind,
    nullable: hasNull,
    maxLength,
    isDateOnly: dummy.isDateOnly,
    hasTimezoneOffset: dummy.hasTimezoneOffset,
    csharpType: dummy.csharpType,
    tsType: dummy.tsType,
    zodExpr,
  };
}

function buildEntityFromJsonObjects(
  entityName: string,
  objects: Record<string, unknown>[],
  maxStringLengthDefault: number,
  registry: EntityRegistry,
  isRoot: boolean
): EntityModel {
  const accumulators = new Map<string, JsonFieldAccumulator>();
  const totalObjects = objects.length;

  for (const obj of objects) {
    for (const [key, val] of Object.entries(obj)) {
      let acc = accumulators.get(key);
      if (!acc) {
        acc = {
          originalName: key,
          presentCount: 0,
          hasNull: false,
          samples: [],
        };
        accumulators.set(key, acc);
      }
      acc.presentCount++;
      if (val === null || val === undefined) {
        acc.hasNull = true;
      } else {
        acc.samples.push(val);
      }
    }
  }

  const usedCSharpNames = new Set<string>();
  const usedCamelNames = new Set<string>();
  const fields: InternalField[] = [];

  for (const acc of accumulators.values()) {
    const nullable = acc.hasNull || acc.presentCount < totalObjects;
    const pascalName = sanitizeCSharpPropertyName(
      acc.originalName,
      entityName,
      usedCSharpNames
    );
    const camelName = makeUniqueCamelName(acc.originalName, usedCamelNames);
    const sqlColumnName = toSnakeCase(acc.originalName, camelName);

    let inferredKind: FieldKind = "string";
    let maxLength: number | undefined;
    let isDateOnly = true;
    let hasTimezoneOffset = false;
    let childEntityName: string | undefined;
    let elementTypeInfo: ElementTypeInfo | undefined;

    if (acc.samples.length === 0) {
      inferredKind = "string";
      maxLength = maxStringLengthDefault;
    } else if (acc.samples.every((s) => isPlainObject(s))) {
      inferredKind = "object";
      const nestedObjs = acc.samples as Record<string, unknown>[];
      const hasAnyKey = nestedObjs.some((o) => Object.keys(o).length > 0);
      if (hasAnyKey) {
        childEntityName = registry.allocateChildName(
          entityName,
          acc.originalName,
          false
        );
        const childModel = buildEntityFromJsonObjects(
          childEntityName,
          nestedObjs,
          maxStringLengthDefault,
          registry,
          false
        );
        registry.childEntities.push(childModel);
      }
    } else if (acc.samples.every((s) => Array.isArray(s))) {
      inferredKind = "array";
      elementTypeInfo = inferArrayElementInfo(
        acc.samples,
        entityName,
        acc.originalName,
        maxStringLengthDefault,
        registry
      );
      if (elementTypeInfo.childEntityName) {
        childEntityName = elementTypeInfo.childEntityName;
      }
    } else {
      let currentKind: FieldKind | null = null;
      for (const sample of acc.samples) {
        let sampleKind: FieldKind = "string";
        if (typeof sample === "boolean") {
          sampleKind = "boolean";
        } else if (typeof sample === "number") {
          sampleKind = inferNumberKind(sample, acc.originalName);
        } else if (typeof sample === "string") {
          const strKind = inferStringSampleKind(sample);
          sampleKind = strKind.kind;
          if (sampleKind === "datetime") {
            if (!strKind.isDateOnly) isDateOnly = false;
            if (strKind.hasTimezoneOffset) hasTimezoneOffset = true;
          }
        } else if (isPlainObject(sample)) {
          sampleKind = "object";
        } else if (Array.isArray(sample)) {
          sampleKind = "array";
        }
        currentKind = currentKind
          ? widenPrimitiveKinds(currentKind, sampleKind)
          : sampleKind;
      }
      inferredKind = currentKind ?? "string";
      if (inferredKind === "string") {
        maxLength = maxStringLengthDefault;
      }
    }

    fields.push(
      buildSqlAndCodeTypes(
        {
          originalName: acc.originalName,
          pascalName,
          camelName,
          wireName: acc.originalName,
          sqlColumnName,
          inferredKind,
          nullable,
          isPrimaryKey: false,
          isIdentity: false,
          maxLength,
          isDateOnly: inferredKind === "datetime" ? isDateOnly : undefined,
          hasTimezoneOffset:
            inferredKind === "datetime" ? hasTimezoneOffset : undefined,
          childEntityName,
          elementTypeInfo,
        },
        maxStringLengthDefault
      )
    );
  }

  if (isRoot) {
    assignDefaultPrimaryKey(fields, entityName);
  }

  const rawTableSnake = toSnakeCase(entityName, "generated_entity");
  return {
    entityName,
    tableName: pluralizeSnake(rawTableSnake),
    fields,
  };
}

function assignDefaultPrimaryKey(
  fields: InternalField[],
  entityName: string
): void {
  if (fields.some((f) => f.isPrimaryKey)) return;
  const entityLower = entityName.toLowerCase();
  const entitySnakeId = `${toSnakeCase(entityName)}_id`;

  const candidates = [
    fields.find((f) => f.originalName.toLowerCase() === "id"),
    fields.find(
      (f) =>
        f.originalName.toLowerCase() === `${entityLower}id` ||
        f.sqlColumnName.toLowerCase() === entitySnakeId
    ),
    fields.find(
      (f) =>
        f.originalName.toLowerCase() === "uuid" ||
        f.originalName.toLowerCase() === "guid"
    ),
    fields.find((f) => f.inferredKind === "guid" && !f.nullable),
  ];

  const chosen = candidates.find((c) => c !== undefined);
  if (chosen) {
    chosen.isPrimaryKey = true;
    chosen.nullable = false;
    chosen.csharpType = chosen.csharpBaseType;
    chosen.tsType = chosen.tsBaseType;
    chosen.zodExpr = chosen.zodExpr.replace(/\.nullable\(\)\.optional\(\)$/, "");
  }
}

function parseJsonInput(
  rawSource: string,
  explicitEntityName: string | undefined,
  maxStringLengthDefault: number
): { rootEntity: EntityModel; childEntities: EntityModel[] } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawSource);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid JSON inputSource: ${message}`);
  }

  let objects: Record<string, unknown>[];
  if (isPlainObject(parsed)) {
    objects = [parsed];
  } else if (Array.isArray(parsed)) {
    const validObjects = parsed.filter((item): item is Record<string, unknown> =>
      isPlainObject(item)
    );
    if (parsed.length > 0 && validObjects.length === 0) {
      throw new Error(
        "JSON array inputSource must contain objects to infer an entity schema."
      );
    }
    objects = validObjects;
  } else {
    throw new Error(
      "JSON inputSource must be an object or an array of objects."
    );
  }

  const entityName = explicitEntityName?.trim()
    ? toPascalCase(explicitEntityName, "GeneratedEntity")
    : "GeneratedEntity";

  const registry = new EntityRegistry(entityName);
  const rootEntity = buildEntityFromJsonObjects(
    entityName,
    objects,
    maxStringLengthDefault,
    registry,
    true
  );

  return {
    rootEntity,
    childEntities: registry.childEntities,
  };
}

function unquoteSqlIdentifier(raw: string): string {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith("[") && trimmed.endsWith("]")) ||
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("`") && trimmed.endsWith("`"))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function splitQualifiedTableName(rawHeader: string): {
  schemaName?: string;
  tableName: string;
} {
  const parts: string[] = [];
  let current = "";
  let quoteChar: string | null = null;

  for (let i = 0; i < rawHeader.length; i++) {
    const ch = rawHeader[i];
    if (quoteChar) {
      current += ch;
      if (
        (quoteChar === "[" && ch === "]") ||
        (quoteChar !== "[" && ch === quoteChar)
      ) {
        quoteChar = null;
      }
      continue;
    }

    if (ch === "[" || ch === '"' || ch === "`") {
      quoteChar = ch;
      current += ch;
      continue;
    }

    if (ch === ".") {
      parts.push(unquoteSqlIdentifier(current));
      current = "";
      continue;
    }

    current += ch;
  }

  if (current.trim()) {
    parts.push(unquoteSqlIdentifier(current));
  }

  if (parts.length >= 2) {
    return {
      schemaName: parts[parts.length - 2],
      tableName: parts[parts.length - 1],
    };
  }
  return { tableName: parts[0] ?? "generated_entity" };
}

function findMatchingParenIndex(sql: string, openIndex: number): number {
  let depth = 0;
  let inSingleQuote = false;
  let inDoubleQuote = false;
  let inBracket = false;

  for (let i = openIndex; i < sql.length; i++) {
    const ch = sql[i];
    if (!inDoubleQuote && !inBracket && ch === "'") {
      if (inSingleQuote && sql[i + 1] === "'") {
        i++;
        continue;
      }
      inSingleQuote = !inSingleQuote;
      continue;
    }
    if (inSingleQuote) continue;

    if (!inBracket && ch === '"') {
      inDoubleQuote = !inDoubleQuote;
      continue;
    }
    if (inDoubleQuote) continue;

    if (ch === "[") {
      inBracket = true;
      continue;
    }
    if (ch === "]" && inBracket) {
      inBracket = false;
      continue;
    }
    if (inBracket) continue;

    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function splitTopLevelSqlItems(body: string): string[] {
  const items: string[] = [];
  let current = "";
  let depth = 0;
  let inSingleQuote = false;
  let inDoubleQuote = false;
  let inBracket = false;

  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (!inDoubleQuote && !inBracket && ch === "'") {
      current += ch;
      if (inSingleQuote && body[i + 1] === "'") {
        current += body[i + 1];
        i++;
        continue;
      }
      inSingleQuote = !inSingleQuote;
      continue;
    }
    if (inSingleQuote) {
      current += ch;
      continue;
    }

    if (!inBracket && ch === '"') {
      inDoubleQuote = !inDoubleQuote;
      current += ch;
      continue;
    }
    if (inDoubleQuote) {
      current += ch;
      continue;
    }

    if (ch === "[") {
      inBracket = true;
      current += ch;
      continue;
    }
    if (ch === "]" && inBracket) {
      inBracket = false;
      current += ch;
      continue;
    }
    if (inBracket) {
      current += ch;
      continue;
    }

    if (ch === "(") depth++;
    else if (ch === ")" && depth > 0) depth--;

    if (ch === "," && depth === 0) {
      if (current.trim()) items.push(current.trim());
      current = "";
      continue;
    }

    current += ch;
  }

  if (current.trim()) {
    items.push(current.trim());
  }
  return items;
}

function isTableConstraintItem(item: string): boolean {
  return /^(?:CONSTRAINT\b|PRIMARY\s+KEY\b|FOREIGN\s+KEY\b|UNIQUE\b|CHECK\b|INDEX\b|KEY\b|EXCLUDE\b|PERIOD\s+FOR\b)/i.test(
    item.trim()
  );
}

function extractPrimaryKeyColumnsFromConstraint(item: string): string[] {
  const match = item.match(/\bPRIMARY\s+KEY(?:\s+(?:CLUSTERED|NONCLUSTERED))?\s*\(([^)]+)\)/i);
  if (!match) return [];
  return match[1]
    .split(",")
    .map((col) =>
      unquoteSqlIdentifier(
        col.trim().replace(/\s+(?:ASC|DESC)\s*$/i, "")
      ).toLowerCase()
    )
    .filter(Boolean);
}

function readLeadingSqlIdentifier(text: string): {
  identifier: string;
  rest: string;
} {
  const trimmed = text.trim();
  if (!trimmed) return { identifier: "", rest: "" };

  const first = trimmed[0];
  if (first === "[" || first === '"' || first === "`") {
    const closeChar = first === "[" ? "]" : first;
    const endIdx = trimmed.indexOf(closeChar, 1);
    if (endIdx !== -1) {
      return {
        identifier: trimmed.slice(1, endIdx).trim(),
        rest: trimmed.slice(endIdx + 1).trim(),
      };
    }
  }

  const match = trimmed.match(/^([A-Za-z_@#$][A-Za-z0-9_@#$]*)\s*([\s\S]*)$/);
  if (match) {
    return { identifier: match[1], rest: match[2].trim() };
  }
  return { identifier: "", rest: trimmed };
}

function parseSqlTypeFromRest(rest: string): {
  rawType: string;
  baseType: string;
  typeArgs: string[];
  modifiers: string;
} {
  const multiWordPrefixes = [
    /^CHARACTER\s+VARYING\b/i,
    /^DOUBLE\s+PRECISION\b/i,
    /^TIMESTAMP\s+WITH\s+TIME\s+ZONE\b/i,
    /^TIMESTAMP\s+WITHOUT\s+TIME\s+ZONE\b/i,
    /^TIME\s+WITH\s+TIME\s+ZONE\b/i,
    /^TIME\s+WITHOUT\s+TIME\s+ZONE\b/i,
    /^NATIONAL\s+CHARACTER\s+VARYING\b/i,
    /^NATIONAL\s+CHARACTER\b/i,
  ];

  let baseType = "";
  let afterBase = rest.trim();

  for (const regex of multiWordPrefixes) {
    const match = afterBase.match(regex);
    if (match) {
      baseType = match[0].replace(/\s+/g, " ").toUpperCase();
      afterBase = afterBase.slice(match[0].length).trim();
      break;
    }
  }

  if (!baseType) {
    const quotedOrBare = afterBase.match(/^(\[[^\]]+\]|"[^"]+"|[A-Za-z0-9_]+)\s*([\s\S]*)$/);
    if (quotedOrBare) {
      baseType = unquoteSqlIdentifier(quotedOrBare[1]).toUpperCase();
      afterBase = quotedOrBare[2].trim();
    }
  }

  let typeArgs: string[] = [];
  let rawType = baseType;

  if (afterBase.startsWith("(")) {
    const closeIdx = findMatchingParenIndex(afterBase, 0);
    if (closeIdx !== -1) {
      const inside = afterBase.slice(1, closeIdx).trim();
      rawType = `${baseType}(${inside})`;
      typeArgs = inside
        .split(",")
        .map((a) => a.trim())
        .filter(Boolean);
      afterBase = afterBase.slice(closeIdx + 1).trim();
    }
  }

  // Handle Postgres array suffix []
  if (afterBase.startsWith("[]")) {
    rawType += "[]";
    baseType += "[]";
    afterBase = afterBase.slice(2).trim();
  }

  return { rawType, baseType, typeArgs, modifiers: afterBase };
}

function parseSqlColumnItem(item: string): ParsedSqlColumn | null {
  const { identifier, rest } = readLeadingSqlIdentifier(item);
  if (!identifier || !rest) return null;

  const { rawType, baseType, typeArgs, modifiers } = parseSqlTypeFromRest(rest);
  if (!baseType) return null;

  const modifiersOutsideStrings = modifiers.replace(/'(?:''|[^'])*'/g, "''");
  const isPrimaryKey = /\bPRIMARY\s+KEY\b/i.test(modifiersOutsideStrings);
  const isIdentity =
    /\bIDENTITY\b/i.test(modifiersOutsideStrings) ||
    /\bGENERATED\s+(?:ALWAYS|BY\s+DEFAULT)\s+AS\s+IDENTITY\b/i.test(
      modifiersOutsideStrings
    ) ||
    baseType === "SERIAL" ||
    baseType === "BIGSERIAL" ||
    baseType === "SMALLSERIAL";

  const hasNotNull = /\bNOT\s+NULL\b/i.test(modifiersOutsideStrings);
  const hasExplicitNull =
    !hasNotNull && /(?:^|\s)NULL(?:\s|$)/i.test(modifiersOutsideStrings);
  const nullable =
    isPrimaryKey || hasNotNull || isIdentity
      ? false
      : hasExplicitNull
        ? true
        : true;

  return {
    name: identifier,
    rawType,
    baseType,
    typeArgs,
    nullable,
    isPrimaryKey,
    isIdentity,
  };
}

function mapSqlColumnToField(
  col: ParsedSqlColumn,
  enclosingEntityName: string,
  maxStringLengthDefault: number,
  usedCSharpNames: Set<string>,
  usedCamelNames: Set<string>
): InternalField {
  const base = col.baseType.toUpperCase();
  const pascalName = sanitizeCSharpPropertyName(
    col.name,
    enclosingEntityName,
    usedCSharpNames
  );
  const camelName = makeUniqueCamelName(col.name, usedCamelNames);

  let inferredKind: FieldKind = "string";
  let maxLength: number | undefined;
  let precision: number | undefined;
  let scale: number | undefined;
  let isDateOnly = false;
  let hasTimezoneOffset = false;
  let isUnboundedText = false;
  let explicitPostgresType: string | undefined;
  let explicitSqlServerType: string | undefined;

  if (base === "UNIQUEIDENTIFIER" || base === "UUID") {
    inferredKind = "guid";
  } else if (base === "DATE") {
    inferredKind = "datetime";
    isDateOnly = true;
  } else if (base === "DATETIMEOFFSET") {
    inferredKind = "datetime";
    hasTimezoneOffset = true;
  } else if (
    base === "DATETIME" ||
    base === "DATETIME2" ||
    base === "SMALLDATETIME" ||
    base === "TIMESTAMP" ||
    base === "TIMESTAMPTZ" ||
    base === "TIMESTAMP WITH TIME ZONE" ||
    base === "TIMESTAMP WITHOUT TIME ZONE"
  ) {
    inferredKind = "datetime";
  } else if (
    base === "DECIMAL" ||
    base === "NUMERIC" ||
    base === "MONEY" ||
    base === "SMALLMONEY" ||
    base === "FLOAT" ||
    base === "REAL" ||
    base === "DOUBLE" ||
    base === "DOUBLE PRECISION"
  ) {
    inferredKind = "decimal";
    if (col.typeArgs.length >= 1) {
      const p = Number(col.typeArgs[0]);
      if (Number.isFinite(p) && p > 0) precision = p;
    }
    if (col.typeArgs.length >= 2) {
      const s = Number(col.typeArgs[1]);
      if (Number.isFinite(s) && s >= 0) scale = s;
    }
    if (precision !== undefined && scale === undefined) {
      scale = 0;
    }
  } else if (base === "BIGINT" || base === "INT8" || base === "BIGSERIAL") {
    inferredKind = "long";
  } else if (
    base === "INT" ||
    base === "INTEGER" ||
    base === "INT4" ||
    base === "SMALLINT" ||
    base === "TINYINT" ||
    base === "INT2" ||
    base === "SERIAL" ||
    base === "SMALLSERIAL"
  ) {
    inferredKind = "int";
  } else if (base === "BIT" || base === "BOOLEAN" || base === "BOOL") {
    inferredKind = "boolean";
  } else if (base === "JSONB" || base === "JSON") {
    inferredKind = "object";
  } else if (base.endsWith("[]")) {
    inferredKind = "array";
  } else if (
    base === "TEXT" ||
    base === "NTEXT" ||
    base === "CITEXT" ||
    base === "XML"
  ) {
    inferredKind = "string";
    isUnboundedText = true;
  } else if (
    base === "CHAR" ||
    base === "NCHAR" ||
    base === "CHARACTER" ||
    base === "NATIONAL CHARACTER"
  ) {
    inferredKind = "string";
    const lenArg = col.typeArgs[0];
    const parsedLen = lenArg ? Number(lenArg) : 1;
    maxLength = Number.isFinite(parsedLen) && parsedLen > 0 ? parsedLen : 1;
    explicitPostgresType = `CHAR(${maxLength})`;
    explicitSqlServerType = `NCHAR(${maxLength})`;
  } else if (
    base === "VARCHAR" ||
    base === "NVARCHAR" ||
    base === "CHARACTER VARYING" ||
    base === "NATIONAL CHARACTER VARYING"
  ) {
    inferredKind = "string";
    const lenArg = col.typeArgs[0]?.toUpperCase();
    if (lenArg === "MAX") {
      isUnboundedText = true;
    } else if (lenArg && Number.isFinite(Number(lenArg)) && Number(lenArg) > 0) {
      maxLength = Number(lenArg);
    } else {
      maxLength = maxStringLengthDefault;
    }
  } else {
    inferredKind = "string";
    maxLength = maxStringLengthDefault;
  }

  return buildSqlAndCodeTypes(
    {
      originalName: col.name,
      pascalName,
      camelName,
      wireName: camelName,
      sqlColumnName: col.name,
      inferredKind,
      nullable: col.nullable,
      isPrimaryKey: col.isPrimaryKey,
      isIdentity: col.isIdentity,
      maxLength,
      precision,
      scale,
      isDateOnly,
      hasTimezoneOffset,
      isUnboundedText,
      explicitPostgresType,
      explicitSqlServerType,
    },
    maxStringLengthDefault
  );
}

function parseSqlDdlInput(
  rawSource: string,
  explicitEntityName: string | undefined,
  maxStringLengthDefault: number
): { rootEntity: EntityModel; detectedDdlDialect: ConcreteDialect } {
  const cleanedSql = stripSqlComments(rawSource);
  const createRegex =
    /\bCREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+(?:\s*\.\s*[^\s(]+)*)\s*\(/gi;

  const match = createRegex.exec(cleanedSql);
  if (!match) {
    throw new Error("Could not find a valid CREATE TABLE statement in SQL DDL.");
  }

  const rawTableHeader = match[1].replace(/\s+/g, "");
  const { schemaName, tableName } = splitQualifiedTableName(rawTableHeader);

  const openParenIdx = match.index + match[0].length - 1;
  const closeParenIdx = findMatchingParenIndex(cleanedSql, openParenIdx);
  if (closeParenIdx === -1) {
    throw new Error("Unbalanced parentheses in SQL CREATE TABLE statement.");
  }

  const tableBody = cleanedSql.slice(openParenIdx + 1, closeParenIdx);
  const items = splitTopLevelSqlItems(tableBody);

  const pkCols = new Set<string>();
  const parsedCols: ParsedSqlColumn[] = [];

  for (const item of items) {
    if (isTableConstraintItem(item)) {
      for (const pk of extractPrimaryKeyColumnsFromConstraint(item)) {
        pkCols.add(pk);
      }
      continue;
    }
    const parsed = parseSqlColumnItem(item);
    if (parsed) {
      parsedCols.push(parsed);
    }
  }

  // Also inspect trailing ALTER TABLE ... ADD CONSTRAINT ... PRIMARY KEY (...)
  const trailingSql = cleanedSql.slice(closeParenIdx + 1);
  const alterPkRegex =
    /\bALTER\s+TABLE\b[\s\S]*?\bADD\b[\s\S]*?\bPRIMARY\s+KEY(?:\s+(?:CLUSTERED|NONCLUSTERED))?\s*\(([^)]+)\)/gi;
  let alterMatch: RegExpExecArray | null;
  while ((alterMatch = alterPkRegex.exec(trailingSql)) !== null) {
    for (const col of alterMatch[1].split(",")) {
      const cleanCol = unquoteSqlIdentifier(
        col.trim().replace(/\s+(?:ASC|DESC)\s*$/i, "")
      ).toLowerCase();
      if (cleanCol) pkCols.add(cleanCol);
    }
  }

  for (const col of parsedCols) {
    if (pkCols.has(col.name.toLowerCase())) {
      col.isPrimaryKey = true;
      col.nullable = false;
    }
  }

  const inferredEntityName = explicitEntityName?.trim()
    ? toPascalCase(explicitEntityName, "GeneratedEntity")
    : toPascalCase(singularizeIdentifier(tableName), "GeneratedEntity");

  const usedCSharpNames = new Set<string>();
  const usedCamelNames = new Set<string>();
  const fields = parsedCols.map((col) =>
    mapSqlColumnToField(
      col,
      inferredEntityName,
      maxStringLengthDefault,
      usedCSharpNames,
      usedCamelNames
    )
  );

  assignDefaultPrimaryKey(fields, inferredEntityName);

  const isSqlServerHint =
    /\[[^\]]+\]/.test(rawSource) ||
    /\b(NVARCHAR|UNIQUEIDENTIFIER|DATETIME2|DATETIMEOFFSET|BIT|IDENTITY|GO)\b/i.test(
      cleanedSql
    );

  return {
    rootEntity: {
      entityName: inferredEntityName,
      tableName,
      schemaName,
      fields,
    },
    detectedDdlDialect: isSqlServerHint ? "sqlserver" : "postgres",
  };
}

function renderSingleCSharpRecord(entity: EntityModel): string {
  if (entity.fields.length === 0) {
    return `public sealed record ${entity.entityName};`;
  }

  const lines: string[] = [`public sealed record ${entity.entityName}`, "{"];

  entity.fields.forEach((field, index) => {
    const requiredPrefix = field.nullable ? "" : "required ";
    lines.push(`    [JsonPropertyName(${JSON.stringify(field.wireName)})]`);
    lines.push(
      `    public ${requiredPrefix}${field.csharpType} ${field.pascalName} { get; init; }`
    );
    if (index < entity.fields.length - 1) {
      lines.push("");
    }
  });

  lines.push("}");
  return lines.join("\n");
}

function generateCSharpRecords(
  rootEntity: EntityModel,
  childEntities: EntityModel[],
  csharpNamespace: string
): string {
  const lines: string[] = [
    "#nullable enable",
    "using System;",
    "using System.Collections.Generic;",
    "using System.Text.Json.Serialization;",
    "",
    `namespace ${csharpNamespace}.Domain;`,
    "",
    renderSingleCSharpRecord(rootEntity),
  ];

  for (const child of childEntities) {
    lines.push("");
    lines.push(renderSingleCSharpRecord(child));
  }

  return lines.join("\n");
}

function getCSharpDbType(field: InternalField): string {
  switch (field.inferredKind) {
    case "guid":
      return "DbType.Guid";
    case "datetime":
      if (field.isDateOnly) return "DbType.Date";
      if (field.hasTimezoneOffset) return "DbType.DateTimeOffset";
      return "DbType.DateTime2";
    case "decimal":
      return "DbType.Decimal";
    case "int":
      return "DbType.Int32";
    case "long":
      return "DbType.Int64";
    case "boolean":
      return "DbType.Boolean";
    case "string":
    case "object":
    case "array":
      return "DbType.String";
  }
}

function getPrimaryKeyField(entity: EntityModel): InternalField | null {
  return (
    entity.fields.find((f) => f.isPrimaryKey) ??
    entity.fields.find((f) => f.inferredKind !== "object" && f.inferredKind !== "array") ??
    null
  );
}

function formatSqlIdentifier(name: string, dialect: ConcreteDialect): string {
  return dialect === "sqlserver" ? `[${name}]` : `"${name}"`;
}

function formatTableTarget(entity: EntityModel, dialect: ConcreteDialect): string {
  if (dialect === "sqlserver") {
    const schema = entity.schemaName || "dbo";
    return `[${schema}].[${entity.tableName}]`;
  }
  if (entity.schemaName && entity.schemaName.toLowerCase() !== "dbo") {
    return `"${entity.schemaName}"."${entity.tableName}"`;
  }
  return `"${entity.tableName}"`;
}

function buildDapperParamValueExpr(field: InternalField, entityVar = "entity"): string {
  if (field.inferredKind === "object" || field.inferredKind === "array") {
    return field.nullable
      ? `${entityVar}.${field.pascalName} is null ? null : JsonSerializer.Serialize(${entityVar}.${field.pascalName}, JsonOptions)`
      : `JsonSerializer.Serialize(${entityVar}.${field.pascalName}, JsonOptions)`;
  }
  return `${entityVar}.${field.pascalName}`;
}

function buildDapperSqlValueExpr(
  field: InternalField,
  paramName: string,
  dialect: ConcreteDialect
): string {
  if (
    dialect === "postgres" &&
    (field.inferredKind === "object" || field.inferredKind === "array")
  ) {
    return `CAST(${paramName} AS jsonb)`;
  }
  return paramName;
}

function generateDapperRepository(
  rootEntity: EntityModel,
  csharpNamespace: string,
  dialect: ConcreteDialect
): string {
  const entityName = rootEntity.entityName;
  const repoInterface = `I${entityName}Repository`;
  const repoClass = `${entityName}Repository`;
  const tableTarget = formatTableTarget(rootEntity, dialect);
  const pkField = getPrimaryKeyField(rootEntity);
  const pkParamType = pkField ? pkField.csharpBaseType : "Guid";
  const pkColSql = pkField
    ? formatSqlIdentifier(pkField.sqlColumnName, dialect)
    : formatSqlIdentifier("id", dialect);
  const pkDbType = pkField ? getCSharpDbType(pkField) : "DbType.Guid";
  const pkSizeArg =
    pkField?.inferredKind === "string" && pkField.maxLength
      ? `, size: ${pkField.maxLength}`
      : "";

  const fields = rootEntity.fields;
  const hasJsonColumns = fields.some(
    (f) => f.inferredKind === "object" || f.inferredKind === "array"
  );

  const selectColumns =
    fields.length > 0
      ? fields
          .map((f) => {
            const colId = formatSqlIdentifier(f.sqlColumnName, dialect);
            if (f.inferredKind === "object" || f.inferredKind === "array") {
              const jsonAlias = `${f.pascalName}Json`;
              return dialect === "postgres"
                ? `${colId}::text AS ${jsonAlias}`
                : `${colId} AS ${jsonAlias}`;
            }
            return `${colId} AS ${f.pascalName}`;
          })
          .join(", ")
      : `${pkColSql} AS Id`;

  const insertableFields = fields.filter((f) => !f.isIdentity);
  const effectiveInsertFields =
    insertableFields.length > 0 ? insertableFields : fields;
  const updatableFields = fields.filter(
    (f) => !f.isPrimaryKey && !f.isIdentity
  );

  const insertColsSql = effectiveInsertFields
    .map((f) => formatSqlIdentifier(f.sqlColumnName, dialect))
    .join(", ");
  const insertValsSql = effectiveInsertFields
    .map((f) => buildDapperSqlValueExpr(f, `@${f.pascalName}`, dialect))
    .join(", ");

  const updateSetSql =
    updatableFields.length > 0
      ? updatableFields
          .map((f) => {
            const colId = formatSqlIdentifier(f.sqlColumnName, dialect);
            const valExpr = buildDapperSqlValueExpr(
              f,
              `@${f.pascalName}`,
              dialect
            );
            return `${colId} = ${valExpr}`;
          })
          .join(", ")
      : `${pkColSql} = ${pkColSql}`;

  const paginationClause =
    dialect === "postgres"
      ? `ORDER BY ${pkColSql} ASC LIMIT @PageSize OFFSET @Offset`
      : `ORDER BY ${pkColSql} ASC OFFSET @Offset ROWS FETCH NEXT @PageSize ROWS ONLY`;

  let upsertSqlLines: string[];
  if (dialect === "postgres") {
    const conflictTarget = pkField
      ? formatSqlIdentifier(pkField.sqlColumnName, dialect)
      : formatSqlIdentifier("id", dialect);
    const conflictAction =
      updatableFields.length > 0
        ? `DO UPDATE SET ${updatableFields
            .map((f) => {
              const colId = formatSqlIdentifier(f.sqlColumnName, dialect);
              return `${colId} = EXCLUDED.${colId}`;
            })
            .join(", ")}`
        : "DO NOTHING";

    upsertSqlLines = [
      `    private const string UpsertSql = """`,
      `        INSERT INTO ${tableTarget} (${insertColsSql})`,
      `        VALUES (${insertValsSql})`,
      `        ON CONFLICT (${conflictTarget}) ${conflictAction};`,
      `        """;`,
    ];
  } else {
    const pkSourceExpr = pkField
      ? `@${pkField.pascalName} AS ${pkColSql}`
      : `@Id AS ${pkColSql}`;
    const mergeUsingCols =
      fields.length > 0
        ? fields
            .map(
              (f) =>
                `@${f.pascalName} AS ${formatSqlIdentifier(f.sqlColumnName, dialect)}`
            )
            .join(", ")
        : pkSourceExpr;
    const mergeMatchSet =
      updatableFields.length > 0
        ? `WHEN MATCHED THEN UPDATE SET ${updatableFields
            .map((f) => {
              const colId = formatSqlIdentifier(f.sqlColumnName, dialect);
              return `target.${colId} = source.${colId}`;
            })
            .join(", ")}`
        : "";
    const mergeInsertVals = effectiveInsertFields
      .map((f) => `source.${formatSqlIdentifier(f.sqlColumnName, dialect)}`)
      .join(", ");

    upsertSqlLines = [
      `    private const string UpsertSql = """`,
      `        MERGE INTO ${tableTarget} AS target`,
      `        USING (SELECT ${mergeUsingCols}) AS source`,
      `        ON target.${pkColSql} = source.${pkColSql}`,
      ...(mergeMatchSet ? [`        ${mergeMatchSet}`] : []),
      `        WHEN NOT MATCHED THEN INSERT (${insertColsSql}) VALUES (${mergeInsertVals});`,
      `        """;`,
    ];
  }

  const lines: string[] = [
    "#nullable enable",
    "using System;",
    "using System.Collections.Generic;",
    "using System.Data;",
    "using System.Linq;",
    ...(hasJsonColumns ? ["using System.Text.Json;"] : []),
    "using System.Threading;",
    "using System.Threading.Tasks;",
    "using Dapper;",
    `using ${csharpNamespace}.Domain;`,
    "",
    `namespace ${csharpNamespace}.Data;`,
    "",
    `public interface ${repoInterface}`,
    "{",
    `    Task<${entityName}?> GetByIdAsync(${pkParamType} id, CancellationToken cancellationToken = default);`,
    `    Task<IReadOnlyList<${entityName}>> ListPagedAsync(int page = 1, int pageSize = 50, CancellationToken cancellationToken = default);`,
    `    Task<int> InsertAsync(${entityName} entity, CancellationToken cancellationToken = default);`,
    `    Task<int> UpdateAsync(${entityName} entity, CancellationToken cancellationToken = default);`,
    `    Task<int> UpsertAsync(${entityName} entity, CancellationToken cancellationToken = default);`,
    "}",
    "",
    `public sealed class ${repoClass} : ${repoInterface}`,
    "{",
    "    private readonly IDbConnection _connection;",
    ...(hasJsonColumns
      ? [
          "    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);",
        ]
      : []),
    "",
    `    private const string GetByIdSql = """`,
    `        SELECT ${selectColumns}`,
    `        FROM ${tableTarget}`,
    `        WHERE ${pkColSql} = @Id;`,
    `        """;`,
    "",
    `    private const string ListPagedSql = """`,
    `        SELECT ${selectColumns}`,
    `        FROM ${tableTarget}`,
    `        ${paginationClause};`,
    `        """;`,
    "",
  ];

  if (effectiveInsertFields.length > 0) {
    lines.push(
      `    private const string InsertSql = """`,
      `        INSERT INTO ${tableTarget} (${insertColsSql})`,
      `        VALUES (${insertValsSql});`,
      `        """;`,
      ""
    );
  }

  lines.push(
    `    private const string UpdateSql = """`,
    `        UPDATE ${tableTarget}`,
    `        SET ${updateSetSql}`,
    `        WHERE ${pkColSql} = ${pkField ? `@${pkField.pascalName}` : "@Id"};`,
    `        """;`,
    "",
    ...upsertSqlLines,
    "",
    `    public ${repoClass}(IDbConnection connection)`,
    "    {",
    "        _connection = connection ?? throw new ArgumentNullException(nameof(connection));",
    "    }",
    "",
    `    public async Task<${entityName}?> GetByIdAsync(${pkParamType} id, CancellationToken cancellationToken = default)`,
    "    {",
    "        var parameters = new DynamicParameters();",
    `        parameters.Add("@Id", id, ${pkDbType}${pkSizeArg});`,
    "        var command = new CommandDefinition(GetByIdSql, parameters, cancellationToken: cancellationToken);",
    ...(hasJsonColumns
      ? [
          `        var row = await _connection.QueryFirstOrDefaultAsync<DbRow>(command).ConfigureAwait(false);`,
          `        return row is null ? null : MapRow(row);`,
        ]
      : [
          `        return await _connection.QueryFirstOrDefaultAsync<${entityName}>(command).ConfigureAwait(false);`,
        ]),
    "    }",
    "",
    `    public async Task<IReadOnlyList<${entityName}>> ListPagedAsync(int page = 1, int pageSize = 50, CancellationToken cancellationToken = default)`,
    "    {",
    "        var safePage = Math.Max(1, page);",
    "        var safePageSize = Math.Clamp(pageSize, 1, 200);",
    "        var offset = (safePage - 1) * safePageSize;",
    "        var parameters = new DynamicParameters();",
    '        parameters.Add("@Offset", offset, DbType.Int32);',
    '        parameters.Add("@PageSize", safePageSize, DbType.Int32);',
    "        var command = new CommandDefinition(ListPagedSql, parameters, cancellationToken: cancellationToken);",
    ...(hasJsonColumns
      ? [
          "        var rows = await _connection.QueryAsync<DbRow>(command).ConfigureAwait(false);",
          "        return rows.Select(MapRow).ToList();",
        ]
      : [
          `        var rows = await _connection.QueryAsync<${entityName}>(command).ConfigureAwait(false);`,
          "        return rows.AsList();",
        ]),
    "    }",
    "",
    `    public async Task<int> InsertAsync(${entityName} entity, CancellationToken cancellationToken = default)`,
    "    {",
    "        ArgumentNullException.ThrowIfNull(entity);",
    ...(effectiveInsertFields.length > 0
      ? [
          `        var parameters = BuildParameters(entity, includeIdentity: ${insertableFields.length === 0 ? "true" : "false"});`,
          "        var command = new CommandDefinition(InsertSql, parameters, cancellationToken: cancellationToken);",
          "        return await _connection.ExecuteAsync(command).ConfigureAwait(false);",
        ]
      : [
          "        await Task.CompletedTask.ConfigureAwait(false);",
          "        return 0;",
        ]),
    "    }",
    "",
    `    public async Task<int> UpdateAsync(${entityName} entity, CancellationToken cancellationToken = default)`,
    "    {",
    "        ArgumentNullException.ThrowIfNull(entity);",
    "        var parameters = BuildParameters(entity, includeIdentity: true);",
    "        var command = new CommandDefinition(UpdateSql, parameters, cancellationToken: cancellationToken);",
    "        return await _connection.ExecuteAsync(command).ConfigureAwait(false);",
    "    }",
    "",
    `    public async Task<int> UpsertAsync(${entityName} entity, CancellationToken cancellationToken = default)`,
    "    {",
    "        ArgumentNullException.ThrowIfNull(entity);",
    "        var parameters = BuildParameters(entity, includeIdentity: true);",
    "        var command = new CommandDefinition(UpsertSql, parameters, cancellationToken: cancellationToken);",
    "        return await _connection.ExecuteAsync(command).ConfigureAwait(false);",
    "    }",
    "",
    `    private static DynamicParameters BuildParameters(${entityName} entity, bool includeIdentity)`,
    "    {",
    "        var parameters = new DynamicParameters();"
  );

  for (const field of fields) {
    const dbType = getCSharpDbType(field);
    const valExpr = buildDapperParamValueExpr(field, "entity");
    const sizeArg =
      field.inferredKind === "string" && field.maxLength
        ? `, size: ${field.maxLength}`
        : "";

    if (field.isIdentity) {
      lines.push("        if (includeIdentity)");
      lines.push("        {");
      lines.push(
        `            parameters.Add("@${field.pascalName}", ${valExpr}, ${dbType}${sizeArg});`
      );
      lines.push("        }");
    } else {
      lines.push(
        `        parameters.Add("@${field.pascalName}", ${valExpr}, ${dbType}${sizeArg});`
      );
    }
  }

  lines.push("        return parameters;", "    }");

  if (hasJsonColumns) {
    lines.push("", "    private sealed class DbRow", "    {");
    for (const field of fields) {
      if (field.inferredKind === "object" || field.inferredKind === "array") {
        lines.push(`        public string? ${field.pascalName}Json { get; init; }`);
      } else {
        const defaultSuffix = field.nullable
          ? ""
          : field.inferredKind === "string"
            ? " = string.Empty;"
            : "";
        lines.push(
          `        public ${field.csharpType} ${field.pascalName} { get; init; }${defaultSuffix}`
        );
      }
    }
    lines.push("    }", "", `    private static ${entityName} MapRow(DbRow row)`, "    {");
    lines.push(`        return new ${entityName}`, "        {");
    for (const field of fields) {
      if (field.inferredKind === "object" || field.inferredKind === "array") {
        if (field.nullable) {
          lines.push(
            `            ${field.pascalName} = string.IsNullOrWhiteSpace(row.${field.pascalName}Json) ? null : JsonSerializer.Deserialize<${field.csharpBaseType}>(row.${field.pascalName}Json, JsonOptions),`
          );
        } else if (field.inferredKind === "object" && field.childEntityName) {
          lines.push(
            `            ${field.pascalName} = string.IsNullOrWhiteSpace(row.${field.pascalName}Json) ? throw new InvalidOperationException("Column '${field.sqlColumnName}' cannot be null.") : JsonSerializer.Deserialize<${field.csharpBaseType}>(row.${field.pascalName}Json, JsonOptions) ?? throw new InvalidOperationException("Failed to deserialize column '${field.sqlColumnName}'."),`
          );
        } else {
          lines.push(
            `            ${field.pascalName} = string.IsNullOrWhiteSpace(row.${field.pascalName}Json) ? new ${field.csharpBaseType}() : JsonSerializer.Deserialize<${field.csharpBaseType}>(row.${field.pascalName}Json, JsonOptions) ?? new ${field.csharpBaseType}(),`
          );
        }
      } else {
        lines.push(`            ${field.pascalName} = row.${field.pascalName},`);
      }
    }
    lines.push("        };", "    }");
  }

  lines.push("}");
  return lines.join("\n");
}

function getFieldSanitizeExpression(
  field: InternalField,
  inputVar: string,
  maxStringLengthDefault: number,
  childEntityNames: Set<string>,
  constPrefix: string
): string | null {
  const accessor = `${inputVar}.${field.pascalName}`;

  if (field.inferredKind === "string") {
    if (field.isUnboundedText) {
      return field.nullable
        ? `SanitizeNullableText(${accessor}, int.MaxValue, stripDiacritics)`
        : `SanitizeText(${accessor}, int.MaxValue, stripDiacritics)`;
    }
    const limitExpr = `${constPrefix}${field.pascalName}MaxLength`;
    return field.nullable
      ? `SanitizeNullableText(${accessor}, ${limitExpr}, stripDiacritics)`
      : `SanitizeText(${accessor}, ${limitExpr}, stripDiacritics)`;
  }

  if (
    field.inferredKind === "object" &&
    field.childEntityName &&
    childEntityNames.has(field.childEntityName)
  ) {
    return field.nullable
      ? `${accessor} is null ? null : Sanitize${field.childEntityName}(${accessor}, stripDiacritics)`
      : `Sanitize${field.childEntityName}(${accessor}, stripDiacritics)`;
  }

  if (field.inferredKind === "array" && field.elementTypeInfo) {
    const elem = field.elementTypeInfo;
    if (elem.childEntityName && childEntityNames.has(elem.childEntityName)) {
      const mapBody = elem.nullable
        ? `item is null ? null : Sanitize${elem.childEntityName}(item, stripDiacritics)`
        : `Sanitize${elem.childEntityName}(item, stripDiacritics)`;
      return field.nullable
        ? `${accessor}?.Select(item => ${mapBody}).ToList()`
        : `${accessor}.Select(item => ${mapBody}).ToList()`;
    }
    if (elem.kind === "string") {
      const limit = elem.maxLength ?? maxStringLengthDefault;
      const mapBody = elem.nullable
        ? `SanitizeNullableText(item, ${limit}, stripDiacritics)`
        : `SanitizeText(item, ${limit}, stripDiacritics)`;
      return field.nullable
        ? `${accessor}?.Select(item => ${mapBody}).ToList()`
        : `${accessor}.Select(item => ${mapBody}).ToList()`;
    }
  }

  return null;
}

function appendValidationChecks(
  entity: EntityModel,
  entityVar: string,
  hasRuntimePrefix: boolean,
  constPrefix: string,
  maxStringLengthDefault: number,
  childEntityNames: Set<string>,
  lines: string[]
): void {
  const formatMsg = (msgBody: string, interpolated = false): string => {
    if (hasRuntimePrefix) {
      return `$"{{prefix}}.${msgBody}"`.replace("{{prefix}}", "{prefix}");
    }
    return interpolated ? `$"${msgBody}"` : `"${msgBody}"`;
  };

  const formatChildPrefix = (fieldName: string): string =>
    hasRuntimePrefix ? `$"{prefix}.${fieldName}"` : `"${fieldName}"`;

  const formatArrayChildPrefix = (fieldName: string): string =>
    hasRuntimePrefix ? `$"{prefix}.${fieldName}[{i}]"` : `$"${fieldName}[{i}]"`;

  for (const field of entity.fields) {
    const label = field.originalName;
    const accessor = `${entityVar}.${field.pascalName}`;

    if (field.inferredKind === "string") {
      if (!field.nullable) {
        lines.push(`        if (string.IsNullOrWhiteSpace(${accessor}))`);
        lines.push(
          `            errors.Add(${formatMsg(`${label} is required and cannot be empty.`)});`
        );
      }
      if (!field.isUnboundedText) {
        const limitExpr = `${constPrefix}${field.pascalName}MaxLength`;
        lines.push(
          `        if (${accessor} is not null && ${accessor}.Length > ${limitExpr})`
        );
        lines.push(
          `            errors.Add(${formatMsg(`${label} exceeds maximum length of {${limitExpr}} characters.`, true)});`
        );
      }
    } else if (field.inferredKind === "guid" && !field.nullable && field.isPrimaryKey) {
      lines.push(`        if (${accessor} == Guid.Empty)`);
      lines.push(
        `            errors.Add(${formatMsg(`${label} cannot be Guid.Empty.`)});`
      );
    } else if (
      field.inferredKind === "object" &&
      field.childEntityName &&
      childEntityNames.has(field.childEntityName)
    ) {
      if (field.nullable) {
        lines.push(`        if (${accessor} is not null)`);
        lines.push(
          `            Validate${field.childEntityName}(${accessor}, errors, ${formatChildPrefix(label)});`
        );
      } else {
        lines.push(`        if (${accessor} is null)`);
        lines.push(`            errors.Add(${formatMsg(`${label} is required.`)});`);
        lines.push(`        else`);
        lines.push(
          `            Validate${field.childEntityName}(${accessor}, errors, ${formatChildPrefix(label)});`
        );
      }
    } else if (field.inferredKind === "array" && field.elementTypeInfo) {
      const elem = field.elementTypeInfo;
      if (elem.childEntityName && childEntityNames.has(elem.childEntityName)) {
        if (field.nullable) {
          lines.push(`        if (${accessor} is not null)`);
        } else {
          lines.push(`        if (${accessor} is null)`);
          lines.push(`            errors.Add(${formatMsg(`${label} is required.`)});`);
          lines.push(`        else`);
        }
        lines.push("        {");
        lines.push(`            for (var i = 0; i < ${accessor}.Count; i++)`);
        lines.push("            {");
        lines.push(`                var item = ${accessor}[i];`);
        lines.push("                if (item is not null)");
        lines.push(
          `                    Validate${elem.childEntityName}(item, errors, ${formatArrayChildPrefix(label)});`
        );
        lines.push("            }");
        lines.push("        }");
      } else if (elem.kind === "string") {
        const limit = elem.maxLength ?? maxStringLengthDefault;
        if (field.nullable) {
          lines.push(`        if (${accessor} is not null)`);
        } else {
          lines.push(`        if (${accessor} is null)`);
          lines.push(`            errors.Add(${formatMsg(`${label} is required.`)});`);
          lines.push(`        else`);
        }
        lines.push("        {");
        lines.push(`            for (var i = 0; i < ${accessor}.Count; i++)`);
        lines.push("            {");
        lines.push(`                var item = ${accessor}[i];`);
        lines.push(`                if (item is not null && item.Length > ${limit})`);
        lines.push(
          `                    errors.Add(${formatMsg(`${label}[{i}] exceeds maximum length of ${limit} characters.`, true)});`
        );
        lines.push("            }");
        lines.push("        }");
      }
    }
  }
}

function generateErpSanitizer(
  rootEntity: EntityModel,
  childEntities: EntityModel[],
  csharpNamespace: string,
  maxStringLengthDefault: number
): string {
  const entityName = rootEntity.entityName;
  const sanitizerClass = `${entityName}ErpSanitizer`;
  const allEntities = [rootEntity, ...childEntities];
  const childEntityNames = new Set(childEntities.map((c) => c.entityName));

  const maxLengthConstants: string[] = [];
  const seenConstants = new Set<string>();
  for (const entity of allEntities) {
    const prefix = entity === rootEntity ? "" : `${entity.entityName}_`;
    for (const field of entity.fields) {
      if (field.inferredKind === "string" && !field.isUnboundedText) {
        const constName = `${prefix}${field.pascalName}MaxLength`;
        if (!seenConstants.has(constName)) {
          seenConstants.add(constName);
          maxLengthConstants.push(
            `    public const int ${constName} = ${field.maxLength ?? maxStringLengthDefault};`
          );
        }
      }
    }
  }

  const lines: string[] = [
    "#nullable enable",
    "using System;",
    "using System.Collections.Generic;",
    "using System.Globalization;",
    "using System.Linq;",
    "using System.Text;",
    "using System.Text.RegularExpressions;",
    `using ${csharpNamespace}.Domain;`,
    "",
    `namespace ${csharpNamespace}.Sanitization;`,
    "",
    `public static class ${sanitizerClass}`,
    "{",
    `    public const int DefaultMaxStringLength = ${maxStringLengthDefault};`,
    ...maxLengthConstants,
    "",
    '    private static readonly Regex ControlCharsRegex = new(@"[\\x00-\\x08\\x0B\\x0C\\x0E-\\x1F\\x7F\\u200B-\\u200D\\uFEFF\\uFFFD]+", RegexOptions.Compiled);',
    '    private static readonly Regex WhitespaceRegex = new(@"\\s+", RegexOptions.Compiled);',
    "",
    `    public static ${entityName} Sanitize(${entityName} input, bool stripDiacritics = false)`,
    "    {",
    "        ArgumentNullException.ThrowIfNull(input);",
  ];

  const rootAssignments: string[] = [];
  for (const field of rootEntity.fields) {
    const expr = getFieldSanitizeExpression(
      field,
      "input",
      maxStringLengthDefault,
      childEntityNames,
      ""
    );
    if (expr) {
      rootAssignments.push(`            ${field.pascalName} = ${expr}`);
    }
  }

  if (rootAssignments.length > 0) {
    lines.push("        return input with", "        {");
    lines.push(rootAssignments.join(",\n"));
    lines.push("        };");
  } else {
    lines.push("        return input;");
  }

  lines.push(
    "    }",
    "",
    `    public static IReadOnlyList<string> Validate(${entityName} input)`,
    "    {",
    "        ArgumentNullException.ThrowIfNull(input);",
    "        var errors = new List<string>();"
  );

  appendValidationChecks(
    rootEntity,
    "input",
    false,
    "",
    maxStringLengthDefault,
    childEntityNames,
    lines
  );

  lines.push(
    "        return errors;",
    "    }",
    "",
    `    public static (${entityName} Sanitized, IReadOnlyList<string> Errors) SanitizeAndValidate(${entityName} input, bool stripDiacritics = false)`,
    "    {",
    "        var sanitized = Sanitize(input, stripDiacritics);",
    "        var errors = Validate(sanitized);",
    "        return (sanitized, errors);",
    "    }",
    ""
  );

  for (const child of childEntities) {
    const childPrefix = `${child.entityName}_`;
    lines.push(
      `    private static ${child.entityName} Sanitize${child.entityName}(${child.entityName} input, bool stripDiacritics)`,
      "    {"
    );
    const childAssignments: string[] = [];
    for (const field of child.fields) {
      const expr = getFieldSanitizeExpression(
        field,
        "input",
        maxStringLengthDefault,
        childEntityNames,
        childPrefix
      );
      if (expr) {
        childAssignments.push(`            ${field.pascalName} = ${expr}`);
      }
    }
    if (childAssignments.length > 0) {
      lines.push("        return input with", "        {");
      lines.push(childAssignments.join(",\n"));
      lines.push("        };");
    } else {
      lines.push("        return input;");
    }
    lines.push("    }", "");

    lines.push(
      `    private static void Validate${child.entityName}(${child.entityName} input, List<string> errors, string prefix)`,
      "    {"
    );
    appendValidationChecks(
      child,
      "input",
      true,
      childPrefix,
      maxStringLengthDefault,
      childEntityNames,
      lines
    );
    lines.push("    }", "");
  }

  lines.push(
    "    public static string SanitizeText(string? value, int maxLength, bool stripDiacritics = false)",
    "    {",
    "        if (string.IsNullOrWhiteSpace(value))",
    "            return string.Empty;",
    "",
    '        var cleaned = ControlCharsRegex.Replace(value, " ");',
    "        if (stripDiacritics)",
    "            cleaned = RemoveDiacritics(cleaned);",
    "",
    '        cleaned = WhitespaceRegex.Replace(cleaned, " ").Trim();',
    "        if (maxLength > 0 && cleaned.Length > maxLength)",
    "            cleaned = SafeTruncate(cleaned, maxLength);",
    "",
    "        return cleaned;",
    "    }",
    "",
    "    public static string? SanitizeNullableText(string? value, int maxLength, bool stripDiacritics = false)",
    "    {",
    "        if (value is null)",
    "            return null;",
    "",
    "        var cleaned = SanitizeText(value, maxLength, stripDiacritics);",
    "        return cleaned.Length == 0 ? null : cleaned;",
    "    }",
    "",
    "    private static string RemoveDiacritics(string text)",
    "    {",
    "        var normalized = text.Normalize(NormalizationForm.FormD);",
    "        var sb = new StringBuilder(normalized.Length);",
    "        foreach (var ch in normalized)",
    "        {",
    "            if (CharUnicodeInfo.GetUnicodeCategory(ch) != UnicodeCategory.NonSpacingMark)",
    "                sb.Append(ch);",
    "        }",
    "        return sb.ToString().Normalize(NormalizationForm.FormC);",
    "    }",
    "",
    "    private static string SafeTruncate(string text, int maxLength)",
    "    {",
    "        if (maxLength <= 0 || text.Length == 0)",
    "            return string.Empty;",
    "        if (text.Length <= maxLength)",
    "            return text;",
    "",
    "        var cut = maxLength;",
    "        if (cut > 0 && char.IsHighSurrogate(text[cut - 1]))",
    "            cut--;",
    "",
    "        return text[..cut].TrimEnd();",
    "    }",
    "}"
  );

  return lines.join("\n");
}

function renderSingleTsAndZod(entity: EntityModel): string {
  const lines: string[] = [];

  lines.push(`export interface ${entity.entityName} {`);
  for (const field of entity.fields) {
    const key = formatTsPropertyKey(field.wireName);
    const opt = field.nullable ? "?" : "";
    lines.push(`  ${key}${opt}: ${field.tsType};`);
  }
  lines.push("}", "");

  lines.push(`export const ${entity.entityName}Schema = z.object({`);
  for (const field of entity.fields) {
    const key = formatTsPropertyKey(field.wireName);
    lines.push(`  ${key}: ${field.zodExpr},`);
  }
  lines.push("});", "");

  lines.push(
    `export type ${entity.entityName}Input = z.infer<typeof ${entity.entityName}Schema>;`
  );
  return lines.join("\n");
}

function generateTypeScriptZod(
  rootEntity: EntityModel,
  childEntities: EntityModel[]
): string {
  // childEntities are collected in post-order (deepest nested children first) so schemas are initialized before parent references.
  const orderedEntities = [...childEntities, rootEntity];
  const blocks = orderedEntities.map((entity) => renderSingleTsAndZod(entity));

  return ['import { z } from "zod";', "", blocks.join("\n\n")].join("\n");
}

function pickIndexFields(entity: EntityModel, pkColName: string): InternalField[] {
  const selected: InternalField[] = [];
  const seen = new Set<string>([pkColName.toLowerCase()]);

  const priorityKeywords = [
    "tenant_id",
    "company_id",
    "customer_id",
    "user_id",
    "order_id",
    "external_id",
    "status",
    "state",
    "code",
    "codigo",
    "sku",
    "email",
    "document",
    "cpf",
    "cnpj",
    "b1_cod",
  ];

  for (const field of entity.fields) {
    const colLower = field.sqlColumnName.toLowerCase();
    if (seen.has(colLower)) continue;
    if (
      colLower.endsWith("_id") ||
      priorityKeywords.includes(colLower) ||
      field.inferredKind === "object" ||
      field.inferredKind === "array"
    ) {
      seen.add(colLower);
      selected.push(field);
    }
  }

  for (const field of entity.fields) {
    const colLower = field.sqlColumnName.toLowerCase();
    if (seen.has(colLower)) continue;
    if (
      field.inferredKind === "datetime" &&
      (colLower.includes("created") ||
        colLower.includes("updated") ||
        colLower.includes("date") ||
        colLower.endsWith("_at"))
    ) {
      seen.add(colLower);
      selected.push(field);
    }
  }

  if (selected.length === 0) {
    const fallback = entity.fields.find(
      (f) =>
        !seen.has(f.sqlColumnName.toLowerCase()) &&
        f.inferredKind !== "boolean" &&
        !f.isUnboundedText
    );
    if (fallback) {
      selected.push(fallback);
    }
  }

  return selected.slice(0, 5);
}

function generatePostgresDdl(entity: EntityModel): string {
  const tableRef = formatTableTarget(entity, "postgres");
  const pkField = entity.fields.find((f) => f.isPrimaryKey) ?? null;
  const colNamesLower = new Set(
    entity.fields.map((f) => f.sqlColumnName.toLowerCase())
  );
  const hasCreatedAt =
    colNamesLower.has("created_at") || colNamesLower.has("createdat");
  const hasUpdatedAt =
    colNamesLower.has("updated_at") || colNamesLower.has("updatedat");

  const columnLines: string[] = [];
  let effectivePkCol = pkField?.sqlColumnName ?? "id";

  if (!pkField) {
    columnLines.push(
      `    "id" UUID NOT NULL DEFAULT gen_random_uuid()`
    );
  }

  for (const field of entity.fields) {
    const colId = formatSqlIdentifier(field.sqlColumnName, "postgres");
    let typeDecl = field.postgresType;
    if (field.isIdentity && field.inferredKind === "long") {
      typeDecl = "BIGINT GENERATED BY DEFAULT AS IDENTITY";
    } else if (field.isIdentity && field.inferredKind === "int") {
      typeDecl = "INTEGER GENERATED BY DEFAULT AS IDENTITY";
    }
    const nullConstraint = field.nullable ? "NULL" : "NOT NULL";
    let defaultClause = "";
    if (field.isPrimaryKey && field.inferredKind === "guid") {
      defaultClause = " DEFAULT gen_random_uuid()";
    } else if (
      (field.sqlColumnName.toLowerCase() === "created_at" ||
        field.sqlColumnName.toLowerCase() === "updated_at") &&
      field.inferredKind === "datetime" &&
      !field.nullable
    ) {
      defaultClause = " DEFAULT NOW()";
    }
    columnLines.push(`    ${colId} ${typeDecl} ${nullConstraint}${defaultClause}`);
  }

  if (!hasCreatedAt) {
    columnLines.push(`    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()`);
  }
  if (!hasUpdatedAt) {
    columnLines.push(`    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()`);
  }

  const pkConstraintName = `pk_${toSnakeCase(entity.tableName)}`;
  columnLines.push(
    `    CONSTRAINT "${pkConstraintName}" PRIMARY KEY (${formatSqlIdentifier(effectivePkCol, "postgres")})`
  );

  const lines: string[] = [
    "-- PostgreSQL DDL",
    `CREATE TABLE IF NOT EXISTS ${tableRef} (`,
    columnLines.join(",\n"),
    ");",
  ];

  const indexFields = pickIndexFields(entity, effectivePkCol);
  const tableSlug = toSnakeCase(entity.tableName);
  for (const idxField of indexFields) {
    const colSlug = toSnakeCase(idxField.sqlColumnName);
    const colId = formatSqlIdentifier(idxField.sqlColumnName, "postgres");
    if (idxField.inferredKind === "object" || idxField.inferredKind === "array") {
      lines.push(
        `CREATE INDEX IF NOT EXISTS "ix_${tableSlug}_${colSlug}_gin" ON ${tableRef} USING GIN (${colId});`
      );
    } else if (idxField.inferredKind === "datetime") {
      lines.push(
        `CREATE INDEX IF NOT EXISTS "ix_${tableSlug}_${colSlug}" ON ${tableRef} (${colId} DESC);`
      );
    } else {
      lines.push(
        `CREATE INDEX IF NOT EXISTS "ix_${tableSlug}_${colSlug}" ON ${tableRef} (${colId});`
      );
    }
  }

  if (!hasCreatedAt) {
    lines.push(
      `CREATE INDEX IF NOT EXISTS "ix_${tableSlug}_created_at" ON ${tableRef} ("created_at" DESC);`
    );
  }

  return lines.join("\n");
}

function generateSqlServerDdl(entity: EntityModel): string {
  const tableRef = formatTableTarget(entity, "sqlserver");
  const safeTableName = entity.tableName.replace(/[^A-Za-z0-9_]/g, "_");
  const pkField = entity.fields.find((f) => f.isPrimaryKey) ?? null;
  const colNamesLower = new Set(
    entity.fields.map((f) => f.sqlColumnName.toLowerCase())
  );
  const hasCreatedAt =
    colNamesLower.has("created_at") || colNamesLower.has("createdat");
  const hasUpdatedAt =
    colNamesLower.has("updated_at") || colNamesLower.has("updatedat");

  const columnLines: string[] = [];
  const effectivePkCol = pkField?.sqlColumnName ?? "id";

  if (!pkField) {
    columnLines.push(
      `    [id] UNIQUEIDENTIFIER NOT NULL CONSTRAINT [DF_${safeTableName}_id] DEFAULT NEWSEQUENTIALID()`
    );
  }

  for (const field of entity.fields) {
    const colId = formatSqlIdentifier(field.sqlColumnName, "sqlserver");
    const safeColName = field.sqlColumnName.replace(/[^A-Za-z0-9_]/g, "_");
    const identityClause = field.isIdentity ? " IDENTITY(1,1)" : "";
    const nullConstraint = field.nullable ? "NULL" : "NOT NULL";
    let defaultClause = "";
    if (field.isPrimaryKey && field.inferredKind === "guid") {
      defaultClause = ` CONSTRAINT [DF_${safeTableName}_${safeColName}] DEFAULT NEWSEQUENTIALID()`;
    } else if (
      (field.sqlColumnName.toLowerCase() === "created_at" ||
        field.sqlColumnName.toLowerCase() === "updated_at") &&
      field.inferredKind === "datetime" &&
      !field.nullable
    ) {
      defaultClause = ` CONSTRAINT [DF_${safeTableName}_${safeColName}] DEFAULT SYSUTCDATETIME()`;
    }
    const jsonCheck =
      field.inferredKind === "object" || field.inferredKind === "array"
        ? ` CONSTRAINT [CK_${safeTableName}_${safeColName}_json] CHECK (${colId} IS NULL OR ISJSON(${colId}) = 1)`
        : "";
    columnLines.push(
      `    ${colId} ${field.sqlServerType}${identityClause} ${nullConstraint}${defaultClause}${jsonCheck}`
    );
  }

  if (!hasCreatedAt) {
    columnLines.push(
      `    [created_at] DATETIME2(3) NOT NULL CONSTRAINT [DF_${safeTableName}_created_at] DEFAULT SYSUTCDATETIME()`
    );
  }
  if (!hasUpdatedAt) {
    columnLines.push(
      `    [updated_at] DATETIME2(3) NOT NULL CONSTRAINT [DF_${safeTableName}_updated_at] DEFAULT SYSUTCDATETIME()`
    );
  }

  columnLines.push(
    `    CONSTRAINT [PK_${safeTableName}] PRIMARY KEY CLUSTERED (${formatSqlIdentifier(effectivePkCol, "sqlserver")} ASC)`
  );

  const lines: string[] = [
    "-- SQL Server (T-SQL) DDL",
    `IF OBJECT_ID(N'${tableRef}', N'U') IS NULL`,
    "BEGIN",
    `CREATE TABLE ${tableRef} (`,
    columnLines.join(",\n"),
    ");",
    "END;",
  ];

  const indexFields = pickIndexFields(entity, effectivePkCol);
  for (const idxField of indexFields) {
    if (idxField.inferredKind === "object" || idxField.inferredKind === "array" || idxField.isUnboundedText) {
      continue;
    }
    const colId = formatSqlIdentifier(idxField.sqlColumnName, "sqlserver");
    const safeColName = idxField.sqlColumnName.replace(/[^A-Za-z0-9_]/g, "_");
    const idxName = `IX_${safeTableName}_${safeColName}`;
    const direction = idxField.inferredKind === "datetime" ? "DESC" : "ASC";
    lines.push(
      `IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'${idxName}' AND object_id = OBJECT_ID(N'${tableRef}'))`,
      `    CREATE NONCLUSTERED INDEX [${idxName}] ON ${tableRef} (${colId} ${direction});`
    );
  }

  if (!hasCreatedAt) {
    const createdIdx = `IX_${safeTableName}_created_at`;
    lines.push(
      `IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'${createdIdx}' AND object_id = OBJECT_ID(N'${tableRef}'))`,
      `    CREATE NONCLUSTERED INDEX [${createdIdx}] ON ${tableRef} ([created_at] DESC);`
    );
  }

  return lines.join("\n");
}

function generateSqlDdl(
  entity: EntityModel,
  dialect: "postgres" | "sqlserver" | "both"
): string {
  if (dialect === "postgres") {
    return generatePostgresDdl(entity);
  }
  if (dialect === "sqlserver") {
    return generateSqlServerDdl(entity);
  }
  return [
    generatePostgresDdl(entity),
    "",
    generateSqlServerDdl(entity),
  ].join("\n");
}

function toPublicField(field: InternalField): InferredField {
  const result: InferredField = {
    originalName: field.originalName,
    pascalName: field.pascalName,
    camelName: field.camelName,
    inferredKind: field.inferredKind,
    nullable: field.nullable,
    csharpType: field.csharpType,
    tsType: field.tsType,
    postgresType: field.postgresType,
    sqlServerType: field.sqlServerType,
    zodExpr: field.zodExpr,
  };
  if (field.maxLength !== undefined) {
    result.maxLength = field.maxLength;
  }
  if (field.childEntityName !== undefined) {
    result.childEntityName = field.childEntityName;
  }
  return result;
}

export function forgePolyglotArtifacts(
  input: PolyglotForgeInput
): PolyglotForgeResult {
  if (!input || typeof input.inputSource !== "string") {
    throw new Error("PolyglotForgeInput.inputSource must be a non-empty string.");
  }

  const maxStringLengthDefault =
    typeof input.maxStringLengthDefault === "number" &&
    Number.isFinite(input.maxStringLengthDefault) &&
    input.maxStringLengthDefault >= 1
      ? Math.floor(input.maxStringLengthDefault)
      : 60;

  const csharpNamespace = normalizeNamespace(input.namespace);
  const dialectOption: "postgres" | "sqlserver" | "both" =
    input.dialect ?? "both";

  const cleanSource = unwrapCodeFence(input.inputSource);
  const sourceKind = detectSourceKind(cleanSource);

  let rootEntity: EntityModel;
  let childEntities: EntityModel[] = [];
  let repoDialect: ConcreteDialect =
    dialectOption === "sqlserver" ? "sqlserver" : "postgres";

  if (sourceKind === "json") {
    const parsed = parseJsonInput(
      cleanSource,
      input.entityName,
      maxStringLengthDefault
    );
    rootEntity = parsed.rootEntity;
    childEntities = parsed.childEntities;
  } else {
    const parsed = parseSqlDdlInput(
      cleanSource,
      input.entityName,
      maxStringLengthDefault
    );
    rootEntity = parsed.rootEntity;
    if (dialectOption === "both") {
      repoDialect = parsed.detectedDdlDialect;
    }
  }

  const csharpRecords = generateCSharpRecords(
    rootEntity,
    childEntities,
    csharpNamespace
  );
  const dapperRepository = generateDapperRepository(
    rootEntity,
    csharpNamespace,
    repoDialect
  );
  const erpSanitizer = generateErpSanitizer(
    rootEntity,
    childEntities,
    csharpNamespace,
    maxStringLengthDefault
  );
  const typescriptZod = generateTypeScriptZod(rootEntity, childEntities);
  const sqlDdl = generateSqlDdl(rootEntity, dialectOption);

  return {
    sourceKind,
    entityName: rootEntity.entityName,
    tableName: rootEntity.tableName,
    maxStringLengthDefault,
    fields: rootEntity.fields.map(toPublicField),
    nestedEntitiesCount: childEntities.length,
    artifacts: {
      csharpRecords,
      dapperRepository,
      erpSanitizer,
      typescriptZod,
      sqlDdl,
    },
  };
}
