import * as fs from "node:fs";
import * as path from "node:path";

export interface StackFrame {
  raw: string;
  runtime: "dotnet" | "node" | "sql" | "unknown";
  method: string;
  filePath?: string;
  resolvedPath?: string;
  line?: number;
  column?: number;
  existsLocally: boolean;
}

export interface CodeContextWindow {
  filePath: string;
  crashLine: number;
  startLine: number;
  endLine: number;
  lines: Array<{ lineNumber: number; code: string; isCrashLine: boolean }>;
  rendered: string;
}

export interface ErrorAutopsyInput {
  stackTrace: string;
  projectRoot?: string;
  contextRadius?: number;
  allowArbitraryFileReads?: boolean;
}

export interface ErrorAutopsyResult {
  runtime: "dotnet" | "node" | "sql" | "mixed";
  exceptionType: string;
  errorMessage: string;
  sqlErrorCode?: string;
  sqlDiagnosis?: string;
  frames: StackFrame[];
  primaryFrame?: StackFrame;
  codeContext?: CodeContextWindow;
  suspiciousExpressions: string[];
  rootCause: string;
  defensiveFix: string;
  unitTestSuggestion: {
    framework: "xUnit" | "Vitest";
    code: string;
  };
}

interface SqlErrorCatalogEntry {
  code: string;
  engine: "sqlserver" | "postgres";
  title: string;
  summary: string;
  messagePatterns: RegExp[];
}

interface ParsedSqlMetadata {
  code: string;
  engine: "sqlserver" | "postgres";
  title: string;
  diagnosis: string;
  tableName?: string;
  columnName?: string;
  constraintName?: string;
  detail?: string;
}

interface ParsedExceptionHeader {
  exceptionType: string;
  errorMessage: string;
  runtimeHint: "dotnet" | "node" | "sql" | "unknown";
  isInner: boolean;
}

interface InspectedErrorProperties {
  code?: string;
  number?: string;
  detail?: string;
  table?: string;
  column?: string;
  constraint?: string;
  schema?: string;
  severity?: string;
}

const IGNORED_SEARCH_DIRS = new Set(["node_modules", "bin", "obj", ".git"]);
const MAX_WALK_FILES = 15000;
const MAX_CONTEXT_FILE_BYTES = 2 * 1024 * 1024;

function isSensitiveFilePath(targetPath: string): boolean {
  const base = path.basename(targetPath).toLowerCase();
  if (!base) return false;
  if (
    base === ".env" ||
    base.startsWith(".env.") ||
    base === ".npmrc" ||
    base === ".pypirc" ||
    base === ".netrc" ||
    base === ".htpasswd" ||
    base === "secrets.json" ||
    base === "credentials.json" ||
    base.startsWith("secrets.") && base.endsWith(".json") ||
    base.startsWith("appsettings.") && base.endsWith(".json") ||
    base.startsWith("service-account") && base.endsWith(".json") ||
    base === "id_rsa" ||
    base.startsWith("id_rsa.") ||
    base === "id_ed25519" ||
    base.startsWith("id_ed25519.") ||
    base.startsWith("id_dsa") ||
    base.startsWith("id_ecdsa")
  ) {
    return true;
  }
  const ext = path.extname(base);
  return (
    ext === ".pem" ||
    ext === ".key" ||
    ext === ".pfx" ||
    ext === ".p12" ||
    ext === ".jks" ||
    ext === ".kdbx" ||
    ext === ".ppk"
  );
}

const SQL_ERROR_CATALOG: readonly SqlErrorCatalogEntry[] = [
  // SQL Server error codes
  {
    code: "8152",
    engine: "sqlserver",
    title: "String or binary data would be truncated",
    summary:
      "Input string or binary payload exceeds the target SQL Server column length (CHAR/VARCHAR/NCHAR/NVARCHAR/VARBINARY).",
    messagePatterns: [
      /string or binary data would be truncated/i,
    ],
  },
  {
    code: "2627",
    engine: "sqlserver",
    title: "Primary key or unique constraint violation",
    summary:
      "Attempted to INSERT or UPDATE a row whose key collides with an existing PRIMARY KEY or UNIQUE constraint.",
    messagePatterns: [
      /violation of (?:primary|unique) key constraint/i,
      /cannot insert duplicate key in object/i,
    ],
  },
  {
    code: "2601",
    engine: "sqlserver",
    title: "Unique index duplicate key violation",
    summary:
      "Attempted to insert a duplicate key row into an object protected by a UNIQUE INDEX.",
    messagePatterns: [
      /cannot insert duplicate key row in object .* with unique index/i,
    ],
  },
  {
    code: "547",
    engine: "sqlserver",
    title: "Foreign key or CHECK constraint conflict",
    summary:
      "INSERT, UPDATE, or DELETE statement conflicted with a FOREIGN KEY / REFERENCE or CHECK constraint.",
    messagePatterns: [
      /conflicted with the (?:foreign key|reference|check) constraint/i,
    ],
  },
  {
    code: "515",
    engine: "sqlserver",
    title: "Cannot insert NULL into non-nullable column",
    summary:
      "A required NOT NULL column received NULL (either omitted from INSERT or mapped from an unset property).",
    messagePatterns: [
      /cannot insert the value null into column/i,
    ],
  },
  {
    code: "1205",
    engine: "sqlserver",
    title: "Transaction deadlock victim",
    summary:
      "SQL Server detected a cyclic lock dependency between concurrent sessions and terminated this transaction as the deadlock victim.",
    messagePatterns: [
      /was deadlocked on .* and has been chosen as the deadlock victim/i,
      /chosen as the deadlock victim/i,
    ],
  },
  {
    code: "208",
    engine: "sqlserver",
    title: "Invalid object name",
    summary:
      "Referenced table, view, or stored procedure does not exist in the target database/schema or lacks a schema prefix.",
    messagePatterns: [
      /invalid object name\s+'[^']+'/i,
    ],
  },
  {
    code: "-2",
    engine: "sqlserver",
    title: "Execution timeout expired",
    summary:
      "SQL Server query or connection command exceeded the client CommandTimeout before completing (often due to missing indexes, blocking locks, or parameter sniffing).",
    messagePatterns: [
      /execution timeout expired/i,
      /timeout expired\.\s*the timeout period elapsed/i,
    ],
  },
  // PostgreSQL SQLSTATE codes
  {
    code: "23505",
    engine: "postgres",
    title: "unique_violation",
    summary:
      "PostgreSQL rejected INSERT/UPDATE because a value already exists for a column or expression covered by a UNIQUE index/constraint.",
    messagePatterns: [
      /duplicate key value violates unique constraint/i,
      /\bunique_violation\b/i,
    ],
  },
  {
    code: "23503",
    engine: "postgres",
    title: "foreign_key_violation",
    summary:
      "PostgreSQL rejected INSERT/UPDATE/DELETE because the referenced parent row does not exist or child rows still reference the deleted parent.",
    messagePatterns: [
      /violates foreign key constraint/i,
      /\bforeign_key_violation\b/i,
    ],
  },
  {
    code: "23502",
    engine: "postgres",
    title: "not_null_violation",
    summary:
      "PostgreSQL rejected INSERT/UPDATE because a NULL value was supplied for a column defined as NOT NULL.",
    messagePatterns: [
      /null value in column .* violates not-null constraint/i,
      /\bnot_null_violation\b/i,
    ],
  },
  {
    code: "22001",
    engine: "postgres",
    title: "string_data_right_truncation",
    summary:
      "PostgreSQL rejected string input exceeding the declared character varying(n) / char(n) column limit.",
    messagePatterns: [
      /value too long for type character/i,
      /\bstring_data_right_truncation\b/i,
    ],
  },
  {
    code: "42P01",
    engine: "postgres",
    title: "undefined_table",
    summary:
      "PostgreSQL could not resolve the referenced relation/table in the active search_path or schema.",
    messagePatterns: [
      /relation "[^"]+" does not exist/i,
      /\bundefined_table\b/i,
    ],
  },
  {
    code: "42703",
    engine: "postgres",
    title: "undefined_column",
    summary:
      "PostgreSQL query references a column name that does not exist on the target table or alias (or case-sensitive quoted identifier mismatch).",
    messagePatterns: [
      /column "[^"]+" (?:of relation "[^"]+" )?does not exist/i,
      /\bundefined_column\b/i,
    ],
  },
  {
    code: "40P01",
    engine: "postgres",
    title: "deadlock_detected",
    summary:
      "PostgreSQL aborted this transaction because concurrent transactions acquired row/table locks in conflicting orders.",
    messagePatterns: [
      /deadlock detected/i,
      /\bdeadlock_detected\b/i,
    ],
  },
];

const JS_TS_KEYWORDS = new Set([
  "if",
  "else",
  "for",
  "while",
  "do",
  "switch",
  "case",
  "break",
  "continue",
  "return",
  "throw",
  "try",
  "catch",
  "finally",
  "new",
  "typeof",
  "instanceof",
  "void",
  "delete",
  "await",
  "async",
  "function",
  "class",
  "const",
  "let",
  "var",
  "import",
  "export",
  "from",
  "as",
  "true",
  "false",
  "null",
  "undefined",
  "this",
  "super",
  "using",
  "namespace",
  "public",
  "private",
  "protected",
  "internal",
  "static",
  "readonly",
  "override",
  "virtual",
  "out",
  "ref",
  "in",
  "is",
  "not",
  "and",
  "or",
  "select",
  "from",
  "where",
]);

const STATIC_NAMESPACE_PREFIXES = new Set([
  "System",
  "Microsoft",
  "Console",
  "Math",
  "JSON",
  "Object",
  "Array",
  "String",
  "Number",
  "Boolean",
  "Promise",
  "Date",
  "DateTime",
  "DateTimeOffset",
  "Guid",
  "Task",
  "Assert",
  "Expect",
  "expect",
  "Path",
  "File",
  "Directory",
  "Enum",
  "Convert",
  "ArgumentNullException",
  "ArgumentException",
  "InvalidOperationException",
]);

/**
 * Strips trailing Node util.inspect object delimiter `{` from a stack line if present.
 */
function stripNodeInspectBrace(line: string): { text: string; opensInspectBlock: boolean } {
  const match = line.match(/^(.*?\))\s+\{\s*$/);
  if (match && match[1]) {
    return { text: match[1], opensInspectBlock: true };
  }
  return { text: line, opensInspectBlock: false };
}

/**
 * Normalizes `file://` URLs and bundler prefixes (`webpack-internal://`) into filesystem-friendly paths.
 */
function normalizeFrameFilePath(rawFilePath: string): { path: string; isVirtual: boolean } {
  const trimmed = rawFilePath.trim();

  if (
    trimmed === "<anonymous>" ||
    trimmed === "native" ||
    trimmed.startsWith("node:") ||
    trimmed.startsWith("eval at ")
  ) {
    return { path: trimmed, isVirtual: true };
  }

  if (trimmed.startsWith("webpack-internal://")) {
    const stripped = trimmed
      .replace(/^webpack-internal:\/\/\/(?:\([^)]*\)\/)?/, "")
      .replace(/^\.\//, "");
    return { path: stripped, isVirtual: false };
  }

  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    try {
      const parsed = new URL(trimmed);
      const pathname = decodeURIComponent(parsed.pathname).replace(/^\/_next\/static\/chunks\//, "");
      return { path: pathname, isVirtual: true };
    } catch {
      return { path: trimmed, isVirtual: true };
    }
  }

  if (trimmed.startsWith("file://")) {
    try {
      const parsed = new URL(trimmed);
      let decoded = decodeURIComponent(parsed.pathname);
      if (/^\/[A-Za-z]:\//.test(decoded)) {
        decoded = decoded.slice(1);
      }
      return { path: decoded, isVirtual: false };
    } catch {
      return { path: trimmed.replace(/^file:\/\//, ""), isVirtual: false };
    }
  }

  return { path: trimmed, isVirtual: false };
}

/**
 * Attempts to parse a C#/.NET `at ...` frame (both with `in <path>:line <n>` and frameless).
 */
function tryParseDotnetFrame(rawLine: string): StackFrame | null {
  const trimmed = rawLine.trim();
  if (!trimmed.startsWith("at ")) {
    return null;
  }

  // Match `:line <N>` (and common localized variants) at the end of a .NET frame in O(N) without ReDoS
  const body = trimmed.slice(3); // after "at "
  const lineSuffixMatch = body.match(/:(?:line|linha|ligne|zeile)\s+(\d+)\s*$/i);
  if (lineSuffixMatch && lineSuffixMatch.index !== undefined) {
    const lineNum = Number.parseInt(lineSuffixMatch[1], 10);
    const beforeLine = body.slice(0, lineSuffixMatch.index);
    const splitIndex = findDotnetInSeparatorIndex(beforeLine);
    if (splitIndex !== -1) {
      const method = beforeLine.slice(0, splitIndex).trim();
      const rawPath = beforeLine.slice(splitIndex + 4).trim();
      if (method && rawPath) {
        const normalized = normalizeFrameFilePath(rawPath);
        return {
          raw: rawLine,
          runtime: "dotnet",
          method,
          filePath: normalized.path,
          line: Number.isFinite(lineNum) ? lineNum : undefined,
          existsLocally: false,
        };
      }
    }
  }

  // Frameless .NET line: e.g. `at System.ThrowHelper.ThrowNullReferenceException()`
  // or `at Microsoft.Data.SqlClient.SqlCommand.ExecuteReader(CommandBehavior behavior)`
  // Must NOT end with Node `:line:col)` / `:line:col` or a Node file path `(path/to/file.ts)`.
  const hasNodeLineCol = /:\d+(?::\d+)?\)?$/.test(trimmed);
  if (hasNodeLineCol) {
    return null;
  }

  const afterAt = trimmed.slice(3).trim();
  let insideParen: string | null = null;
  const closeParenIdx = afterAt.lastIndexOf(")");
  if (closeParenIdx !== -1) {
    const trailing = afterAt.slice(closeParenIdx + 1).trim();
    if (trailing === "" || (trailing.startsWith("[") && trailing.endsWith("]"))) {
      const openParenIdx = afterAt.lastIndexOf("(", closeParenIdx);
      if (openParenIdx !== -1) {
        insideParen = afterAt.slice(openParenIdx + 1, closeParenIdx);
      }
    }
  }
  if (insideParen !== null) {
    const trimmedInside = insideParen.trim();
    const looksLikeFilePathInParen =
      trimmedInside.includes("/") ||
      trimmedInside.includes("\\") ||
      /\.(?:[cm]?[jt]sx?|mjs|cjs)$/i.test(trimmedInside);
    if (looksLikeFilePathInParen) {
      return null;
    }
  }

  // .NET frameless methods contain `(...)` parameter signature (not `(<anonymous>)` / `(index 0)` / `(native)`)
  const looksLikeDotnetSignature =
    insideParen !== null &&
    !/\((?:<anonymous>|native|index\s+\d+)\)$/i.test(afterAt) &&
    !afterAt.startsWith("async ");

  if (looksLikeDotnetSignature) {
    return {
      raw: rawLine,
      runtime: "dotnet",
      method: afterAt,
      existsLocally: false,
    };
  }

  return null;
}

/**
 * Finds the ` in ` separator between a .NET method signature and source file path.
 */
function findDotnetInSeparatorIndex(beforeLine: string): number {
  // Look for ` in ` that immediately precedes a recognizable file path root or relative file path,
  // preferring the first ` in ` that appears after the method's parameter closing paren.
  let depth = 0;
  let lastTopLevelParenClose = -1;
  for (let i = 0; i < beforeLine.length; i += 1) {
    const ch = beforeLine[i];
    if (ch === "(") {
      depth += 1;
    } else if (ch === ")" && depth > 0) {
      depth -= 1;
      if (depth === 0) {
        lastTopLevelParenClose = i;
      }
    }
  }

  const searchFrom = lastTopLevelParenClose !== -1 ? lastTopLevelParenClose : 0;
  const candidateIdx = beforeLine.indexOf(" in ", searchFrom);
  if (candidateIdx !== -1) {
    return candidateIdx;
  }

  return beforeLine.lastIndexOf(" in ");
}

/**
 * Splits a location token like `/path/file.ts:42:15` or `C:\path\file.ts:42:15` into path, line, and column.
 */
function splitFileLineColumn(
  location: string,
): { filePath: string; line?: number; column?: number } | null {
  const trimmed = location.trim();
  const lineColMatch = trimmed.match(/^(.+?):(\d+):(\d+)$/);
  if (lineColMatch) {
    return {
      filePath: lineColMatch[1],
      line: Number.parseInt(lineColMatch[2], 10),
      column: Number.parseInt(lineColMatch[3], 10),
    };
  }

  const lineOnlyMatch = trimmed.match(/^(.+?):(\d+)$/);
  if (lineOnlyMatch) {
    return {
      filePath: lineOnlyMatch[1],
      line: Number.parseInt(lineOnlyMatch[2], 10),
    };
  }

  return null;
}

/**
 * Attempts to parse a Node / Next.js / TypeScript V8 stack frame.
 */
function tryParseNodeFrame(rawLine: string): StackFrame | null {
  const { text } = stripNodeInspectBrace(rawLine.trim());
  if (!text.startsWith("at ")) {
    return null;
  }

  const afterAt = text.slice(3).trim();
  if (!afterAt) {
    return null;
  }

  // Case 1: `at [async] methodName (location)` — linear backward scan to prevent ReDoS on pathological `a (`
  if (afterAt.endsWith(")")) {
    let parenDepth = 0;
    let openIdx = -1;
    for (let i = afterAt.length - 1; i >= 0; i -= 1) {
      if (afterAt[i] === ")") parenDepth += 1;
      else if (afterAt[i] === "(") {
        parenDepth -= 1;
        if (parenDepth === 0) {
          openIdx = i;
          break;
        }
      }
    }
    if (openIdx > 0 && /\s/.test(afterAt[openIdx - 1]!)) {
      const methodPart = afterAt.slice(0, openIdx).trim();
      const innerLocation = afterAt.slice(openIdx + 1, -1).trim();

      if (
        innerLocation === "<anonymous>" ||
        innerLocation === "native" ||
        /^index\s+\d+$/i.test(innerLocation)
      ) {
        return {
          raw: rawLine,
          runtime: "node",
          method:
            innerLocation === "<anonymous>" || innerLocation === "native"
              ? methodPart
              : `${methodPart} (${innerLocation})`,
          existsLocally: false,
        };
      }

      const loc = splitFileLineColumn(innerLocation);
      if (loc) {
        const normalized = normalizeFrameFilePath(loc.filePath);
        return {
          raw: rawLine,
          runtime: "node",
          method: methodPart,
          filePath: normalized.path,
          line: loc.line,
          column: loc.column,
          existsLocally: false,
        };
      }

      if (
        innerLocation.startsWith("/") ||
        innerLocation.startsWith("./") ||
        innerLocation.startsWith("../") ||
        innerLocation.startsWith("file://") ||
        /^[A-Za-z]:[\\/]/.test(innerLocation) ||
        /\.(?:[cm]?[jt]sx?|mjs|cjs)$/i.test(innerLocation)
      ) {
        const normalized = normalizeFrameFilePath(innerLocation);
        return {
          raw: rawLine,
          runtime: "node",
          method: methodPart,
          filePath: normalized.path,
          existsLocally: false,
        };
      }
    }
  }

  // Case 2: Bare location without parens: `at file:///.../file.js:42:15` or `at /path/file.ts:42:15` or `at C:\path\file.ts:42:15`
  const bareLoc = splitFileLineColumn(afterAt);
  if (bareLoc) {
    const isInternalNode = bareLoc.filePath.startsWith("node:");
    const normalized = normalizeFrameFilePath(bareLoc.filePath);
    return {
      raw: rawLine,
      runtime: "node",
      method: isInternalNode ? "<node:internal>" : "<anonymous>",
      filePath: normalized.path,
      line: bareLoc.line,
      column: bareLoc.column,
      existsLocally: false,
    };
  }

  // Case 3: Frameless async Node line like `at async Promise.all`
  if (afterAt.startsWith("async ") || /^node:/.test(afterAt)) {
    return {
      raw: rawLine,
      runtime: "node",
      method: afterAt,
      existsLocally: false,
    };
  }

  return null;
}

/**
 * Attempts to parse SQL Server or PostgreSQL PL/pgSQL stack frames.
 */
function tryParseSqlFrame(rawLine: string): StackFrame | null {
  const trimmed = rawLine.trim();

  // SQL Server procedure / line in Msg header:
  // `Msg 8152, Level 16, State 14, Procedure dbo.usp_SaveOrder, Line 42`
  const sqlServerProc = trimmed.match(
    /\bProcedure\s+([^\s,]+)\s*,\s*Line\s+(\d+)\b/i,
  );
  if (sqlServerProc) {
    return {
      raw: rawLine,
      runtime: "sql",
      method: sqlServerProc[1],
      line: Number.parseInt(sqlServerProc[2], 10),
      existsLocally: false,
    };
  }

  // PostgreSQL PL/pgSQL context frame:
  // `CONTEXT:  PL/pgSQL function public.upsert_order(uuid) line 14 at SQL statement`
  const pgContext = trimmed.match(
    /(?:CONTEXT:\s+)?PL\/pgSQL function\s+([^\s]+(?:\([^)]*\))?)\s+line\s+(\d+)\b/i,
  );
  if (pgContext) {
    return {
      raw: rawLine,
      runtime: "sql",
      method: pgContext[1],
      line: Number.parseInt(pgContext[2], 10),
      existsLocally: false,
    };
  }

  // Generic `at dbo.usp_Proc, Line 42`
  const atSqlLine = trimmed.match(/^at\s+([A-Za-z0-9_.\[\]]+)\s*,\s*Line\s+(\d+)\b/i);
  if (atSqlLine) {
    return {
      raw: rawLine,
      runtime: "sql",
      method: atSqlLine[1],
      line: Number.parseInt(atSqlLine[2], 10),
      existsLocally: false,
    };
  }

  return null;
}

/**
 * Parses a single exception header line into exception type, message, and runtime hint.
 */
function parseExceptionHeaderLine(
  line: string,
  isInner: boolean,
): ParsedExceptionHeader | null {
  let cleaned = line.trim();
  if (!cleaned) {
    return null;
  }

  cleaned = cleaned
    .replace(/^Unhandled exception\.\s*/i, "")
    .replace(/^UnhandledPromiseRejectionWarning:\s*/i, "")
    .replace(/^Uncaught\s+/i, "")
    .replace(/^Caused by:\s*/i, "");

  // .NET Exception pattern: `Namespace.ExceptionName [(0x80131904)]: Message`
  const dotnetMatch = cleaned.match(
    /^([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+(?:Exception|Error)?)\s*(?:\(0x[0-9A-Fa-f]+\))?:\s*(.*)$/,
  );
  if (dotnetMatch) {
    return {
      exceptionType: dotnetMatch[1],
      errorMessage: dotnetMatch[2].trim(),
      runtimeHint: "dotnet",
      isInner,
    };
  }

  // .NET Exception without message: `System.NullReferenceException`
  const dotnetBareMatch = cleaned.match(
    /^((?:System|Microsoft|Npgsql|Dapper)(?:\.[A-Za-z_][A-Za-z0-9_]*)+)\s*(?:\(0x[0-9A-Fa-f]+\))?$/,
  );
  if (dotnetBareMatch) {
    return {
      exceptionType: dotnetBareMatch[1],
      errorMessage: "",
      runtimeHint: "dotnet",
      isInner,
    };
  }

  // SQL Server Msg line: `Msg 8152, Level 16, State 14, ...`
  const sqlMsgMatch = cleaned.match(/^Msg\s+(-?\d+)\s*,\s*Level\s+\d+\s*,\s*State\s+\d+.*$/i);
  if (sqlMsgMatch) {
    return {
      exceptionType: `SqlServerError (${sqlMsgMatch[1]})`,
      errorMessage: cleaned,
      runtimeHint: "sql",
      isInner,
    };
  }

  // PostgreSQL `ERROR: ...` or `SQLSTATE[...]: ...`
  const pgErrorMatch = cleaned.match(/^(?:ERROR|FATAL|PANIC):\s*(.+)$/i);
  if (pgErrorMatch) {
    const codeMatch = pgErrorMatch[1].match(/^([0-9A-Z]{5}):\s*(.+)$/);
    return {
      exceptionType: codeMatch ? `PostgresError (${codeMatch[1]})` : "PostgresError",
      errorMessage: (codeMatch ? codeMatch[2] : pgErrorMatch[1]).trim(),
      runtimeHint: "sql",
      isInner,
    };
  }

  const sqlStateHeader = cleaned.match(/^SQLSTATE\[([0-9A-Z]{5})\]:\s*(.+)$/i);
  if (sqlStateHeader) {
    return {
      exceptionType: `PostgresError (${sqlStateHeader[1].toUpperCase()})`,
      errorMessage: sqlStateHeader[2].trim(),
      runtimeHint: "sql",
      isInner,
    };
  }

  // Node / JS / TS error pattern: `TypeError: ...`, `TypeError [ERR_INVALID_ARG_TYPE]: ...`, `Error: ...`, `error: ...`
  const nodeErrorMatch = cleaned.match(
    /^([A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|error)(?:\s+\[([A-Z0-9_]+)\])?\s*:\s*(.+)$/i,
  );
  if (nodeErrorMatch) {
    const errName = nodeErrorMatch[1];
    const errCode = nodeErrorMatch[2];
    const msg = nodeErrorMatch[3].trim();
    const isPgLowercase = errName === "error" && /constraint|relation|column|deadlock|too long|null value/i.test(msg);
    return {
      exceptionType: isPgLowercase ? "DatabaseError" : errCode ? `${errName} [${errCode}]` : errName,
      errorMessage: msg,
      runtimeHint: "node",
      isInner,
    };
  }

  return null;
}

/**
 * Extracts SQL error codes, engine details, and affected database objects from text and inspected properties.
 */
function detectSqlMetadata(
  fullText: string,
  inspected: InspectedErrorProperties,
): ParsedSqlMetadata | undefined {
  let matchedEntry: SqlErrorCatalogEntry | undefined;

  // 1. Check explicit inspected properties (`code: '23505'`, `number: 2627`, etc.)
  const explicitCandidates: string[] = [];
  if (inspected.code) {
    explicitCandidates.push(inspected.code.toUpperCase());
  }
  if (inspected.number) {
    explicitCandidates.push(inspected.number);
  }

  // 2. Check explicit SQL Server numeric error patterns in raw trace
  const sqlServerExplicitMatches = [
    ...fullText.matchAll(/\bMsg\s+(-?\d+)\b(?=\s*,\s*Level|\s*:|\s)/gi),
    ...fullText.matchAll(/\b(?:Error\s*Number|SqlError\s*Number|ErrorCode|Number)\s*[:=]\s*(-?\d+)\b/gi),
    ...fullText.matchAll(/\bSQL\s*Error\s+(-?\d+)\b/gi),
  ];
  for (const m of sqlServerExplicitMatches) {
    if (m[1]) {
      explicitCandidates.push(m[1]);
    }
  }

  // 3. Check explicit PostgreSQL SQLSTATE codes in raw trace (anchored to SQL/Postgres context, never bare line/port numbers)
  const pgExplicitMatches = [
    ...fullText.matchAll(/\b(?:SqlState|SQLSTATE)\s*[:=\[]\s*['"]?([0-9A-Z]{5})['"\]]?/gi),
    ...fullText.matchAll(/\bPostgresException[^:\n]*:\s*([0-9A-Z]{5})\s*:/gi),
    ...fullText.matchAll(/\bERROR:\s*([0-9A-Z]{5})\s*:/gi),
    ...fullText.matchAll(
      /\b(?:SQLSTATE|PostgresException|PostgresError|PostgreSQL|errcode|error\s*code|sql\s*code)\s*[:=\[\s(]+['"]?(23505|23503|23502|22001|42P01|42703|40P01)['"\])]?/gi,
    ),
    ...fullText.matchAll(
      /\b(23505|23503|23502|22001|42P01|42703|40P01)\b(?=\s*[:\-]\s*(?:duplicate|unique|foreign|null|value too long|relation|column|deadlock))/gi,
    ),
  ];
  for (const m of pgExplicitMatches) {
    if (m[1]) {
      explicitCandidates.push(m[1].toUpperCase());
    }
  }

  for (const candidate of explicitCandidates) {
    const found = SQL_ERROR_CATALOG.find((entry) => entry.code.toUpperCase() === candidate.toUpperCase());
    if (found) {
      matchedEntry = found;
      break;
    }
  }

  // 4. Fallback to canonical message matching (e.g., .NET SqlException.Message often omits numeric error codes)
  if (!matchedEntry) {
    for (const entry of SQL_ERROR_CATALOG) {
      if (entry.messagePatterns.some((pattern) => pattern.test(fullText))) {
        matchedEntry = entry;
        break;
      }
    }
  }

  if (!matchedEntry) {
    return undefined;
  }

  // Extract table, column, constraint, and detail metadata
  const tableName =
    inspected.table ??
    fullText.match(/\bin table\s+['"]([^'"]+)['"]/i)?.[1] ??
    fullText.match(/\bin object\s+['"]([^'"]+)['"]/i)?.[1] ??
    fullText.match(/\bon table\s+['"]([^'"]+)['"]/i)?.[1] ??
    fullText.match(/\bof relation\s+['"]([^'"]+)['"]/i)?.[1] ??
    fullText.match(/\brelation\s+['"]([^'"]+)['"]\s+does not exist/i)?.[1] ??
    fullText.match(/\binvalid object name\s+['"]([^'"]+)['"]/i)?.[1];

  const columnName =
    inspected.column ??
    fullText.match(/\bcolumn\s+['"]([^'"]+)['"]/i)?.[1] ??
    fullText.match(/\bnull value in column\s+['"]([^'"]+)['"]/i)?.[1];

  const constraintName =
    inspected.constraint ??
    fullText.match(/\bconstraint\s+['"]([^'"]+)['"]/i)?.[1] ??
    fullText.match(/\bunique index\s+['"]([^'"]+)['"]/i)?.[1];

  const detail =
    inspected.detail ??
    fullText.match(/\bDETAIL:\s*(.+)/i)?.[1]?.trim();

  const engineLabel = matchedEntry.engine === "sqlserver" ? "SQL Server" : "PostgreSQL";
  const targets: string[] = [];
  if (tableName) targets.push(`table=${tableName}`);
  if (columnName) targets.push(`column=${columnName}`);
  if (constraintName) targets.push(`constraint=${constraintName}`);
  if (detail) targets.push(`detail=${detail}`);

  const targetClause = targets.length > 0 ? ` [${targets.join(", ")}]` : "";
  const diagnosis = `${engineLabel} ${matchedEntry.code} (${matchedEntry.title}): ${matchedEntry.summary}${targetClause}`;

  return {
    code: matchedEntry.code,
    engine: matchedEntry.engine,
    title: matchedEntry.title,
    diagnosis,
    tableName,
    columnName,
    constraintName,
    detail,
  };
}

/**
 * Checks whether a path exists on disk and points to a regular file.
 */
function isRegularFile(candidatePath: string): boolean {
  try {
    return fs.existsSync(candidatePath) && fs.statSync(candidatePath).isFile();
  } catch {
    return false;
  }
}

/**
 * Splits a file path into clean segments across both Windows and POSIX separators.
 */
function splitPathSegments(filePath: string): string[] {
  const withoutDrive = filePath.replace(/^[A-Za-z]:[\\/]?/, "");
  return withoutDrive
    .split(/[\\/]+/)
    .filter((segment) => segment.length > 0 && segment !== ".");
}

/**
 * Resolves realpath safely without throwing on broken symlinks or missing files.
 */
function safeRealpath(targetPath: string): string {
  try {
    return fs.realpathSync(targetPath);
  } catch {
    return path.resolve(targetPath);
  }
}

/**
 * Verifies that `candidatePath` resides inside `rootRealPath`.
 */
function isInsideDirectory(rootRealPath: string, candidatePath: string): boolean {
  const candidateReal = safeRealpath(candidatePath);
  const rel = path.relative(rootRealPath, candidateReal);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * Recursively collects candidate file paths under `projectRoot`, ignoring `node_modules`, `bin`, `obj`, and `.git`.
 */
function collectProjectFiles(projectRoot: string): string[] {
  const results: string[] = [];
  const rootReal = safeRealpath(projectRoot);
  const visitedDirs = new Set<string>([rootReal]);
  const stack: string[] = [rootReal];

  while (stack.length > 0 && results.length < MAX_WALK_FILES) {
    const currentDir = stack.pop();
    if (!currentDir) {
      continue;
    }

    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      continue;
    }

    // Sort deterministically so tie-breaking is stable
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (results.length >= MAX_WALK_FILES) {
        break;
      }

      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (IGNORED_SEARCH_DIRS.has(entry.name.toLowerCase())) {
          continue;
        }
        const realChild = safeRealpath(fullPath);
        if (!visitedDirs.has(realChild) && isInsideDirectory(rootReal, realChild)) {
          visitedDirs.add(realChild);
          stack.push(realChild);
        }
      } else if (entry.isFile()) {
        if (!isSensitiveFilePath(fullPath)) {
          results.push(fullPath);
        }
      } else if (entry.isSymbolicLink()) {
        try {
          const stat = fs.statSync(fullPath);
          if (stat.isFile() && isInsideDirectory(rootReal, fullPath) && !isSensitiveFilePath(fullPath)) {
            results.push(fullPath);
          }
        } catch {
          // Ignore broken symlinks
        }
      }
    }
  }

  return results;
}

/**
 * Computes consecutive matching trailing path segments between a frame path and a candidate project file.
 */
function scoreTailSegmentMatch(
  frameSegments: string[],
  candidateSegments: string[],
): { matchedSegments: number; exactCaseMatches: number } {
  let fi = frameSegments.length - 1;
  let ci = candidateSegments.length - 1;
  let matchedSegments = 0;
  let exactCaseMatches = 0;

  while (fi >= 0 && ci >= 0) {
    const fSeg = frameSegments[fi];
    const cSeg = candidateSegments[ci];
    if (fSeg === cSeg) {
      matchedSegments += 1;
      exactCaseMatches += 1;
    } else if (fSeg.toLowerCase() === cSeg.toLowerCase()) {
      matchedSegments += 1;
    } else {
      break;
    }
    fi -= 1;
    ci -= 1;
  }

  return { matchedSegments, exactCaseMatches };
}

/**
 * Resolves stack frame file paths against disk and `input.projectRoot`.
 */
function correlateFramesLocally(
  frames: StackFrame[],
  projectRoot?: string,
  allowArbitraryFileReads = true,
): void {
  const candidateRoot =
    projectRoot && fs.existsSync(projectRoot) && fs.statSync(projectRoot).isDirectory()
      ? path.resolve(projectRoot)
      : undefined;
  const candidateReal = candidateRoot ? safeRealpath(candidateRoot) : undefined;
  const isFsRoot = candidateReal ? path.parse(candidateReal).root === candidateReal : false;
  const validProjectRoot = candidateRoot && !isFsRoot ? candidateRoot : undefined;
  const rootReal = candidateReal && !isFsRoot ? candidateReal : undefined;
  let cachedProjectFiles: string[] | null = null;

  const getProjectFiles = (): string[] => {
    if (cachedProjectFiles !== null) {
      return cachedProjectFiles;
    }
    cachedProjectFiles = validProjectRoot ? collectProjectFiles(validProjectRoot) : [];
    return cachedProjectFiles;
  };

  for (const frame of frames) {
    if (!frame.filePath) {
      continue;
    }

    const rawPath = frame.filePath;
    if (
      rawPath === "<anonymous>" ||
      rawPath === "native" ||
      rawPath.startsWith("node:") ||
      rawPath.startsWith("http://") ||
      rawPath.startsWith("https://") ||
      rawPath.startsWith("\\\\") ||
      rawPath.startsWith("//") ||
      isSensitiveFilePath(rawPath)
    ) {
      frame.existsLocally = false;
      continue;
    }

    const frameSegments = splitPathSegments(rawPath);
    const hasParentTraversal = frameSegments.includes("..");
    const hasIgnoredDirectorySegment = frameSegments.some((seg) =>
      IGNORED_SEARCH_DIRS.has(seg.toLowerCase()),
    );

    // 1. If projectRoot is set and frame path is relative (safe), try resolving directly inside projectRoot
    if (
      validProjectRoot &&
      rootReal &&
      !path.isAbsolute(rawPath) &&
      !hasParentTraversal &&
      !hasIgnoredDirectorySegment
    ) {
      const candidate = path.resolve(validProjectRoot, rawPath);
      if (isInsideDirectory(rootReal, candidate) && isRegularFile(candidate) && !isSensitiveFilePath(candidate)) {
        frame.resolvedPath = candidate;
        frame.existsLocally = true;
        continue;
      }
    }

    // 2. Check if frame filePath exists directly on disk (confined to projectRoot when set, or gated by allowArbitraryFileReads)
    if (!hasParentTraversal && !hasIgnoredDirectorySegment) {
      if (path.isAbsolute(rawPath)) {
        const directCandidate = path.resolve(rawPath);
        const permitted =
          validProjectRoot && rootReal
            ? isInsideDirectory(rootReal, directCandidate)
            : allowArbitraryFileReads && !projectRoot;
        if (permitted && isRegularFile(directCandidate) && !isSensitiveFilePath(directCandidate)) {
          frame.resolvedPath = directCandidate;
          frame.existsLocally = true;
          continue;
        }
      } else if (!validProjectRoot && !projectRoot && allowArbitraryFileReads) {
        const cwdCandidate = path.resolve(rawPath);
        if (isRegularFile(cwdCandidate) && !isSensitiveFilePath(cwdCandidate)) {
          frame.resolvedPath = cwdCandidate;
          frame.existsLocally = true;
          continue;
        }
      }
    }

    // 3. Tail-segment matching inside projectRoot (skipping node_modules, bin, obj, .git, and traversal frames)
    if (
      validProjectRoot &&
      rootReal &&
      frameSegments.length > 0 &&
      !hasParentTraversal &&
      !hasIgnoredDirectorySegment
    ) {
      // Fast direct probe from longest tail to shortest inside projectRoot
      let directTailHit: string | undefined;
      for (let start = 0; start < frameSegments.length; start += 1) {
        const tail = frameSegments.slice(start);
        if (tail.some((seg) => IGNORED_SEARCH_DIRS.has(seg.toLowerCase()))) {
          continue;
        }
        const probe = path.join(validProjectRoot, ...tail);
        if (isInsideDirectory(rootReal, probe) && isRegularFile(probe) && !isSensitiveFilePath(probe)) {
          directTailHit = probe;
          break;
        }
      }
      if (directTailHit) {
        frame.resolvedPath = directTailHit;
        frame.existsLocally = true;
        continue;
      }

      // Walk projectRoot (ignoring node_modules, bin, obj, .git) for nested subprojects (e.g., backend/src/...)
      const projectFiles = getProjectFiles();
      let bestCandidate: string | undefined;
      let bestMatched = 0;
      let bestExact = 0;
      let bestDepth = Number.POSITIVE_INFINITY;

      for (const candidatePath of projectFiles) {
        const rel = path.relative(validProjectRoot, candidatePath);
        const candidateSegments = splitPathSegments(rel);
        const { matchedSegments, exactCaseMatches } = scoreTailSegmentMatch(
          frameSegments,
          candidateSegments,
        );

        if (matchedSegments === 0) {
          continue;
        }

        const isBetter =
          matchedSegments > bestMatched ||
          (matchedSegments === bestMatched && exactCaseMatches > bestExact) ||
          (matchedSegments === bestMatched &&
            exactCaseMatches === bestExact &&
            candidateSegments.length < bestDepth);

        if (isBetter) {
          bestCandidate = candidatePath;
          bestMatched = matchedSegments;
          bestExact = exactCaseMatches;
          bestDepth = candidateSegments.length;
        }
      }

      if (bestCandidate && bestMatched >= 1) {
        frame.resolvedPath = bestCandidate;
        frame.existsLocally = true;
      }
    }
  }
}

/**
 * Extracts a rendered code context window centered on `crashLine` from `resolvedPath`.
 */
function buildCodeContextWindow(
  resolvedPath: string,
  crashLine: number,
  contextRadius: number,
): CodeContextWindow | undefined {
  if (!Number.isInteger(crashLine) || crashLine < 1 || isSensitiveFilePath(resolvedPath)) {
    return undefined;
  }

  let content: string;
  try {
    const stat = fs.statSync(resolvedPath);
    if (!stat.isFile() || stat.size > MAX_CONTEXT_FILE_BYTES) {
      return undefined;
    }
    content = fs.readFileSync(resolvedPath, "utf8");
  } catch {
    return undefined;
  }

  const allLines = content.split(/\r?\n/);
  if (allLines.length > 1 && allLines[allLines.length - 1] === "" && crashLine < allLines.length) {
    allLines.pop();
  }
  if (crashLine > allLines.length) {
    return undefined;
  }

  const radius = Number.isFinite(contextRadius) ? Math.min(50, Math.max(0, Math.floor(contextRadius))) : 7;
  const startLine = Math.max(1, crashLine - radius);
  const endLine = Math.min(allLines.length, crashLine + radius);

  const lines: Array<{ lineNumber: number; code: string; isCrashLine: boolean }> = [];
  for (let ln = startLine; ln <= endLine; ln += 1) {
    lines.push({
      lineNumber: ln,
      code: allLines[ln - 1] ?? "",
      isCrashLine: ln === crashLine,
    });
  }

  const lineNumWidth = String(endLine).length;
  const rendered = lines
    .map((entry) => {
      const marker = entry.isCrashLine ? ">>>" : "   ";
      const paddedLineNum = String(entry.lineNumber).padStart(lineNumWidth, " ");
      return `${marker} ${paddedLineNum} | ${entry.code}`;
    })
    .join("\n");

  return {
    filePath: resolvedPath,
    crashLine,
    startLine,
    endLine,
    lines,
    rendered,
  };
}

/**
 * Masks string literals and single-line comments so expression extraction avoids false positives.
 */
function maskStringsAndComments(line: string): string {
  let out = "";
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    const prev = i > 0 ? line[i - 1] : "";
    const next = i + 1 < line.length ? line[i + 1] : "";

    if (!inSingle && !inDouble && !inTemplate && ch === "/" && next === "/") {
      break;
    }

    if (!inDouble && !inTemplate && ch === "'" && prev !== "\\") {
      inSingle = !inSingle;
      out += "'";
      continue;
    }
    if (!inSingle && !inTemplate && ch === '"' && prev !== "\\") {
      inDouble = !inDouble;
      out += '"';
      continue;
    }
    if (!inSingle && !inDouble && ch === "`" && prev !== "\\") {
      inTemplate = !inTemplate;
      out += "`";
      continue;
    }

    if (inSingle || inDouble || inTemplate) {
      out += " ";
    } else {
      out += ch;
    }
  }

  return out;
}

/**
 * Inspects the crash line and surrounding context window to identify suspicious code expressions.
 */
function extractSuspiciousExpressions(
  codeContext: CodeContextWindow | undefined,
  errorMessage: string,
  sqlMeta: ParsedSqlMetadata | undefined,
): string[] {
  const results: string[] = [];
  const seen = new Set<string>();

  const addUnique = (expr: string): void => {
    const trimmed = expr.trim();
    if (trimmed.length >= 2 && !seen.has(trimmed)) {
      seen.add(trimmed);
      results.push(trimmed);
    }
  };

  if (codeContext) {
    const crashIdx = codeContext.lines.findIndex((l) => l.isCrashLine);
    const crashLineText = crashIdx >= 0 ? codeContext.lines[crashIdx].code : "";

    // Prioritize crash line first, then look up to 3 lines before for setup (SQL params, variable init)
    const nearbyLines =
      crashIdx >= 0
        ? [
            codeContext.lines[crashIdx],
            ...codeContext.lines.slice(Math.max(0, crashIdx - 3), crashIdx).reverse(),
          ]
        : codeContext.lines;

    const inspectLine = (rawCode: string, isPrimaryLine: boolean): void => {
      const masked = maskStringsAndComments(rawCode);

      // 1. Await expressions on the crash line
      if (isPrimaryLine) {
        const awaitMatches = masked.matchAll(
          /\bawait\s+[A-Za-z_$][\w$.<>[\]]*(?:\([^)]*\))?/g,
        );
        for (const m of awaitMatches) {
          addUnique(m[0]);
        }
      }

      // 2. Unsafe LINQ / collection / string / parsing calls (including chained `.Where(...).First()`)
      const unsafeCalls = masked.matchAll(
        /\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\([^()]*\)|\[[^\]]*\])*\.(?:First|Single|Last|ElementAt|Substring|slice|substring|Trim|trim|ToUpper|toUpperCase|ToLower|toLowerCase|Split|split|Parse|GetAwaiter)\s*\([^)]*\))/g,
      );
      for (const m of unsafeCalls) {
        if (!/OrDefault\s*\(/.test(m[1])) {
          addUnique(m[1]);
        }
      }

      // 3. Dictionary / array indexers `dict[k]` (exclude declarations like `string[]` or attributes `[Fact]`)
      const indexerMatches = masked.matchAll(
        /\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\[[^\]\s][^\]]*\])/g,
      );
      for (const m of indexerMatches) {
        addUnique(m[1]);
      }

      // 4. Non-null assertions `expr!.prop` or `Nullable.Value`
      const nonNullBang = masked.matchAll(/\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*!\.[A-Za-z_$][\w$]*)/g);
      for (const m of nonNullBang) {
        addUnique(m[1]);
      }
      const nullableValue = masked.matchAll(/\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\.Value)\b/g);
      for (const m of nullableValue) {
        addUnique(m[1]);
      }

      // 5. SQL parameter assignments & DB execution calls (check rawCode to preserve param names like "@B1_DESC")
      const sqlParamAdd = rawCode.matchAll(
        /\b([A-Za-z_$][\w$]*\.(?:Add|AddWithValue)\s*\([^)]+\))/g,
      );
      for (const m of sqlParamAdd) {
        addUnique(m[1]);
      }
      const sqlCmdParamAssign = rawCode.matchAll(
        /\b([A-Za-z_$][\w$]*\.Parameters\[['"][^'"]+['"]\](?:\.Value)?\s*=\s*[^;]+)/g,
      );
      for (const m of sqlCmdParamAssign) {
        addUnique(m[1]);
      }
      const sqlAnonParam = rawCode.matchAll(
        /(@[A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)/g,
      );
      for (const m of sqlAnonParam) {
        addUnique(`${m[1]} = ${m[2]}`);
      }
      if (sqlMeta !== undefined) {
        const dtoFieldAssign = rawCode.matchAll(
          /\b([A-Za-z_]\w*\s*=\s*[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)/g,
        );
        for (const m of dtoFieldAssign) {
          addUnique(m[1]);
        }
      }
      const sqlCallMatches = masked.matchAll(
        /\b([A-Za-z_$][\w$]*\.(?:ExecuteAsync|ExecuteScalarAsync|QueryAsync|QueryFirstOrDefaultAsync|QuerySingleOrDefaultAsync|ExecuteNonQueryAsync|ExecuteReaderAsync|query|execute|save|create|update|upsert)\s*\([^)]*\))/g,
      );
      for (const m of sqlCallMatches) {
        addUnique(m[1]);
      }

      // 6. Unguarded dereferences `obj.Prop` / `a.b.c` / `dict[k].Prop` (exclude import/using statements)
      if (
        isPrimaryLine &&
        !/^\s*(?:import|using|namespace|package|export)\b/.test(rawCode)
      ) {
        const derefMatches = masked.matchAll(
          /\b([A-Za-z_$][\w$]*(?:\[[^\]]+\]|\([^()]*\))?(?:\.[A-Za-z_$][\w$]*(?:\[[^\]]+\])?)+)/g,
        );
        for (const m of derefMatches) {
          const chain = m[1];
          const root = chain.split(/[.(\[]/)[0];
          if (JS_TS_KEYWORDS.has(root) || STATIC_NAMESPACE_PREFIXES.has(root)) {
            continue;
          }
          // Skip chains already completely captured as a call/indexer above unless distinct
          const alreadySubsumed = results.some((existing) => existing.includes(chain));
          if (!alreadySubsumed) {
            addUnique(chain);
          }
        }
      }
    };

    for (let i = 0; i < nearbyLines.length; i += 1) {
      const entry = nearbyLines[i];
      if (!entry) continue;
      // Only inspect previous lines if we're in a SQL error or if the crash line itself has few expressions
      if (i === 0 || sqlMeta !== undefined || results.length === 0) {
        inspectLine(entry.code, i === 0);
      }
    }

    // Also detect direct SQL column/ERP field assignments on the crash line if SQL context
    if (sqlMeta?.columnName && crashLineText.includes(sqlMeta.columnName)) {
      addUnique(crashLineText.trim());
    }
  }

  // Fallback clues from error message when source line yielded nothing
  if (results.length === 0) {
    const readingProp = errorMessage.match(/reading\s+'([^']+)'/i);
    if (readingProp?.[1]) {
      addUnique(`<target>.${readingProp[1]}`);
    }
    if (sqlMeta?.columnName) {
      addUnique(sqlMeta.tableName ? `${sqlMeta.tableName}.${sqlMeta.columnName}` : sqlMeta.columnName);
    } else if (sqlMeta?.constraintName) {
      addUnique(sqlMeta.constraintName);
    }
  }

  return results;
}

/**
 * Extracts a clean C# or TS identifier base name from a method signature or file path for test naming.
 */
function deriveTargetSymbol(primaryFrame: StackFrame | undefined): {
  className: string;
  methodName: string;
} {
  if (!primaryFrame) {
    return { className: "Operation", methodName: "Execute" };
  }

  // Strip parameter list and async prefix without regex backtracking
  let methodExpr = primaryFrame.method.replace(/^async\s+/, "");
  const parenIdx = methodExpr.indexOf("(");
  if (parenIdx !== -1) {
    const closeAfter = methodExpr.indexOf(")", parenIdx + 1);
    if (closeAfter !== -1) {
      methodExpr = methodExpr.slice(0, parenIdx);
    }
  }
  methodExpr = methodExpr.replace(/\[[^\]]*\]/g, "").trim();

  // Handle C# async state machine `Namespace.Service.<UpsertAsync>d__4.MoveNext`
  const stateMachineMatch = methodExpr.includes(">d__")
    ? methodExpr.match(/^(?:.+\.)?([A-Za-z_]\w*)\.<([A-Za-z_]\w*)>d__\d+\.MoveNext$/)
    : null;
  if (stateMachineMatch) {
    return { className: stateMachineMatch[1], methodName: stateMachineMatch[2] };
  }

  // Handle C# lambda `Namespace.Service+<>c.<Run>b__0_1`
  const lambdaMatch = methodExpr.includes(">b__")
    ? methodExpr.match(/^(?:.+\.)?([A-Za-z_]\w*)\+[^.]*\.<([A-Za-z_]\w*)>b__/)
    : null;
  if (lambdaMatch) {
    return { className: lambdaMatch[1], methodName: lambdaMatch[2] };
  }

  if (methodExpr === "<anonymous>" || methodExpr === "<node:internal>" || !methodExpr) {
    if (primaryFrame.filePath) {
      const base = path.basename(primaryFrame.filePath, path.extname(primaryFrame.filePath));
      const cleanBase = base.replace(/[^A-Za-z0-9_]/g, "") || "Module";
      return { className: cleanBase, methodName: "execute" };
    }
    return { className: "Operation", methodName: "Execute" };
  }

  const parts = methodExpr.split(".").filter(Boolean);
  if (parts.length >= 2) {
    const methodName = parts[parts.length - 1].replace(/[^A-Za-z0-9_]/g, "") || "Execute";
    const className = parts[parts.length - 2].replace(/[^A-Za-z0-9_]/g, "") || "Service";
    return { className, methodName };
  }

  const single = parts[0]?.replace(/[^A-Za-z0-9_]/g, "") || "Execute";
  const fileBase = primaryFrame.filePath
    ? path.basename(primaryFrame.filePath, path.extname(primaryFrame.filePath)).replace(/[^A-Za-z0-9_]/g, "")
    : "";
  return { className: fileBase || "TargetService", methodName: single };
}

function sanitizeIdentifier(value: string, fallback = "Target"): string {
  const cleaned = value.replace(/[^A-Za-z0-9_]/g, "");
  if (!cleaned) return fallback;
  return /^\d/.test(cleaned) ? `_${cleaned}` : cleaned;
}

function toPascalCase(value: string): string {
  const safe = sanitizeIdentifier(value, "Target");
  return safe.charAt(0).toUpperCase() + safe.slice(1);
}

/**
 * Picks the primary dereference target from suspicious expressions or crash line.
 */
function pickPrimaryTargetExpression(
  suspiciousExpressions: string[],
  errorMessage: string,
): string {
  const normalizeCandidate = (expr: string): string => {
    const trimmed = expr.trim();
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx !== -1 && !trimmed.includes("=>")) {
      return trimmed.slice(eqIdx + 1).trim();
    }
    return trimmed;
  };

  for (const raw of suspiciousExpressions) {
    if (raw.startsWith("await ")) continue;
    const candidate = normalizeCandidate(raw).replace(/\(.*$/, "").trim();
    if (candidate && !candidate.startsWith("@") && !candidate.includes("=") && candidate.includes(".")) {
      return candidate;
    }
  }
  const readingMatch = errorMessage.match(/reading\s+'([^']+)'/i);
  if (readingMatch?.[1]) {
    return `target.${readingMatch[1]}`;
  }
  for (const raw of suspiciousExpressions) {
    const candidate = normalizeCandidate(raw);
    if (candidate && !candidate.startsWith("@") && !candidate.includes("=")) {
      return candidate;
    }
  }
  return "input";
}

/**
 * Builds the surgical rootCause diagnosis text.
 */
function buildRootCause(params: {
  runtime: "dotnet" | "node" | "sql" | "mixed";
  exceptionChain: ParsedExceptionHeader[];
  primaryException: ParsedExceptionHeader;
  sqlMeta: ParsedSqlMetadata | undefined;
  primaryFrame: StackFrame | undefined;
  codeContext: CodeContextWindow | undefined;
  suspiciousExpressions: string[];
}): string {
  const {
    runtime,
    exceptionChain,
    primaryException,
    sqlMeta,
    primaryFrame,
    codeContext,
    suspiciousExpressions,
  } = params;

  const lines: string[] = [];

  if (exceptionChain.length > 1) {
    const chainNames = exceptionChain.map((e) => e.exceptionType).join(" -> ");
    lines.push(
      `Exception chain (${runtime}): ${chainNames}. Root failure: ${primaryException.exceptionType}: ${primaryException.errorMessage}`,
    );
  } else {
    lines.push(
      `${primaryException.exceptionType} (${runtime}): ${primaryException.errorMessage || "Unhandled runtime failure."}`,
    );
  }

  if (primaryFrame) {
    const loc = primaryFrame.filePath
      ? `${primaryFrame.resolvedPath ?? primaryFrame.filePath}${primaryFrame.line ? `:${primaryFrame.line}` : ""}`
      : "external/framework frame";
    lines.push(`Primary failure frame: \`${primaryFrame.method}\` (${loc}).`);
  }

  if (codeContext) {
    const crashLine = codeContext.lines.find((l) => l.isCrashLine);
    if (crashLine) {
      lines.push(`Crash line ${crashLine.lineNumber}: \`${crashLine.code.trim()}\`.`);
    }
  }

  if (sqlMeta) {
    lines.push(`SQL Root Cause: ${sqlMeta.diagnosis}`);
  } else if (/NullReferenceException|Cannot read properties of (?:null|undefined)|is null|is undefined/i.test(
    `${primaryException.exceptionType} ${primaryException.errorMessage}`,
  )) {
    const target = pickPrimaryTargetExpression(suspiciousExpressions, primaryException.errorMessage);
    lines.push(
      `Unguarded null/undefined access along \`${target}\`: an intermediate object or argument was null/undefined at runtime without a pre-condition check or null-conditional guard.`,
    );
  } else if (/Sequence contains no elements|Sequence contains more than one element/i.test(primaryException.errorMessage)) {
    lines.push(
      `Unsafe LINQ single-element expectation (\`.First()\` / \`.Single()\`) threw because the query/collection cardinality did not match.`,
    );
  } else if (/KeyNotFoundException|given key .* was not present/i.test(`${primaryException.exceptionType} ${primaryException.errorMessage}`)) {
    lines.push(
      `Direct dictionary indexer lookup failed because the requested key was missing from the map without a \`TryGetValue\` guard.`,
    );
  } else if (/ArgumentOutOfRangeException|IndexOutOfRangeException|RangeError/i.test(primaryException.exceptionType)) {
    lines.push(
      `Boundary violation: an index, substring slice, or collection offset exceeded the actual length of the buffer/collection.`,
    );
  }

  if (suspiciousExpressions.length > 0) {
    lines.push(`Suspicious expressions detected: ${suspiciousExpressions.map((e) => `\`${e}\``).join(", ")}.`);
  }

  return lines.join(" ");
}

/**
 * Generates an actionable, language-tailored code fix snippet grounded in the error and crash line.
 */
function buildDefensiveFix(params: {
  runtime: "dotnet" | "node" | "sql" | "mixed";
  primaryException: ParsedExceptionHeader;
  sqlMeta: ParsedSqlMetadata | undefined;
  primaryFrame: StackFrame | undefined;
  codeContext: CodeContextWindow | undefined;
  suspiciousExpressions: string[];
  hasNodeRuntime?: boolean;
  hasDotnetRuntime?: boolean;
}): string {
  const {
    runtime,
    primaryException,
    sqlMeta,
    primaryFrame,
    codeContext,
    suspiciousExpressions,
    hasNodeRuntime,
    hasDotnetRuntime,
  } = params;

  const isNodeSide =
    primaryFrame?.runtime === "node" ||
    (runtime === "node" && primaryFrame?.runtime !== "dotnet") ||
    (runtime === "mixed" && Boolean(hasNodeRuntime) && !hasDotnetRuntime && primaryFrame?.runtime !== "dotnet");
  const isPostgres = sqlMeta?.engine === "postgres";

  const crashCode = codeContext?.lines.find((l) => l.isCrashLine)?.code.trim() ?? "";
  const primaryExpr = pickPrimaryTargetExpression(suspiciousExpressions, primaryException.errorMessage);
  const { methodName } = deriveTargetSymbol(primaryFrame);

  // 1. SQL-specific fixes
  if (sqlMeta) {
    const table = sqlMeta.tableName ?? (isPostgres ? "public.target_table" : "dbo.TargetTable");
    const col = sqlMeta.columnName ?? "target_column";
    const constraint = sqlMeta.constraintName ?? "ux_target_key";

    switch (sqlMeta.code) {
      case "8152":
      case "22001": {
        if (isNodeSide) {
          return [
            `// 1) Guard & normalize input length before executing SQL against ${table}.${col}`,
            `const MAX_${col.toUpperCase().replace(/[^A-Z0-9_]/g, "_")} = 60;`,
            `function sanitizeField(value: string | null | undefined, maxLen: number): string {`,
            `  const normalized = (value ?? "").replace(/[\\u0000-\\u001F\\u007F]/g, "").trim();`,
            `  return normalized.length > maxLen ? normalized.slice(0, maxLen) : normalized;`,
            `}`,
            `const safeValue = sanitizeField(${primaryExpr}, MAX_${col.toUpperCase().replace(/[^A-Z0-9_]/g, "_")});`,
            ``,
            `-- 2) Verify column size in DB`,
            isPostgres
              ? `ALTER TABLE ${table} ALTER COLUMN ${col} TYPE varchar(120);`
              : `SELECT CHARACTER_MAXIMUM_LENGTH FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = '${table.split(".").pop()}' AND COLUMN_NAME = '${col}';`,
          ].join("\n");
        }
        return [
          `// 1) Sanitize & truncate parameter before Dapper/SQL execution for ${table}.${col}`,
          `const int maxColumnLength = 60;`,
          `static string SanitizeForColumn(string? rawValue, int maxLength)`,
          `{`,
          `    if (string.IsNullOrWhiteSpace(rawValue)) return string.Empty;`,
          `    var cleaned = rawValue.Trim();`,
          `    return cleaned.Length <= maxLength ? cleaned : cleaned[..maxLength];`,
          `}`,
          `var safeParam = SanitizeForColumn(${primaryExpr}, maxColumnLength);`,
          ``,
          `-- 2) Verify target column capacity in SQL Server`,
          `SELECT CHARACTER_MAXIMUM_LENGTH FROM INFORMATION_SCHEMA.COLUMNS`,
          `WHERE TABLE_NAME = '${table.split(".").pop()}' AND COLUMN_NAME = '${col}';`,
        ].join("\n");
      }

      case "2627":
      case "2601":
      case "23505": {
        if (isPostgres || isNodeSide) {
          return [
            `-- Make write idempotent using PostgreSQL ON CONFLICT for constraint ${constraint}`,
            `INSERT INTO ${table} (id, ${col})`,
            `VALUES ($1, $2)`,
            `ON CONFLICT ON CONSTRAINT ${constraint} DO UPDATE`,
            `SET ${col} = EXCLUDED.${col};`,
            ``,
            `// Application-level duplicate check (${isNodeSide ? "TypeScript" : "C#"})`,
            ...(isNodeSide
              ? [
                  `try {`,
                  `  await db.query(sql, params);`,
                  `} catch (err: unknown) {`,
                  `  if (typeof err === "object" && err !== null && "code" in err && (err as { code?: string }).code === "23505") {`,
                  `    throw new Error(\`Duplicate key conflict on ${constraint} in ${table}\`);`,
                  `  }`,
                  `  throw err;`,
                  `}`,
                ]
              : [
                  `catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UniqueViolation)`,
                  `{`,
                  `    throw new InvalidOperationException($"Duplicate record blocked by ${constraint} on ${table}.", ex);`,
                  `}`,
                ]),
          ].join("\n");
        }
        return [
          `-- Use idempotent MERGE with HOLDLOCK in SQL Server to avoid ${sqlMeta.code} race conditions`,
          `MERGE INTO ${table} WITH (HOLDLOCK) AS target`,
          `USING (SELECT @Id AS Id, @Value AS ${col}) AS source`,
          `   ON target.Id = source.Id`,
          `WHEN MATCHED THEN UPDATE SET target.${col} = source.${col}`,
          `WHEN NOT MATCHED THEN INSERT (Id, ${col}) VALUES (source.Id, source.${col});`,
          ``,
          `// Catch duplicate key explicitly in C#`,
          `catch (SqlException ex) when (ex.Number is 2627 or 2601)`,
          `{`,
          `    throw new InvalidOperationException($"Duplicate key violation on ${constraint} (${table}).", ex);`,
          `}`,
        ].join("\n");
      }

      case "547":
      case "23503": {
        return [
          `-- Validate parent reference exists before writing to ${table} (constraint: ${constraint})`,
          ...(isNodeSide
            ? [
                `const parentCheck = await db.query("SELECT 1 FROM parent_table WHERE id = $1", [parentId]);`,
                `if (parentCheck.rowCount === 0) {`,
                `  throw new Error(\`Missing parent reference required by ${constraint} on ${table}\`);`,
                `}`,
              ]
            : [
                `var parentExists = await _connection.ExecuteScalarAsync<int>(`,
                `    new CommandDefinition("SELECT COUNT(1) FROM dbo.ParentTable WHERE Id = @ParentId", new { ParentId = parentId }, cancellationToken: ct));`,
                `if (parentExists == 0)`,
                `    throw new InvalidOperationException($"Foreign key prerequisite missing for ${constraint} on ${table}.");`,
              ]),
        ].join("\n");
      }

      case "515":
      case "23502": {
        if (isNodeSide) {
          return [
            `// Enforce non-null value for required column ${table}.${col} before SQL execution`,
            `if (payload.${col} === null || payload.${col} === undefined || String(payload.${col}).trim() === "") {`,
            `  throw new Error("Required field '${col}' cannot be null or empty.");`,
            `}`,
          ].join("\n");
        }
        return [
          `// Validate required parameter for NOT NULL column ${table}.${col} before DB command`,
          `ArgumentException.ThrowIfNullOrWhiteSpace(Convert.ToString(${primaryExpr}), "${col}");`,
          `// Ensure parameter object passes a concrete non-null value to ${methodName}`,
        ].join("\n");
      }

      case "1205":
      case "40P01": {
        if (isNodeSide) {
          return [
            `// Retry transient PostgreSQL/SQL deadlock (${sqlMeta.code}) with exponential backoff + jitter`,
            `async function executeWithDeadlockRetry<T>(fn: () => Promise<T>, maxAttempts = 3): Promise<T> {`,
            `  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {`,
            `    try {`,
            `      return await fn();`,
            `    } catch (err: unknown) {`,
            `      const code = (err as { code?: string; number?: number })?.code ?? String((err as { number?: number })?.number ?? "");`,
            `      const isDeadlock = code === "40P01" || code === "1205";`,
            `      if (!isDeadlock || attempt === maxAttempts) throw err;`,
            `      await new Promise((r) => setTimeout(r, 50 * Math.pow(2, attempt - 1)));`,
            `    }`,
            `  }`,
            `  throw new Error("Unreachable deadlock retry state");`,
            `}`,
          ].join("\n");
        }
        return [
          `// Retry transient deadlock (${sqlMeta.code}) with consistent lock ordering and short transaction scope`,
          `const int maxAttempts = 3;`,
          `for (var attempt = 1; attempt <= maxAttempts; attempt++)`,
          `{`,
          `    try`,
          `    {`,
          `        return await _connection.ExecuteAsync(new CommandDefinition(sql, parameters, commandTimeout: 30, cancellationToken: ct));`,
          `    }`,
          `    catch (${isPostgres ? "PostgresException ex" : "SqlException ex"}) when (${isPostgres ? 'ex.SqlState == "40P01"' : "ex.Number == 1205"} && attempt < maxAttempts)`,
          `    {`,
          `        await Task.Delay(TimeSpan.FromMilliseconds(50 * Math.Pow(2, attempt - 1)), ct);`,
          `    }`,
          `}`,
        ].join("\n");
      }

      case "208":
      case "42P01":
      case "42703": {
        return [
          `-- Verify schema qualification and pending migrations for ${table}${sqlMeta.columnName ? `.${col}` : ""}`,
          isPostgres
            ? `SELECT table_schema, table_name, column_name FROM information_schema.columns WHERE table_name = '${table.split(".").pop()}';`
            : `SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = '${table.split(".").pop()}';`,
        ].join("\n");
      }

      case "-2": {
        return [
          `// Bound execution with explicit CommandDefinition timeout, CancellationToken, and SARGable indexed predicates`,
          `var cmd = new CommandDefinition(`,
          `    commandText: sql,`,
          `    parameters: parameters,`,
          `    commandTimeout: 30,`,
          `    cancellationToken: ct);`,
          `await _connection.ExecuteAsync(cmd);`,
          `-- Also inspect execution plan and ensure WHERE/JOIN columns have covering indexes without SELECT *`,
        ].join("\n");
      }
    }
  }

  // 2. Application-level runtime fixes (NullReference, TypeError, LINQ, Dictionary, Index/Substring)
  const combinedErr = `${primaryException.exceptionType} ${primaryException.errorMessage}`;

  if (/NullReferenceException|Cannot read properties of (?:null|undefined)/i.test(combinedErr)) {
    if (isNodeSide) {
      const segments = primaryExpr.split(".");
      const rootVar = segments[0] || "input";
      const safeChain = segments.join("?.");
      return [
        `// Guard against null/undefined before dereferencing ${primaryExpr}`,
        crashCode ? `// Original crash line: ${crashCode}` : "",
        `if (!${rootVar}) {`,
        `  throw new Error("${rootVar} is required in ${methodName}");`,
        `}`,
        `const resolvedValue = ${safeChain};`,
        `if (resolvedValue === undefined || resolvedValue === null) {`,
        `  throw new Error("Missing required property along ${primaryExpr}");`,
        `}`,
      ]
        .filter(Boolean)
        .join("\n");
    }

    const segments = primaryExpr.split(".");
    const rootVar = segments[0] || "input";
    const safeChain = segments.join("?.");
    return [
      `// Guard against null dereference on ${primaryExpr}`,
      crashCode ? `// Original crash line: ${crashCode}` : "",
      `ArgumentNullException.ThrowIfNull(${rootVar});`,
      `var safeValue = ${safeChain};`,
      `if (safeValue is null)`,
      `{`,
      `    throw new InvalidOperationException("Required nested property along '${primaryExpr}' was null in ${methodName}.");`,
      `}`,
    ]
      .filter(Boolean)
      .join("\n");
  }

  if (/Sequence contains no elements|Sequence contains more than one element/i.test(combinedErr)) {
    const baseChain = crashCode
      ? crashCode.replace(/\.First\(/g, ".FirstOrDefault(").replace(/\.Single\(/g, ".FirstOrDefault(")
      : `var match = items.FirstOrDefault();`;
    return [
      `// Replace throwing .First()/.Single() with .FirstOrDefault() and explicit null check`,
      baseChain,
      `if (match is null)`,
      `{`,
      `    throw new InvalidOperationException("Expected matching record was not found in ${methodName}.");`,
      `}`,
    ].join("\n");
  }

  if (/KeyNotFoundException|given key .* was not present/i.test(combinedErr)) {
    const indexerExpr = suspiciousExpressions.find((e) => /\[.+\]/.test(e));
    const dictName = indexerExpr ? indexerExpr.split("[")[0] : "lookup";
    const keyExpr = indexerExpr?.match(/\[([^\]]+)\]/)?.[1] ?? "key";
    return [
      `// Replace unsafe indexer ${dictName}[${keyExpr}] with TryGetValue`,
      `if (!${dictName}.TryGetValue(${keyExpr}, out var entry))`,
      `{`,
      `    throw new InvalidOperationException($"Key '{${keyExpr}}' was not found in ${dictName}.");`,
      `}`,
    ].join("\n");
  }

  if (/ArgumentOutOfRangeException|IndexOutOfRangeException|RangeError/i.test(combinedErr)) {
    if (isNodeSide) {
      return [
        `// Validate bounds before indexing/slicing in ${methodName}`,
        crashCode ? `// Original crash line: ${crashCode}` : "",
        `if (!Array.isArray(items) || index < 0 || index >= items.length) {`,
        `  throw new RangeError(\`Index \${index} out of bounds for length \${items?.length ?? 0}\`);`,
        `}`,
      ]
        .filter(Boolean)
        .join("\n");
    }
    return [
      `// Validate string/collection length before Substring or indexing in ${methodName}`,
      crashCode ? `// Original crash line: ${crashCode}` : "",
      `static string SafeSlice(string? value, int start, int length)`,
      `{`,
      `    if (string.IsNullOrEmpty(value) || start >= value.Length) return string.Empty;`,
      `    var available = Math.Min(length, value.Length - start);`,
      `    return value.Substring(start, available);`,
      `}`,
    ]
      .filter(Boolean)
      .join("\n");
  }

  // Generic tailored defensive guard
  if (isNodeSide) {
    return [
      `// Wrap ${methodName} with explicit precondition validation and contextual error handling`,
      `if (${primaryExpr.split(".")[0]} == null) {`,
      `  throw new Error("${methodName}: required input '${primaryExpr.split(".")[0]}' cannot be null or undefined.");`,
      `}`,
    ].join("\n");
  }

  return [
    `// Add explicit guard clauses and structured error context inside ${methodName}`,
    `ArgumentNullException.ThrowIfNull(${primaryExpr.split(".")[0]});`,
  ].join("\n");
}

/**
 * Generates a complete, runnable xUnit or Vitest unit test covering the failure mode.
 */
function buildUnitTestSuggestion(params: {
  runtime: "dotnet" | "node" | "sql" | "mixed";
  primaryException: ParsedExceptionHeader;
  sqlMeta: ParsedSqlMetadata | undefined;
  primaryFrame: StackFrame | undefined;
  suspiciousExpressions: string[];
  hasNodeRuntime?: boolean;
  hasDotnetRuntime?: boolean;
}): { framework: "xUnit" | "Vitest"; code: string } {
  const { runtime, primaryException, sqlMeta, primaryFrame, suspiciousExpressions, hasNodeRuntime, hasDotnetRuntime } = params;

  // Prompt rule: `xUnit` for .NET/SQL Server or `Vitest` for Node/TS
  let framework: "xUnit" | "Vitest";
  if (runtime === "node") {
    framework = "Vitest";
  } else if (runtime === "dotnet") {
    framework = "xUnit";
  } else if (runtime === "mixed") {
    if (primaryFrame?.runtime === "node") framework = "Vitest";
    else if (primaryFrame?.runtime === "dotnet") framework = "xUnit";
    else framework = hasNodeRuntime && !hasDotnetRuntime ? "Vitest" : "xUnit";
  } else {
    // Pure SQL
    framework = "xUnit";
  }

  const { className, methodName } = deriveTargetSymbol(primaryFrame);
  const pascalClass = toPascalCase(className);
  const pascalMethod = toPascalCase(methodName);
  const primaryExpr = pickPrimaryTargetExpression(suspiciousExpressions, primaryException.errorMessage);

  if (framework === "Vitest") {
    if (sqlMeta) {
      const col = sqlMeta.columnName ?? "description";
      if (sqlMeta.code === "22001" || sqlMeta.code === "8152") {
        return {
          framework: "Vitest",
          code: [
            `import { describe, it, expect } from "vitest";`,
            ``,
            `function normalizeForSqlColumn(value: string | null | undefined, maxLength: number): string {`,
            `  const clean = (value ?? "").trim();`,
            `  return clean.length > maxLength ? clean.slice(0, maxLength) : clean;`,
            `}`,
            ``,
            `describe("${className}.${methodName} SQL ${sqlMeta.code} truncation guard", () => {`,
            `  it("truncates oversized '${col}' values cleanly to prevent error ${sqlMeta.code}", () => {`,
            `    const oversized = "X".repeat(120);`,
            `    const sanitized = normalizeForSqlColumn(oversized, 60);`,
            `    expect(sanitized.length).toBe(60);`,
            `  });`,
            `});`,
          ].join("\n"),
        };
      }

      return {
        framework: "Vitest",
        code: [
          `import { describe, it, expect } from "vitest";`,
          ``,
          `function mapDatabaseError(err: { code?: string; constraint?: string }): Error {`,
          `  if (err.code === "${sqlMeta.code}") {`,
          `    return new Error(\`Handled SQL ${sqlMeta.code} (${sqlMeta.title}) on \${err.constraint ?? "${sqlMeta.constraintName ?? "constraint"}"}\`);`,
          `  }`,
          `  return new Error("Unexpected database failure");`,
          `}`,
          ``,
          `describe("${className}.${methodName} SQL ${sqlMeta.code} resilience", () => {`,
          `  it("translates SQL error ${sqlMeta.code} (${sqlMeta.title}) into a controlled domain error", () => {`,
          `    const mapped = mapDatabaseError({ code: "${sqlMeta.code}", constraint: "${sqlMeta.constraintName ?? "ux_constraint"}" });`,
          `    expect(mapped.message).toContain("Handled SQL ${sqlMeta.code}");`,
          `  });`,
          `});`,
        ].join("\n"),
      };
    }

    const rawProp = primaryExpr.split(".").pop() || "value";
    const propName = sanitizeIdentifier(rawProp, "value");
    return {
      framework: "Vitest",
      code: [
        `import { describe, it, expect } from "vitest";`,
        ``,
        `function readSafe${toPascalCase(propName)}(input: { ${propName}?: string | null } | null | undefined): string {`,
        `  if (!input?.${propName}) {`,
        `    throw new Error("${methodName}: missing required '${propName}'");`,
        `  }`,
        `  return input.${propName}.trim();`,
        `}`,
        ``,
        `describe("${className}.${methodName} regression", () => {`,
        `  it("rejects null or undefined input cleanly instead of throwing ${primaryException.exceptionType}", () => {`,
        `    expect(() => readSafe${toPascalCase(propName)}(null)).toThrow("${methodName}: missing required '${propName}'");`,
        `    expect(() => readSafe${toPascalCase(propName)}({})).toThrow("${methodName}: missing required '${propName}'");`,
        `  });`,
        ``,
        `  it("returns trimmed value when valid input is supplied", () => {`,
        `    expect(readSafe${toPascalCase(propName)}({ ${propName}: "  ok  " })).toBe("ok");`,
        `  });`,
        `});`,
      ].join("\n"),
    };
  }

  // xUnit test generation
  if (sqlMeta) {
    if (sqlMeta.code === "8152" || sqlMeta.code === "22001") {
      const col = sqlMeta.columnName ?? "B1_DESC";
      return {
        framework: "xUnit",
        code: [
          `using System;`,
          `using Xunit;`,
          ``,
          `namespace ErrorAutopsy.Tests;`,
          ``,
          `public class ${pascalClass}Tests`,
          `{`,
          `    private static string TruncateForColumn(string? value, int maxLength)`,
          `    {`,
          `        if (string.IsNullOrWhiteSpace(value)) return string.Empty;`,
          `        var trimmed = value.Trim();`,
          `        return trimmed.Length <= maxLength ? trimmed : trimmed[..maxLength];`,
          `    }`,
          ``,
          `    [Fact]`,
          `    public void ${pascalMethod}_When${toPascalCase(col)}ExceedsLimit_TruncatesSafely()`,
          `    {`,
          `        var oversized = new string('A', 150);`,
          `        var safeValue = TruncateForColumn(oversized, 60);`,
          `        Assert.Equal(60, safeValue.Length);`,
          `    }`,
          `}`,
        ].join("\n"),
      };
    }

    return {
      framework: "xUnit",
      code: [
        `using System;`,
        `using Xunit;`,
        ``,
        `namespace ErrorAutopsy.Tests;`,
        ``,
        `public class ${pascalClass}Tests`,
        `{`,
        `    private static InvalidOperationException MapSqlError(string errorCode)`,
        `    {`,
        `        return errorCode switch`,
        `        {`,
        `            "${sqlMeta.code}" => new InvalidOperationException("Handled SQL error ${sqlMeta.code}: ${sqlMeta.title}"),`,
        `            _ => new InvalidOperationException("Unhandled SQL error")`,
        `        };`,
        `    }`,
        ``,
        `    [Fact]`,
        `    public void ${pascalMethod}_WhenSqlError${sqlMeta.code.replace("-", "Neg")}Occurs_MapsToControlledException()`,
        `    {`,
        `        var ex = MapSqlError("${sqlMeta.code}");`,
        `        Assert.Contains("${sqlMeta.code}", ex.Message);`,
        `    }`,
        `}`,
      ].join("\n"),
    };
  }

  const exceptionSuffix = sanitizeIdentifier(
    primaryException.exceptionType.split(".").pop() ?? "Exception",
    "Exception",
  );
  return {
    framework: "xUnit",
    code: [
      `using System;`,
      `using Xunit;`,
      ``,
      `namespace ErrorAutopsy.Tests;`,
      ``,
      `public class ${pascalClass}Tests`,
      `{`,
      `    private static string Guarded${pascalMethod}(string? input)`,
      `    {`,
      `        ArgumentNullException.ThrowIfNull(input);`,
      `        return input.Trim();`,
      `    }`,
      ``,
      `    [Fact]`,
      `    public void ${pascalMethod}_WhenInputIsNull_ThrowsArgumentNullExceptionInsteadOf${exceptionSuffix}()`,
      `    {`,
      `        Assert.Throws<ArgumentNullException>(() => Guarded${pascalMethod}(null));`,
      `    }`,
      ``,
      `    [Fact]`,
      `    public void ${pascalMethod}_WhenInputIsValid_Succeeds()`,
      `    {`,
      `        var result = Guarded${pascalMethod}("  valid  ");`,
      `        Assert.Equal("valid", result);`,
      `    }`,
      `}`,
    ].join("\n"),
  };
}

/**
 * Parses a raw stack trace string into exception headers, SQL metadata, and stack frames.
 */
function parseStackTrace(rawStackTrace: string): {
  exceptionChain: ParsedExceptionHeader[];
  frames: StackFrame[];
  inspectedProps: InspectedErrorProperties;
} {
  const rawLines = rawStackTrace.split(/\r?\n/);
  const exceptionChain: ParsedExceptionHeader[] = [];
  const frames: StackFrame[] = [];
  const inspectedProps: InspectedErrorProperties = {};

  let insideInspectBlock = false;
  let expectingMessageContinuation = false;

  const processLine = (line: string): void => {
    const trimmed = line.trim();
    if (!trimmed) {
      expectingMessageContinuation = false;
      return;
    }

    // Handle .NET inline or prefixed inner exception markers `--->` (including `AggregateException` `(Inner Exception #0) ... <---`)
    if (trimmed.includes("--->")) {
      const segments = trimmed.split(/\s*--->\s*/);
      for (let i = 0; i < segments.length; i += 1) {
        let seg = segments[i].trim();
        seg = seg
          .replace(/^\(Inner Exception #\d+\)\s*/i, "")
          .replace(/\s*<---\s*$/, "")
          .trim();
        if (!seg) continue;
        const header = parseExceptionHeaderLine(seg, i > 0 || exceptionChain.length > 0);
        if (header) {
          exceptionChain.push(header);
          expectingMessageContinuation = true;
        }
      }
      return;
    }

    // .NET stack trace boundary markers
    if (
      /^---\s*End of (?:inner exception )?stack trace/i.test(trimmed) ||
      /^---\s*End of stack trace from previous location/i.test(trimmed)
    ) {
      expectingMessageContinuation = false;
      return;
    }

    // Inside Node `util.inspect` trailing `{ code: '...', ... }` error object block
    if (insideInspectBlock) {
      if (trimmed === "}" || trimmed === "},") {
        insideInspectBlock = false;
        return;
      }
      const strProp = trimmed.match(/^([A-Za-z_]\w*)\s*:\s*['"]([^'"]*)['"]\s*,?$/);
      if (strProp) {
        const [, key, val] = strProp;
        if (key === "code") inspectedProps.code = val;
        else if (key === "detail") inspectedProps.detail = val;
        else if (key === "table") inspectedProps.table = val;
        else if (key === "column") inspectedProps.column = val;
        else if (key === "constraint") inspectedProps.constraint = val;
        else if (key === "schema") inspectedProps.schema = val;
        else if (key === "severity") inspectedProps.severity = val;
        return;
      }
      const numProp = trimmed.match(/^([A-Za-z_]\w*)\s*:\s*(-?\d+)\s*,?$/);
      if (numProp) {
        const [, key, val] = numProp;
        if (key === "number") inspectedProps.number = val;
        return;
      }
      return;
    }

    // Try parsing SQL procedure / PL/pgSQL frame before exception headers
    const sqlFrame = tryParseSqlFrame(line);
    if (sqlFrame) {
      frames.push(sqlFrame);
      // If this line is a `Msg NNN, Level ...` header, also record exception header
      if (/^Msg\s+-?\d+/i.test(trimmed)) {
        const msgHeader = parseExceptionHeaderLine(trimmed, exceptionChain.length > 0);
        if (msgHeader) {
          exceptionChain.push(msgHeader);
          expectingMessageContinuation = true;
        }
      } else {
        expectingMessageContinuation = false;
      }
      return;
    }

    // Try parsing .NET stack frame, then Node stack frame
    if (/^\s*at\s+/.test(line)) {
      expectingMessageContinuation = false;
      const { opensInspectBlock } = stripNodeInspectBrace(trimmed);
      if (opensInspectBlock) {
        insideInspectBlock = true;
      }

      const dotnetFrame = tryParseDotnetFrame(line);
      if (dotnetFrame) {
        frames.push(dotnetFrame);
        return;
      }

      const nodeFrame = tryParseNodeFrame(line);
      if (nodeFrame) {
        frames.push(nodeFrame);
        return;
      }

      frames.push({
        raw: line,
        runtime: "unknown",
        method: trimmed.replace(/^at\s+/, ""),
        existsLocally: false,
      });
      return;
    }

    // Standalone `{` opening Node util.inspect block
    if (trimmed === "{" && frames.length > 0) {
      insideInspectBlock = true;
      expectingMessageContinuation = false;
      return;
    }

    // Try parsing exception header line
    const header = parseExceptionHeaderLine(trimmed, exceptionChain.length > 0);
    if (header) {
      exceptionChain.push(header);
      expectingMessageContinuation = true;
      return;
    }

    // Continuation lines of a multi-line exception message (e.g., `DETAIL: ...` or `The statement has been terminated.`)
    if (expectingMessageContinuation && exceptionChain.length > 0) {
      const current = exceptionChain[exceptionChain.length - 1];
      current.errorMessage = current.errorMessage
        ? `${current.errorMessage} ${trimmed}`
        : trimmed;
    }
  };

  for (const line of rawLines) {
    processLine(line);
  }

  return { exceptionChain, frames, inspectedProps };
}

/**
 * Determines the overall runtime category across parsed frames, exception headers, and SQL metadata.
 */
function determineOverallRuntime(
  frames: StackFrame[],
  exceptionChain: ParsedExceptionHeader[],
  sqlMeta: ParsedSqlMetadata | undefined,
): "dotnet" | "node" | "sql" | "mixed" {
  const frameRuntimes = new Set<"dotnet" | "node" | "sql">();
  for (const frame of frames) {
    if (frame.runtime === "dotnet" || frame.runtime === "node" || frame.runtime === "sql") {
      frameRuntimes.add(frame.runtime);
    }
  }

  if (frameRuntimes.size > 1) {
    return "mixed";
  }
  if (frameRuntimes.size === 1) {
    const only = [...frameRuntimes][0];
    if (only) {
      return only;
    }
  }

  const headerRuntimes = new Set<"dotnet" | "node" | "sql">();
  for (const header of exceptionChain) {
    if (header.runtimeHint !== "unknown") {
      headerRuntimes.add(header.runtimeHint);
    }
  }
  if (headerRuntimes.size > 1) {
    return "mixed";
  }
  if (headerRuntimes.size === 1) {
    const only = [...headerRuntimes][0];
    if (only) {
      return only;
    }
  }

  return sqlMeta ? "sql" : "node";
}

/**
 * Performs a complete stack trace autopsy across .NET, Node/TypeScript, and SQL Server/PostgreSQL,
 * correlating frames to local source files and synthesizing a surgical fix and unit test.
 */
export function performErrorAutopsy(input: ErrorAutopsyInput): ErrorAutopsyResult {
  const stackTrace = input.stackTrace ?? "";
  let validatedProjectRoot = input.projectRoot;
  if (validatedProjectRoot && validatedProjectRoot.trim().length > 0) {
    const resolvedRoot = path.resolve(validatedProjectRoot.trim());
    if (fs.existsSync(resolvedRoot) && fs.statSync(resolvedRoot).isDirectory()) {
      const realRoot = safeRealpath(resolvedRoot);
      if (path.parse(realRoot).root === realRoot) {
        throw new Error("projectRoot cannot be a filesystem root directory.");
      }
      validatedProjectRoot = realRoot;
    }
  }

  const { exceptionChain, frames, inspectedProps } = parseStackTrace(stackTrace);
  const sqlMeta = detectSqlMetadata(stackTrace, inspectedProps);

  // Correlate stack frames to local disk or projectRoot (confine to false whenever projectRoot is specified)
  const effectiveAllowArbitrary =
    input.allowArbitraryFileReads ?? (validatedProjectRoot ? false : true);
  correlateFramesLocally(frames, validatedProjectRoot, effectiveAllowArbitrary);

  // Pick first frame that exists locally, or prefer application frame (node/dotnet) over SQL context frame
  const primaryFrame =
    frames.find((f) => f.existsLocally) ??
    frames.find((f) => f.runtime === "node" || f.runtime === "dotnet") ??
    frames[0];

  // Build code context window if primaryFrame resolves to a real local file and valid line
  const contextRadius =
    typeof input.contextRadius === "number" && Number.isFinite(input.contextRadius)
      ? Math.min(50, Math.max(0, Math.floor(input.contextRadius)))
      : 7;
  const codeContext =
    primaryFrame?.existsLocally &&
    primaryFrame.resolvedPath &&
    primaryFrame.line !== undefined
      ? buildCodeContextWindow(primaryFrame.resolvedPath, primaryFrame.line, contextRadius)
      : undefined;

  // Choose primary exception (prefer innermost exception in `--->` chains, or synthesize from SQL/first line)
  const fallbackFirstLine =
    stackTrace
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l.length > 0) ?? "";

  const primaryException: ParsedExceptionHeader =
    exceptionChain[exceptionChain.length - 1] ?? {
      exceptionType: sqlMeta
        ? sqlMeta.engine === "sqlserver"
          ? `SqlServerError (${sqlMeta.code})`
          : `PostgresError (${sqlMeta.code})`
        : "UnknownException",
      errorMessage: fallbackFirstLine || "No exception message found in stack trace.",
      runtimeHint: sqlMeta ? "sql" : "unknown",
      isInner: false,
    };

  // Refine SQL exception messages when Msg line only carried procedure header and body followed
  if (
    sqlMeta &&
    /^Msg\s+-?\d+/i.test(primaryException.errorMessage) &&
    exceptionChain.length === 1
  ) {
    const bodyLines = stackTrace
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !/^Msg\s+-?\d+/i.test(l));
    if (bodyLines.length > 0) {
      primaryException.errorMessage = bodyLines.join(" ");
    }
  }

  const runtime = determineOverallRuntime(frames, exceptionChain, sqlMeta);
  const hasNodeRuntime =
    frames.some((f) => f.runtime === "node") ||
    exceptionChain.some((e) => e.runtimeHint === "node");
  const hasDotnetRuntime =
    frames.some((f) => f.runtime === "dotnet") ||
    exceptionChain.some((e) => e.runtimeHint === "dotnet");

  const suspiciousExpressions = extractSuspiciousExpressions(
    codeContext,
    primaryException.errorMessage,
    sqlMeta,
  );

  const rootCause = buildRootCause({
    runtime,
    exceptionChain,
    primaryException,
    sqlMeta,
    primaryFrame,
    codeContext,
    suspiciousExpressions,
  });

  const defensiveFix = buildDefensiveFix({
    runtime,
    primaryException,
    sqlMeta,
    primaryFrame,
    codeContext,
    suspiciousExpressions,
    hasNodeRuntime,
    hasDotnetRuntime,
  });

  const unitTestSuggestion = buildUnitTestSuggestion({
    runtime,
    primaryException,
    sqlMeta,
    primaryFrame,
    suspiciousExpressions,
    hasNodeRuntime,
    hasDotnetRuntime,
  });

  return {
    runtime,
    exceptionType: primaryException.exceptionType,
    errorMessage: primaryException.errorMessage,
    ...(sqlMeta ? { sqlErrorCode: sqlMeta.code, sqlDiagnosis: sqlMeta.diagnosis } : {}),
    frames,
    ...(primaryFrame ? { primaryFrame } : {}),
    ...(codeContext ? { codeContext } : {}),
    suspiciousExpressions,
    rootCause,
    defensiveFix,
    unitTestSuggestion,
  };
}
