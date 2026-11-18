export type SqlDialect = "postgres" | "sqlserver" | "auto";

export interface SqlIssue {
  id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  category:
    | "NON_SARGABLE_PREDICATE"
    | "LEADING_WILDCARD_LIKE"
    | "SELECT_STAR_OVERHEAD"
    | "UNINDEXED_FILTER_OR_JOIN"
    | "UNINDEXED_SORT"
    | "SUBQUERY_OR_NOT_IN_RISK"
    | "MISSING_PAGINATION_LIMIT";
  title: string;
  fragment: string;
  impact: string;
  fixExplanation: string;
}

export interface RecommendedIndex {
  table: string;
  alias?: string;
  columns: Array<{
    column: string;
    role: "EQUALITY" | "JOIN" | "RANGE" | "SORT" | "GIN_TRGM";
    direction?: "ASC" | "DESC";
  }>;
  indexName: string;
  postgresDdl: string;
  sqlServerDdl: string;
  rationale: string;
}

export interface SqlSurgeonInput {
  query: string;
  dialect?: SqlDialect;
}

export interface SqlSurgeonResult {
  detectedDialect: "postgres" | "sqlserver";
  healthScore: number;
  tablesDetected: Array<{ table: string; alias: string }>;
  issues: SqlIssue[];
  rewrittenQuery: string;
  recommendedIndexes: RecommendedIndex[];
  indexScript: string;
}

type TokenType =
  | "whitespace"
  | "comment"
  | "string"
  | "quoted_ident"
  | "number"
  | "param"
  | "word"
  | "op"
  | "punct";

interface SqlToken {
  type: TokenType;
  raw: string;
  upper: string;
  value: string;
  start: number;
  end: number;
}

interface TableEntry {
  table: string;
  shortName: string;
  alias: string;
  key: string;
  isCte: boolean;
}

interface ColumnRef {
  qualifier?: string;
  column: string;
  raw: string;
}

interface TextReplacement {
  start: number;
  end: number;
  replacement: string;
}

interface ColumnUsage {
  tableKey: string;
  table: string;
  alias: string;
  column: string;
  role: "EQUALITY" | "JOIN" | "RANGE" | "SORT" | "GIN_TRGM";
  direction?: "ASC" | "DESC";
  source: string;
}

interface ScopeContext {
  tables: TableEntry[];
  aliasMap: Map<string, TableEntry>;
}

interface YearMonthCandidate {
  kind: "YEAR" | "MONTH";
  col: ColumnRef;
  value: number;
  predStart: number;
  predEnd: number;
  precedingAndStart?: number;
  followingAndEnd?: number;
}

interface AnalysisContext {
  query: string;
  dialect: "postgres" | "sqlserver";
  cteNames: Set<string>;
  tablesDetected: Array<{ table: string; alias: string }>;
  tableSeenKeys: Set<string>;
  globalAliasMap: Map<string, TableEntry>;
  issues: SqlIssue[];
  issueDedupe: Set<string>;
  replacements: TextReplacement[];
  usages: ColumnUsage[];
}

const CLAUSE_STOP_KEYWORDS = new Set([
  "FROM",
  "WHERE",
  "GROUP",
  "HAVING",
  "ORDER",
  "LIMIT",
  "OFFSET",
  "FETCH",
  "UNION",
  "INTERSECT",
  "EXCEPT",
  "WINDOW",
  "FOR",
  "INTO",
  "SET",
  "VALUES",
  "RETURNING",
  "OPTION",
  "ON",
  "USING",
  "JOIN",
  "INNER",
  "LEFT",
  "RIGHT",
  "FULL",
  "CROSS",
  "NATURAL",
  "OUTER",
  "APPLY",
]);

const RESERVED_NON_ALIAS_KEYWORDS = new Set([
  ...CLAUSE_STOP_KEYWORDS,
  "AS",
  "WITH",
  "AND",
  "OR",
  "NOT",
  "NULL",
  "TRUE",
  "FALSE",
  "SELECT",
  "DISTINCT",
  "TOP",
  "NOLOCK",
  "READPAST",
  "UPDLOCK",
  "HOLDLOCK",
  "ROWLOCK",
  "TABLOCK",
  "LATERAL",
]);

const MAJOR_FORMAT_KEYWORDS = new Set([
  "SELECT",
  "DISTINCT",
  "TOP",
  "FROM",
  "WHERE",
  "AND",
  "OR",
  "NOT",
  "IN",
  "EXISTS",
  "LIKE",
  "ILIKE",
  "SIMILAR",
  "IS",
  "NULL",
  "TRUE",
  "FALSE",
  "BETWEEN",
  "GROUP",
  "BY",
  "HAVING",
  "ORDER",
  "ASC",
  "DESC",
  "NULLS",
  "FIRST",
  "LAST",
  "LIMIT",
  "OFFSET",
  "FETCH",
  "NEXT",
  "ROWS",
  "ROW",
  "ONLY",
  "WITH",
  "RECURSIVE",
  "AS",
  "JOIN",
  "INNER",
  "LEFT",
  "RIGHT",
  "FULL",
  "OUTER",
  "CROSS",
  "NATURAL",
  "APPLY",
  "ON",
  "USING",
  "UNION",
  "ALL",
  "INTERSECT",
  "EXCEPT",
  "CASE",
  "WHEN",
  "THEN",
  "ELSE",
  "END",
  "CAST",
  "CONVERT",
  "EXTRACT",
  "OVER",
  "PARTITION",
  "UPDATE",
  "DELETE",
  "SET",
  "RETURNING",
  "NOLOCK",
]);

const STRING_WRAPPER_FUNCTIONS = new Set([
  "UPPER",
  "LOWER",
  "LTRIM",
  "RTRIM",
  "BTRIM",
  "TRIM",
  "LEFT",
  "RIGHT",
  "SUBSTRING",
  "SUBSTR",
  "REPLACE",
  "CONCAT",
  "CONCAT_WS",
  "REVERSE",
  "LEN",
  "LENGTH",
  "CHAR_LENGTH",
  "DATALENGTH",
  "INITCAP",
]);

const DATE_WRAPPER_FUNCTIONS = new Set([
  "YEAR",
  "MONTH",
  "DAY",
  "DATEPART",
  "DATE_PART",
  "DATENAME",
  "EXTRACT",
  "DATE_TRUNC",
  "DATEDIFF",
  "DATEADD",
  "TO_CHAR",
  "FORMAT",
  "EOMONTH",
]);

const NULL_OR_CAST_FUNCTIONS = new Set([
  "CAST",
  "TRY_CAST",
  "CONVERT",
  "TRY_CONVERT",
  "COALESCE",
  "ISNULL",
  "NULLIF",
  "IFNULL",
  "IIF",
]);

const MATH_WRAPPER_FUNCTIONS = new Set([
  "ABS",
  "ROUND",
  "FLOOR",
  "CEILING",
  "CEIL",
  "POWER",
  "SQRT",
  "MOD",
]);

const ALL_NON_SARGABLE_FUNCTIONS = new Set([
  ...STRING_WRAPPER_FUNCTIONS,
  ...DATE_WRAPPER_FUNCTIONS,
  ...NULL_OR_CAST_FUNCTIONS,
  ...MATH_WRAPPER_FUNCTIONS,
]);

const COMPARISON_OPS = new Set(["=", "<>", "!=", "<", "<=", ">", ">="]);

const ROLE_PRIORITY: Record<RecommendedIndex["columns"][number]["role"], number> = {
  EQUALITY: 1,
  JOIN: 2,
  RANGE: 3,
  SORT: 4,
  GIN_TRGM: 5,
};

const ISSUE_SEVERITY_PENALTY: Record<SqlIssue["severity"], number> = {
  CRITICAL: 20,
  HIGH: 12,
  MEDIUM: 5,
};

/**
 * Tokenizes SQL source into whitespace, comments, string literals, quoted identifiers,
 * parameters, numbers, words, operators, and punctuation with exact source offsets.
 */
function tokenizeSql(sql: string): SqlToken[] {
  const tokens: SqlToken[] = [];
  const len = sql.length;
  let i = 0;

  while (i < len) {
    const ch = sql[i];
    const next = i + 1 < len ? sql[i + 1] : "";

    // Whitespace
    if (/\s/.test(ch)) {
      const start = i;
      while (i < len && /\s/.test(sql[i])) i++;
      const raw = sql.slice(start, i);
      tokens.push({ type: "whitespace", raw, upper: raw, value: raw, start, end: i });
      continue;
    }

    // Single-line comment --
    if (ch === "-" && next === "-") {
      const start = i;
      i += 2;
      while (i < len && sql[i] !== "\n" && sql[i] !== "\r") i++;
      const raw = sql.slice(start, i);
      tokens.push({ type: "comment", raw, upper: raw, value: raw, start, end: i });
      continue;
    }

    // Multi-line comment /* ... */
    if (ch === "/" && next === "*") {
      const start = i;
      i += 2;
      while (i < len && !(sql[i] === "*" && sql[i + 1] === "/")) i++;
      if (i < len) i += 2;
      const raw = sql.slice(start, i);
      tokens.push({ type: "comment", raw, upper: raw, value: raw, start, end: i });
      continue;
    }

    // Unicode/Escaped string literal N'...' or E'...'
    if ((ch === "N" || ch === "n" || ch === "E" || ch === "e") && next === "'") {
      const start = i;
      i += 2;
      let val = "";
      while (i < len) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          val += "'";
          i += 2;
        } else if (sql[i] === "'") {
          i++;
          break;
        } else {
          val += sql[i++];
        }
      }
      const raw = sql.slice(start, i);
      tokens.push({ type: "string", raw, upper: raw.toUpperCase(), value: val, start, end: i });
      continue;
    }

    // Standard single-quoted string literal
    if (ch === "'") {
      const start = i;
      i++;
      let val = "";
      while (i < len) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          val += "'";
          i += 2;
        } else if (sql[i] === "'") {
          i++;
          break;
        } else {
          val += sql[i++];
        }
      }
      const raw = sql.slice(start, i);
      tokens.push({ type: "string", raw, upper: raw.toUpperCase(), value: val, start, end: i });
      continue;
    }

    // Postgres dollar-quoted string $$...$$
    if (ch === "$" && next === "$") {
      const start = i;
      i += 2;
      const endIdx = sql.indexOf("$$", i);
      const bodyEnd = endIdx === -1 ? len : endIdx;
      const val = sql.slice(i, bodyEnd);
      i = endIdx === -1 ? len : endIdx + 2;
      const raw = sql.slice(start, i);
      tokens.push({ type: "string", raw, upper: raw, value: val, start, end: i });
      continue;
    }

    // SQL Server bracketed identifier [...]
    if (ch === "[") {
      const start = i;
      i++;
      let val = "";
      while (i < len) {
        if (sql[i] === "]" && sql[i + 1] === "]") {
          val += "]";
          i += 2;
        } else if (sql[i] === "]") {
          i++;
          break;
        } else {
          val += sql[i++];
        }
      }
      const raw = sql.slice(start, i);
      tokens.push({ type: "quoted_ident", raw, upper: val.toUpperCase(), value: val, start, end: i });
      continue;
    }

    // ANSI / Postgres double-quoted identifier "..."
    if (ch === '"') {
      const start = i;
      i++;
      let val = "";
      while (i < len) {
        if (sql[i] === '"' && sql[i + 1] === '"') {
          val += '"';
          i += 2;
        } else if (sql[i] === '"') {
          i++;
          break;
        } else {
          val += sql[i++];
        }
      }
      const raw = sql.slice(start, i);
      tokens.push({ type: "quoted_ident", raw, upper: val.toUpperCase(), value: val, start, end: i });
      continue;
    }

    // Backtick identifier `...`
    if (ch === "`") {
      const start = i;
      i++;
      let val = "";
      while (i < len && sql[i] !== "`") val += sql[i++];
      if (i < len) i++;
      const raw = sql.slice(start, i);
      tokens.push({ type: "quoted_ident", raw, upper: val.toUpperCase(), value: val, start, end: i });
      continue;
    }

    // Parameters: @name, $1, :name, ?
    if (ch === "@" && i + 1 < len && /[A-Za-z_@]/.test(sql[i + 1])) {
      const start = i;
      i++;
      if (sql[i] === "@") i++;
      while (i < len && /[A-Za-z0-9_]/.test(sql[i])) i++;
      const raw = sql.slice(start, i);
      tokens.push({ type: "param", raw, upper: raw.toUpperCase(), value: raw, start, end: i });
      continue;
    }

    if (ch === "$" && i + 1 < len && /[0-9]/.test(sql[i + 1])) {
      const start = i;
      i++;
      while (i < len && /[0-9]/.test(sql[i])) i++;
      const raw = sql.slice(start, i);
      tokens.push({ type: "param", raw, upper: raw, value: raw, start, end: i });
      continue;
    }

    if (ch === ":" && next !== ":" && i + 1 < len && /[A-Za-z_]/.test(sql[i + 1])) {
      const start = i;
      i++;
      while (i < len && /[A-Za-z0-9_]/.test(sql[i])) i++;
      const raw = sql.slice(start, i);
      tokens.push({ type: "param", raw, upper: raw.toUpperCase(), value: raw, start, end: i });
      continue;
    }

    if (ch === "?") {
      tokens.push({ type: "param", raw: "?", upper: "?", value: "?", start: i, end: i + 1 });
      i++;
      continue;
    }

    // Numeric literal
    if (/[0-9]/.test(ch)) {
      const start = i;
      while (i < len && /[0-9]/.test(sql[i])) i++;
      if (i < len && sql[i] === "." && i + 1 < len && /[0-9]/.test(sql[i + 1])) {
        i++;
        while (i < len && /[0-9]/.test(sql[i])) i++;
      }
      const raw = sql.slice(start, i);
      tokens.push({ type: "number", raw, upper: raw, value: raw, start, end: i });
      continue;
    }

    // Identifier / Keyword
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < len && /[A-Za-z0-9_$]/.test(sql[i])) i++;
      const raw = sql.slice(start, i);
      tokens.push({ type: "word", raw, upper: raw.toUpperCase(), value: raw, start, end: i });
      continue;
    }

    // Multi-char operators
    const two = sql.slice(i, i + 2);
    const three = sql.slice(i, i + 3);
    if (three === "#>>") {
      tokens.push({ type: "op", raw: three, upper: three, value: three, start: i, end: i + 3 });
      i += 3;
      continue;
    }
    if (
      two === "::" ||
      two === "->" ||
      two === "->>" ||
      two === "#>" ||
      two === "<>" ||
      two === "!=" ||
      two === "<=" ||
      two === ">=" ||
      two === "||" ||
      two === "!~" ||
      two === "~*"
    ) {
      tokens.push({ type: "op", raw: two, upper: two, value: two, start: i, end: i + 2 });
      i += 2;
      continue;
    }

    // Punctuation
    if ("(),.;".includes(ch)) {
      tokens.push({ type: "punct", raw: ch, upper: ch, value: ch, start: i, end: i + 1 });
      i++;
      continue;
    }

    // Single-char operators
    tokens.push({ type: "op", raw: ch, upper: ch, value: ch, start: i, end: i + 1 });
    i++;
  }

  return tokens;
}

function significantTokens(tokens: SqlToken[]): SqlToken[] {
  return tokens.filter((t) => t.type !== "whitespace" && t.type !== "comment");
}

function findMatchingParen(tokens: SqlToken[], openIdx: number): number {
  let depth = 0;
  for (let i = openIdx; i < tokens.length; i++) {
    if (tokens[i].raw === "(") depth++;
    else if (tokens[i].raw === ")") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return tokens.length - 1;
}

function isIdentToken(tok: SqlToken | undefined): boolean {
  return !!tok && (tok.type === "word" || tok.type === "quoted_ident");
}

function sliceRaw(query: string, tokens: SqlToken[], startIdx: number, endIdx: number): string {
  if (startIdx > endIdx || startIdx < 0 || endIdx >= tokens.length) return "";
  return query.slice(tokens[startIdx].start, tokens[endIdx].end).trim();
}

function stripOuterParens(tokens: SqlToken[]): SqlToken[] {
  let start = 0;
  let end = tokens.length - 1;
  while (start < end && tokens[start].raw === "(") {
    const match = findMatchingParen(tokens, start);
    if (match === end) {
      start++;
      end--;
    } else {
      break;
    }
  }
  return tokens.slice(start, end + 1);
}

/**
 * Auto-detects PostgreSQL vs SQL Server from non-string, non-comment tokens.
 */
function detectDialect(tokens: SqlToken[], explicit?: SqlDialect): "postgres" | "sqlserver" {
  if (explicit === "postgres" || explicit === "sqlserver") {
    return explicit;
  }

  let pgScore = 0;
  let mssqlScore = 0;

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    const next = tokens[i + 1];

    if (t.type === "quoted_ident") {
      if (t.raw.startsWith("[")) mssqlScore += 3;
      else if (t.raw.startsWith('"')) pgScore += 1;
      continue;
    }

    if (t.type === "string" && (t.raw.startsWith("N'") || t.raw.startsWith("n'"))) {
      mssqlScore += 2;
      continue;
    }

    if (t.type === "param" && t.raw.startsWith("$")) {
      pgScore += 3;
      continue;
    }

    if (t.type === "op") {
      if (t.raw === "::" || t.raw === "->>" || t.raw === "->" || t.raw === "||" || t.raw === "~*" || t.raw === "!~") {
        pgScore += t.raw === "::" ? 4 : 2;
      }
      continue;
    }

    if (t.type !== "word") continue;

    switch (t.upper) {
      case "TOP":
        if (i > 0 && (tokens[i - 1].upper === "SELECT" || tokens[i - 1].upper === "DISTINCT")) {
          mssqlScore += 4;
        }
        break;
      case "NOLOCK":
      case "READPAST":
      case "UPDLOCK":
      case "GETDATE":
      case "GETUTCDATE":
      case "SYSDATETIME":
      case "DATEADD":
      case "DATEDIFF":
      case "DATEPART":
      case "DATENAME":
      case "ISNULL":
      case "NVARCHAR":
      case "UNIQUEIDENTIFIER":
      case "DATETIME2":
      case "IIF":
      case "CROSS":
        if (t.upper === "CROSS" && next?.upper === "APPLY") mssqlScore += 4;
        else if (t.upper !== "CROSS") mssqlScore += 3;
        break;
      case "OUTER":
        if (next?.upper === "APPLY") mssqlScore += 4;
        break;
      case "CONVERT":
        if (next?.raw === "(") mssqlScore += 3;
        break;
      case "LEN":
        if (next?.raw === "(") mssqlScore += 2;
        break;
      case "DBO":
        if (next?.raw === ".") mssqlScore += 3;
        break;
      case "FETCH":
        if (next?.upper === "NEXT") mssqlScore += 3;
        else if (next?.upper === "FIRST") pgScore += 1;
        break;
      case "ILIKE":
      case "RETURNING":
      case "JSONB":
      case "STRING_AGG":
      case "ARRAY_AGG":
      case "DATE_TRUNC":
      case "DATE_PART":
      case "CITEXT":
        pgScore += 4;
        break;
      case "LIMIT":
        pgScore += 3;
        break;
      case "NOW":
        if (next?.raw === "(") pgScore += 2;
        break;
      case "DISTINCT":
        if (next?.upper === "ON") pgScore += 4;
        break;
      case "EXTRACT":
        if (next?.raw === "(") pgScore += 3;
        break;
      case "PUBLIC":
        if (next?.raw === ".") pgScore += 2;
        break;
    }
  }

  return mssqlScore > pgScore ? "sqlserver" : "postgres";
}

function registerTable(ctx: AnalysisContext, scope: ScopeContext, entry: TableEntry): void {
  scope.tables.push(entry);

  if (entry.alias) {
    scope.aliasMap.set(entry.alias.toLowerCase(), entry);
    ctx.globalAliasMap.set(entry.alias.toLowerCase(), entry);
  }
  scope.aliasMap.set(entry.shortName.toLowerCase(), entry);
  scope.aliasMap.set(entry.table.toLowerCase(), entry);
  if (!ctx.globalAliasMap.has(entry.shortName.toLowerCase())) {
    ctx.globalAliasMap.set(entry.shortName.toLowerCase(), entry);
  }
  if (!ctx.globalAliasMap.has(entry.table.toLowerCase())) {
    ctx.globalAliasMap.set(entry.table.toLowerCase(), entry);
  }

  if (!entry.isCte) {
    const dedupeKey = `${entry.table.toLowerCase()}::${entry.alias.toLowerCase()}`;
    if (!ctx.tableSeenKeys.has(dedupeKey)) {
      ctx.tableSeenKeys.add(dedupeKey);
      ctx.tablesDetected.push({ table: entry.table, alias: entry.alias });
    }
  }
}

function addIssue(
  ctx: AnalysisContext,
  issue: Omit<SqlIssue, "id">,
  dedupeKey?: string
): void {
  const key = dedupeKey ?? `${issue.category}::${issue.fragment.replace(/\s+/g, " ").trim().toLowerCase()}`;
  if (ctx.issueDedupe.has(key)) return;
  ctx.issueDedupe.add(key);
  const id = `SQL-${String(ctx.issues.length + 1).padStart(3, "0")}`;
  ctx.issues.push({ id, ...issue });
}

function addUsage(ctx: AnalysisContext, usage: ColumnUsage): void {
  if (!usage.table || !usage.column) return;
  ctx.usages.push(usage);
}

/**
 * Parses a multipart identifier like `dbo.orders` or `o.created_at`.
 */
function parseDottedIdent(
  tokens: SqlToken[],
  startIdx: number
): { parts: string[]; nextIdx: number; endIdx: number } | null {
  if (startIdx >= tokens.length || !isIdentToken(tokens[startIdx])) return null;
  const parts = [tokens[startIdx].value];
  let idx = startIdx + 1;
  while (idx + 1 < tokens.length && tokens[idx].raw === "." && isIdentToken(tokens[idx + 1])) {
    parts.push(tokens[idx + 1].value);
    idx += 2;
  }
  return { parts, nextIdx: idx, endIdx: idx - 1 };
}

/**
 * Checks if a token slice is purely a column reference (e.g. `col` or `o.col` or `dbo.o.col`).
 */
function parsePureColumnRef(tokens: SqlToken[]): ColumnRef | null {
  const clean = stripOuterParens(tokens);
  if (clean.length === 0) return null;
  const parsed = parseDottedIdent(clean, 0);
  if (!parsed || parsed.nextIdx !== clean.length) return null;
  // Exclude SQL boolean/null keywords
  if (
    parsed.parts.length === 1 &&
    (clean[0].upper === "TRUE" ||
      clean[0].upper === "FALSE" ||
      clean[0].upper === "NULL" ||
      clean[0].upper === "CURRENT_TIMESTAMP" ||
      clean[0].upper === "CURRENT_DATE")
  ) {
    return null;
  }
  const column = parsed.parts[parsed.parts.length - 1];
  const qualifier = parsed.parts.length > 1 ? parsed.parts.slice(0, -1).join(".") : undefined;
  return {
    qualifier,
    column,
    raw: clean.map((t) => t.raw).join(""),
  };
}

/**
 * Extracts column references contained inside an arbitrary expression slice
 * (ignoring function names, parameters, string/numeric literals, and keyword tokens).
 */
function extractColumnRefsFromExpr(tokens: SqlToken[]): ColumnRef[] {
  const refs: ColumnRef[] = [];
  let i = 0;
  while (i < tokens.length) {
    const t = tokens[i];
    if (isIdentToken(t)) {
      // Skip function calls (`FUNC(...)`) and EXTRACT unit keywords before `FROM`
      const next = tokens[i + 1];
      if (next?.raw === "(") {
        i++;
        continue;
      }
      if (
        t.type === "word" &&
        (MAJOR_FORMAT_KEYWORDS.has(t.upper) || t.upper === "YEAR" || t.upper === "MONTH" || t.upper === "DAY" || t.upper === "QUARTER" || t.upper === "INTERVAL")
      ) {
        // Could still be an unquoted column named e.g. `status` (not in keywords), whereas `DATE`/`YEAR` before `,` in DATEPART(YEAR, col) is a unit!
        if (next?.raw === "," || tokens[i - 1]?.upper === "EXTRACT" || next?.upper === "FROM") {
          i++;
          continue;
        }
        if (MAJOR_FORMAT_KEYWORDS.has(t.upper)) {
          i++;
          continue;
        }
      }

      const parsed = parseDottedIdent(tokens, i);
      if (parsed) {
        // Check if followed by `(`, meaning `schema.fn(...)` -> skip function call
        if (tokens[parsed.nextIdx]?.raw === "(") {
          i = parsed.nextIdx;
          continue;
        }
        const column = parsed.parts[parsed.parts.length - 1];
        const qualifier = parsed.parts.length > 1 ? parsed.parts.slice(0, -1).join(".") : undefined;
        refs.push({
          qualifier,
          column,
          raw: tokens
            .slice(i, parsed.nextIdx)
            .map((x) => x.raw)
            .join(""),
        });
        i = parsed.nextIdx;
        continue;
      }
    }
    i++;
  }
  return refs;
}

/**
 * Resolves a ColumnRef to its physical table entry (returning null if CTE or ambiguous).
 */
function resolveColumnTable(
  col: ColumnRef,
  scope: ScopeContext,
  ctx: AnalysisContext
): TableEntry | null {
  if (col.qualifier) {
    const qLower = col.qualifier.toLowerCase();
    const shortQ = qLower.includes(".") ? qLower.split(".").pop() ?? qLower : qLower;
    const found =
      scope.aliasMap.get(qLower) ??
      scope.aliasMap.get(shortQ) ??
      ctx.globalAliasMap.get(qLower) ??
      ctx.globalAliasMap.get(shortQ);
    if (found && !found.isCte) return found;
    return null;
  }

  const physicalTables = scope.tables.filter((t) => !t.isCte);
  if (physicalTables.length === 1) {
    return physicalTables[0];
  }
  return null;
}

/**
 * Parses a single table item inside FROM or JOIN, returning the end index consumed.
 */
function parseTableFactor(
  tokens: SqlToken[],
  startIdx: number,
  ctx: AnalysisContext,
  scope: ScopeContext,
  analyzeSubqueryFn: (subTokens: SqlToken[], parentScope: ScopeContext) => void
): number {
  let idx = startIdx;
  if (idx >= tokens.length) return idx;

  // Skip LATERAL keyword if present
  if (tokens[idx].upper === "LATERAL") idx++;
  if (idx >= tokens.length) return idx;

  // Derived table: FROM (SELECT ...) [AS] alias
  if (tokens[idx].raw === "(") {
    const closeIdx = findMatchingParen(tokens, idx);
    const inner = tokens.slice(idx + 1, closeIdx);
    analyzeSubqueryFn(inner, scope);
    idx = closeIdx + 1;
    if (idx < tokens.length && tokens[idx].upper === "AS") idx++;
    if (idx < tokens.length && isIdentToken(tokens[idx]) && !RESERVED_NON_ALIAS_KEYWORDS.has(tokens[idx].upper)) {
      idx++;
    }
    return idx;
  }

  const ident = parseDottedIdent(tokens, idx);
  if (!ident) return idx + 1;
  idx = ident.nextIdx;

  // Table-valued function: FROM dbo.SplitString(...) alias
  if (idx < tokens.length && tokens[idx].raw === "(") {
    const closeIdx = findMatchingParen(tokens, idx);
    idx = closeIdx + 1;
    if (idx < tokens.length && tokens[idx].upper === "AS") idx++;
    if (idx < tokens.length && isIdentToken(tokens[idx]) && !RESERVED_NON_ALIAS_KEYWORDS.has(tokens[idx].upper)) {
      idx++;
    }
    return idx;
  }

  const fullName = ident.parts.join(".");
  const shortName = ident.parts[ident.parts.length - 1];
  const isCte = ctx.cteNames.has(fullName.toLowerCase()) || ctx.cteNames.has(shortName.toLowerCase());

  let alias = "";
  if (idx < tokens.length && tokens[idx].upper === "AS") {
    idx++;
    if (idx < tokens.length && isIdentToken(tokens[idx]) && !RESERVED_NON_ALIAS_KEYWORDS.has(tokens[idx].upper)) {
      alias = tokens[idx].value;
      idx++;
    }
  } else if (
    idx < tokens.length &&
    isIdentToken(tokens[idx]) &&
    !RESERVED_NON_ALIAS_KEYWORDS.has(tokens[idx].upper)
  ) {
    alias = tokens[idx].value;
    idx++;
  }

  // Skip SQL Server table hints: WITH (NOLOCK) or (NOLOCK)
  if (idx < tokens.length && tokens[idx].upper === "WITH" && tokens[idx + 1]?.raw === "(") {
    idx = findMatchingParen(tokens, idx + 1) + 1;
  } else if (idx < tokens.length && tokens[idx].raw === "(") {
    const closeIdx = findMatchingParen(tokens, idx);
    const hintText = tokens
      .slice(idx + 1, closeIdx)
      .map((t) => t.upper)
      .join(" ");
    if (/\b(NOLOCK|READPAST|UPDLOCK|HOLDLOCK|ROWLOCK|TABLOCK|INDEX)\b/.test(hintText)) {
      idx = closeIdx + 1;
    }
  }

  const entry: TableEntry = {
    table: fullName,
    shortName,
    alias,
    key: `${fullName.toLowerCase()}::${alias.toLowerCase()}`,
    isCte,
  };
  registerTable(ctx, scope, entry);

  return idx;
}

/**
 * Splits a boolean expression slice into top-level predicate segments connected by AND/OR,
 * respecting parentheses and BETWEEN ... AND ... boundaries.
 */
function splitBooleanClause(
  tokens: SqlToken[]
): Array<{ connector: "START" | "AND" | "OR"; connectorTok?: SqlToken; tokens: SqlToken[] }> {
  const items: Array<{ connector: "START" | "AND" | "OR"; connectorTok?: SqlToken; tokens: SqlToken[] }> = [];
  let depth = 0;
  let inBetween = false;
  let segStart = 0;
  let currentConnector: "START" | "AND" | "OR" = "START";
  let currentConnectorTok: SqlToken | undefined;

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.raw === "(") {
      depth++;
      continue;
    }
    if (t.raw === ")") {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (depth !== 0) continue;

    if (t.upper === "BETWEEN") {
      inBetween = true;
      continue;
    }

    if (t.upper === "AND" && inBetween) {
      inBetween = false;
      continue;
    }

    if (t.upper === "AND" || t.upper === "OR") {
      items.push({
        connector: currentConnector,
        connectorTok: currentConnectorTok,
        tokens: tokens.slice(segStart, i),
      });
      currentConnector = t.upper;
      currentConnectorTok = t;
      segStart = i + 1;
    }
  }

  if (segStart < tokens.length) {
    items.push({
      connector: currentConnector,
      connectorTok: currentConnectorTok,
      tokens: tokens.slice(segStart),
    });
  }

  return items;
}

function flipOp(op: string): string {
  switch (op) {
    case ">":
      return "<";
    case ">=":
      return "<=";
    case "<":
      return ">";
    case "<=":
      return ">=";
    default:
      return op;
  }
}

function formatNumberClean(n: number): string {
  return Number.isInteger(n) ? String(n) : String(Number(n.toFixed(6)));
}

function parseNumericToken(tokens: SqlToken[]): number | null {
  if (tokens.length === 1 && tokens[0].type === "number") {
    const num = Number(tokens[0].raw);
    return Number.isFinite(num) ? num : null;
  }
  if (tokens.length === 2 && tokens[0].raw === "-" && tokens[1].type === "number") {
    const num = -Number(tokens[1].raw);
    return Number.isFinite(num) ? num : null;
  }
  return null;
}

function addOneDayIso(dateStr: string): string | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dateStr);
  if (!m) return null;
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  if (Number.isNaN(d.getTime())) return null;
  d.setUTCDate(d.getUTCDate() + 1);
  return d.toISOString().slice(0, 10);
}

function addOneMonthIso(ymStr: string): { start: string; end: string } | null {
  const m = /^(\d{4})-(\d{2})$/.exec(ymStr);
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  if (month < 1 || month > 12) return null;
  const nextYear = month === 12 ? year + 1 : year;
  const nextMonth = month === 12 ? 1 : month + 1;
  return {
    start: `${String(year).padStart(4, "0")}-${String(month).padStart(2, "0")}-01`,
    end: `${String(nextYear).padStart(4, "0")}-${String(nextMonth).padStart(2, "0")}-01`,
  };
}

/**
 * Inspects a comparison side to detect function wrapping, CAST/CONVERT/::, or arithmetic on a column.
 */
interface WrappedExprMatch {
  kind:
    | "YEAR"
    | "MONTH"
    | "DATEPART_YEAR"
    | "DATEPART_MONTH"
    | "EXTRACT_YEAR"
    | "EXTRACT_MONTH"
    | "DATE_TRUNC"
    | "UPPER_LOWER"
    | "LEFT_SUBSTRING"
    | "TRIM"
    | "CAST_CONVERT"
    | "COALESCE_ISNULL"
    | "ARITHMETIC"
    | "OTHER_FUNC";
  funcName: string;
  col: ColumnRef;
  argTokens?: SqlToken[][];
  arithmeticOp?: "+" | "-" | "*" | "/";
  arithmeticConstTokens?: SqlToken[];
  arithmeticColOnLeft?: boolean;
  fallbackTokens?: SqlToken[];
  trimUpperOrLower?: "UPPER" | "LOWER" | "TRIM";
  substrStart?: number;
  substrLen?: number;
  castTargetType?: string;
  truncUnit?: string;
}

function splitTopLevelArgs(tokens: SqlToken[]): SqlToken[][] {
  const args: SqlToken[][] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].raw === "(") depth++;
    else if (tokens[i].raw === ")") depth--;
    else if (tokens[i].raw === "," && depth === 0) {
      args.push(tokens.slice(start, i));
      start = i + 1;
    }
  }
  if (start <= tokens.length) args.push(tokens.slice(start));
  return args;
}

function analyzeWrappedExpr(rawSideTokens: SqlToken[]): WrappedExprMatch | null {
  const tokens = stripOuterParens(rawSideTokens);
  if (tokens.length === 0) return null;

  // 1. Check Postgres `col::type` cast at top level
  let depth = 0;
  for (let i = tokens.length - 1; i >= 0; i--) {
    if (tokens[i].raw === ")") depth++;
    else if (tokens[i].raw === "(") depth--;
    else if (depth === 0 && tokens[i].raw === "::") {
      const left = tokens.slice(0, i);
      const right = tokens.slice(i + 1);
      const col = parsePureColumnRef(left) ?? extractColumnRefsFromExpr(left)[0];
      if (col) {
        return {
          kind: "CAST_CONVERT",
          funcName: "::",
          col,
          castTargetType: right.map((t) => t.upper).join(" "),
        };
      }
    }
  }

  // 2. Check top-level arithmetic: `col + 1`, `1 + col`, `col * 2`, etc.
  depth = 0;
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].raw === "(") {
      depth++;
      continue;
    }
    if (tokens[i].raw === ")") {
      depth--;
      continue;
    }
    if (depth !== 0) continue;
    const op = tokens[i].raw;
    if ((op === "+" || op === "-" || op === "*" || op === "/") && i > 0 && i < tokens.length - 1) {
      const left = tokens.slice(0, i);
      const right = tokens.slice(i + 1);
      const leftCol = parsePureColumnRef(left);
      const rightCol = parsePureColumnRef(right);
      if (leftCol && !rightCol) {
        return {
          kind: "ARITHMETIC",
          funcName: op,
          col: leftCol,
          arithmeticOp: op,
          arithmeticConstTokens: right,
          arithmeticColOnLeft: true,
        };
      }
      if (rightCol && !leftCol && (op === "+" || op === "*")) {
        return {
          kind: "ARITHMETIC",
          funcName: op,
          col: rightCol,
          arithmeticOp: op,
          arithmeticConstTokens: left,
          arithmeticColOnLeft: false,
        };
      }
      // Fallback: expression involving multiple columns (e.g. price * qty)
      const allCols = extractColumnRefsFromExpr(tokens);
      if (allCols.length > 0) {
        return {
          kind: "OTHER_FUNC",
          funcName: op,
          col: allCols[0],
        };
      }
    }
  }

  // 3. Check function call `FUNC(...)`
  if (tokens.length >= 3 && tokens[0].type === "word" && tokens[1].raw === "(") {
    const closeIdx = findMatchingParen(tokens, 1);
    if (closeIdx === tokens.length - 1) {
      const fn = tokens[0].upper;
      const inner = tokens.slice(2, closeIdx);
      const args = splitTopLevelArgs(inner);

      if (fn === "YEAR" && args.length === 1) {
        const col = parsePureColumnRef(args[0]) ?? extractColumnRefsFromExpr(args[0])[0];
        if (col) return { kind: "YEAR", funcName: fn, col };
      }

      if (fn === "MONTH" && args.length === 1) {
        const col = parsePureColumnRef(args[0]) ?? extractColumnRefsFromExpr(args[0])[0];
        if (col) return { kind: "MONTH", funcName: fn, col };
      }

      if ((fn === "DATEPART" || fn === "DATE_PART") && args.length === 2) {
        const part = args[0].map((t) => t.value.toUpperCase()).join("");
        const col = parsePureColumnRef(args[1]) ?? extractColumnRefsFromExpr(args[1])[0];
        if (col) {
          if (part === "YEAR" || part === "YYYY" || part === "YY") {
            return { kind: "DATEPART_YEAR", funcName: fn, col };
          }
          if (part === "MONTH" || part === "MM" || part === "M") {
            return { kind: "DATEPART_MONTH", funcName: fn, col };
          }
          return { kind: "OTHER_FUNC", funcName: fn, col };
        }
      }

      if (fn === "EXTRACT") {
        const fromIdx = inner.findIndex((t) => t.upper === "FROM");
        if (fromIdx > 0) {
          const part = inner
            .slice(0, fromIdx)
            .map((t) => t.upper)
            .join("");
          const exprTokens = inner.slice(fromIdx + 1);
          const col = parsePureColumnRef(exprTokens) ?? extractColumnRefsFromExpr(exprTokens)[0];
          if (col) {
            if (part === "YEAR") return { kind: "EXTRACT_YEAR", funcName: fn, col };
            if (part === "MONTH") return { kind: "EXTRACT_MONTH", funcName: fn, col };
            return { kind: "OTHER_FUNC", funcName: fn, col };
          }
        }
      }

      if (fn === "DATE_TRUNC" && args.length === 2) {
        const unit = args[0][0]?.value?.toLowerCase() ?? "";
        const col = parsePureColumnRef(args[1]) ?? extractColumnRefsFromExpr(args[1])[0];
        if (col) return { kind: "DATE_TRUNC", funcName: fn, col, truncUnit: unit };
      }

      if ((fn === "UPPER" || fn === "LOWER") && args.length === 1) {
        // Unwrap nested LTRIM/RTRIM/TRIM if e.g. UPPER(TRIM(col))
        const nested = analyzeWrappedExpr(args[0]);
        const col = nested?.col ?? parsePureColumnRef(args[0]) ?? extractColumnRefsFromExpr(args[0])[0];
        if (col) {
          return {
            kind: "UPPER_LOWER",
            funcName: fn,
            col,
            trimUpperOrLower: fn,
          };
        }
      }

      if ((fn === "LTRIM" || fn === "RTRIM" || fn === "TRIM" || fn === "BTRIM") && args.length >= 1) {
        const targetArg = args[0];
        const nested = analyzeWrappedExpr(targetArg);
        const col = nested?.col ?? parsePureColumnRef(targetArg) ?? extractColumnRefsFromExpr(targetArg)[0];
        if (col) {
          return {
            kind: "TRIM",
            funcName: fn,
            col,
            trimUpperOrLower: "TRIM",
          };
        }
      }

      if (fn === "LEFT" && args.length === 2) {
        const col = parsePureColumnRef(args[0]) ?? extractColumnRefsFromExpr(args[0])[0];
        const lenVal = parseNumericToken(args[1]);
        if (col && lenVal !== null) {
          return {
            kind: "LEFT_SUBSTRING",
            funcName: fn,
            col,
            substrStart: 1,
            substrLen: lenVal,
          };
        }
      }

      if ((fn === "SUBSTRING" || fn === "SUBSTR") && args.length >= 3) {
        const col = parsePureColumnRef(args[0]) ?? extractColumnRefsFromExpr(args[0])[0];
        const startVal = parseNumericToken(args[1]);
        const lenVal = parseNumericToken(args[2]);
        if (col) {
          return {
            kind: "LEFT_SUBSTRING",
            funcName: fn,
            col,
            substrStart: startVal ?? undefined,
            substrLen: lenVal ?? undefined,
          };
        }
      }

      if ((fn === "CAST" || fn === "TRY_CAST") && args.length === 1) {
        const asIdx = inner.findIndex((t) => t.upper === "AS");
        if (asIdx > 0) {
          const exprTokens = inner.slice(0, asIdx);
          const typeTokens = inner.slice(asIdx + 1);
          const col = parsePureColumnRef(exprTokens) ?? extractColumnRefsFromExpr(exprTokens)[0];
          if (col) {
            return {
              kind: "CAST_CONVERT",
              funcName: fn,
              col,
              castTargetType: typeTokens.map((t) => t.upper).join(" "),
            };
          }
        }
      }

      if ((fn === "CONVERT" || fn === "TRY_CONVERT") && args.length >= 2) {
        const col = parsePureColumnRef(args[1]) ?? extractColumnRefsFromExpr(args[1])[0];
        if (col) {
          return {
            kind: "CAST_CONVERT",
            funcName: fn,
            col,
            castTargetType: args[0].map((t) => t.upper).join(" "),
          };
        }
      }

      if ((fn === "COALESCE" || fn === "ISNULL" || fn === "IFNULL") && args.length >= 2) {
        const col = parsePureColumnRef(args[0]) ?? extractColumnRefsFromExpr(args[0])[0];
        if (col) {
          return {
            kind: "COALESCE_ISNULL",
            funcName: fn,
            col,
            fallbackTokens: args[1],
            argTokens: args,
          };
        }
      }

      if (ALL_NON_SARGABLE_FUNCTIONS.has(fn) || fn === "DATEDIFF" || fn === "DATEADD") {
        const cols = extractColumnRefsFromExpr(inner);
        if (cols.length > 0) {
          return {
            kind: "OTHER_FUNC",
            funcName: fn,
            col: cols[0],
            argTokens: args,
          };
        }
      }
    }
  }

  return null;
}

function recordColumnUsage(
  ctx: AnalysisContext,
  scope: ScopeContext,
  col: ColumnRef,
  role: RecommendedIndex["columns"][number]["role"],
  direction?: "ASC" | "DESC",
  source = ""
): void {
  const tableEntry = resolveColumnTable(col, scope, ctx);
  if (!tableEntry || tableEntry.isCte) return;
  addUsage(ctx, {
    tableKey: tableEntry.key,
    table: tableEntry.table,
    alias: tableEntry.alias,
    column: col.column,
    role,
    direction,
    source,
  });
}

function isSimpleLiteralOrParam(tokens: SqlToken[]): boolean {
  const clean = stripOuterParens(tokens);
  if (clean.length === 0) return false;
  if (clean.length === 1) {
    return clean[0].type === "string" || clean[0].type === "number" || clean[0].type === "param";
  }
  if (clean.length === 2 && (clean[0].raw === "-" || clean[0].raw === "+") && clean[1].type === "number") {
    return true;
  }
  return false;
}

function tokensEqualConstant(a: SqlToken[], b: SqlToken[]): boolean {
  const ca = stripOuterParens(a);
  const cb = stripOuterParens(b);
  if (ca.length !== cb.length || ca.length === 0) return false;
  if (ca.length === 1 && cb.length === 1) {
    if (ca[0].type === "string" && cb[0].type === "string") {
      return ca[0].value === cb[0].value;
    }
    if (ca[0].type === "number" && cb[0].type === "number") {
      return Number(ca[0].raw) === Number(cb[0].raw);
    }
    return ca[0].raw === cb[0].raw;
  }
  return ca.map((t) => t.raw).join("") === cb.map((t) => t.raw).join("");
}

/**
 * Computes a clean SARGable replacement for a Non-SARGable comparison predicate.
 */
function buildSargableRewrite(
  wrapped: WrappedExprMatch,
  op: string,
  otherSideTokens: SqlToken[],
  query: string,
  dialect: "postgres" | "sqlserver",
  wrapOrParens: boolean
): { rewriteText: string; role: RecommendedIndex["columns"][number]["role"]; note: string } | null {
  const colText = wrapped.col.raw;
  const otherText =
    otherSideTokens.length > 0
      ? query.slice(otherSideTokens[0].start, otherSideTokens[otherSideTokens.length - 1].end).trim()
      : "";
  const cleanOther = stripOuterParens(otherSideTokens);

  const maybeWrap = (expr: string): string => (wrapOrParens ? `(${expr})` : expr);

  // 1. YEAR(col) / DATEPART(YEAR, col) / EXTRACT(YEAR FROM col)
  if (wrapped.kind === "YEAR" || wrapped.kind === "DATEPART_YEAR" || wrapped.kind === "EXTRACT_YEAR") {
    const yearNum = parseNumericToken(cleanOther);
    if (yearNum !== null && Number.isInteger(yearNum) && yearNum >= 1000 && yearNum <= 9999) {
      const yStr = String(yearNum).padStart(4, "0");
      const nextYStr = String(yearNum + 1).padStart(4, "0");
      if (op === "=") {
        return {
          rewriteText: maybeWrap(`${colText} >= '${yStr}-01-01' AND ${colText} < '${nextYStr}-01-01'`),
          role: "RANGE",
          note: `Rewrote ${wrapped.funcName}(${colText}) = ${yearNum} to an index-seekable half-open date range.`,
        };
      }
      if (op === ">=") {
        return {
          rewriteText: `${colText} >= '${yStr}-01-01'`,
          role: "RANGE",
          note: `Rewrote ${wrapped.funcName}(${colText}) >= ${yearNum} to a SARGable lower-bound date predicate.`,
        };
      }
      if (op === ">") {
        return {
          rewriteText: `${colText} >= '${nextYStr}-01-01'`,
          role: "RANGE",
          note: `Rewrote ${wrapped.funcName}(${colText}) > ${yearNum} to a SARGable lower-bound date predicate.`,
        };
      }
      if (op === "<") {
        return {
          rewriteText: `${colText} < '${yStr}-01-01'`,
          role: "RANGE",
          note: `Rewrote ${wrapped.funcName}(${colText}) < ${yearNum} to a SARGable upper-bound date predicate.`,
        };
      }
      if (op === "<=") {
        return {
          rewriteText: `${colText} < '${nextYStr}-01-01'`,
          role: "RANGE",
          note: `Rewrote ${wrapped.funcName}(${colText}) <= ${yearNum} to a SARGable upper-bound date predicate.`,
        };
      }
    }
    if (op === "=" && cleanOther.length === 1 && cleanOther[0].type === "param") {
      const p = cleanOther[0].raw;
      const expr =
        dialect === "sqlserver"
          ? `${colText} >= DATEFROMPARTS(${p}, 1, 1) AND ${colText} < DATEFROMPARTS(${p} + 1, 1, 1)`
          : `${colText} >= make_date(${p}, 1, 1) AND ${colText} < make_date(${p} + 1, 1, 1)`;
      return {
        rewriteText: maybeWrap(expr),
        role: "RANGE",
        note: `Rewrote parameterized ${wrapped.funcName}(${colText}) = ${p} to an index-seekable date range.`,
      };
    }
    return {
      rewriteText: "",
      role: "RANGE",
      note: `Replace ${wrapped.funcName}(${colText}) with an explicit half-open date range (>= start AND < next_period).`,
    };
  }

  // 2. UPPER(col) / LOWER(col)
  if (wrapped.kind === "UPPER_LOWER") {
    const nestedOther = analyzeWrappedExpr(cleanOther);
    const rhsExpr =
      nestedOther?.kind === "UPPER_LOWER" ? nestedOther.col.raw : otherText;
    const guidance =
      dialect === "postgres"
        ? " /* use citext, case-insensitive collation, ILIKE, or functional index */"
        : " /* use case-insensitive (CI) collation or persisted computed column index */";
    return {
      rewriteText: `${colText} ${op} ${rhsExpr}${guidance}`,
      role: "EQUALITY",
      note: `Removed ${wrapped.funcName}() wrapper around ${colText}. ${
        dialect === "postgres"
          ? "Use citext / deterministic CI collation, or create a functional expression index on LOWER(col)."
          : "Ensure column uses a case-insensitive collation (e.g. SQL_Latin1_General_CP1_CI_AS) or index a persisted computed column."
      }`,
    };
  }

  // 3. TRIM / LTRIM / RTRIM
  if (wrapped.kind === "TRIM") {
    return {
      rewriteText: `${colText} ${op} ${otherText} /* sanitize/trim whitespace on write */`,
      role: op === "=" ? "EQUALITY" : "RANGE",
      note: `Removed ${wrapped.funcName}() from ${colText}; normalize/trim values before write or store in trimmed VARCHAR so equality lookups can seek.`,
    };
  }

  // 4. LEFT(col, N) = 'ABC' / SUBSTRING(col, 1, N) = 'ABC'
  if (wrapped.kind === "LEFT_SUBSTRING") {
    if (
      op === "=" &&
      wrapped.substrStart === 1 &&
      cleanOther.length === 1 &&
      cleanOther[0].type === "string"
    ) {
      const lit = cleanOther[0].value.replace(/'/g, "''");
      if (wrapped.substrLen === undefined || cleanOther[0].value.length === wrapped.substrLen) {
        return {
          rewriteText: `${colText} LIKE '${lit}%'`,
          role: "RANGE",
          note: `Rewrote ${wrapped.funcName}(${colText}, ...) = '${lit}' to SARGable prefix search ${colText} LIKE '${lit}%' (supports B-Tree index seek).`,
        };
      }
    }
    return {
      rewriteText: "",
      role: "RANGE",
      note: `Avoid ${wrapped.funcName}(${colText}, ...) in predicates; use prefix LIKE 'prefix%' when starting at position 1, or index a persisted computed column.`,
    };
  }

  // 5. CAST / CONVERT / ::
  if (wrapped.kind === "CAST_CONVERT") {
    const targetType = wrapped.castTargetType ?? "";
    const compactType = targetType.replace(/\s+/g, "");
    const isDateTarget =
      /\bDATE\b|\bDATETIME\b|\bTIMESTAMP\b|\bTIMESTAMPTZ\b/.test(targetType) ||
      /^(N?VARCHAR|N?CHAR)\((10|7|8|23)\)$/.test(compactType);
    if (isDateTarget && cleanOther.length === 1 && cleanOther[0].type === "string") {
      const val = cleanOther[0].value;
      const nextDay = addOneDayIso(val);
      if (nextDay && op === "=") {
        return {
          rewriteText: maybeWrap(`${colText} >= '${val}' AND ${colText} < '${nextDay}'`),
          role: "RANGE",
          note: `Rewrote ${wrapped.funcName} date truncation on ${colText} into an index-seekable half-open range.`,
        };
      }
      const monthRange = addOneMonthIso(val);
      if (monthRange && op === "=") {
        return {
          rewriteText: maybeWrap(`${colText} >= '${monthRange.start}' AND ${colText} < '${monthRange.end}'`),
          role: "RANGE",
          note: `Rewrote ${wrapped.funcName} month truncation on ${colText} into an index-seekable half-open range.`,
        };
      }
    }

    if (isDateTarget && op === "=" && cleanOther.length === 1 && cleanOther[0].type === "param") {
      const p = cleanOther[0].raw;
      const expr =
        dialect === "sqlserver"
          ? `${colText} >= CAST(${p} AS DATE) AND ${colText} < DATEADD(DAY, 1, CAST(${p} AS DATE))`
          : `${colText} >= (${p})::date AND ${colText} < (${p})::date + INTERVAL '1 day'`;
      return {
        rewriteText: maybeWrap(expr),
        role: "RANGE",
        note: `Rewrote parameterized date cast on ${colText} to a half-open range predicate.`,
      };
    }

    // General type cast on column: move conversion to RHS parameter/literal
    const isStringCast = /\bVARCHAR\b|\bNVARCHAR\b|\bCHAR\b|\bTEXT\b/.test(targetType);
    if (isStringCast && cleanOther.length === 1 && cleanOther[0].type === "string" && /^\d+$/.test(cleanOther[0].value)) {
      return {
        rewriteText: `${colText} ${op} ${cleanOther[0].value} /* align literal/parameter type to column */`,
        role: op === "=" ? "EQUALITY" : "RANGE",
        note: `Removed ${wrapped.funcName} from ${colText} and matched numeric literal ${cleanOther[0].value} to avoid full scan.`,
      };
    }

    return {
      rewriteText: `${colText} ${op} ${otherText} /* align parameter type with column instead of casting column */`,
      role: op === "=" ? "EQUALITY" : "RANGE",
      note: `Cast/convert the parameter or literal on the right-hand side instead of wrapping ${colText} (prevents implicit/explicit conversion table scans).`,
    };
  }

  // 6. DATE_TRUNC
  if (wrapped.kind === "DATE_TRUNC") {
    if (op === "=" && cleanOther.length === 1 && cleanOther[0].type === "string") {
      const v = cleanOther[0].value.slice(0, 10);
      if (wrapped.truncUnit === "day") {
        const nextDay = addOneDayIso(v);
        if (nextDay) {
          return {
            rewriteText: maybeWrap(`${colText} >= '${v}' AND ${colText} < '${nextDay}'`),
            role: "RANGE",
            note: `Rewrote DATE_TRUNC('day', ${colText}) to half-open date range.`,
          };
        }
      }
      if (wrapped.truncUnit === "month") {
        const mr = addOneMonthIso(v.slice(0, 7));
        if (mr) {
          return {
            rewriteText: maybeWrap(`${colText} >= '${mr.start}' AND ${colText} < '${mr.end}'`),
            role: "RANGE",
            note: `Rewrote DATE_TRUNC('month', ${colText}) to half-open month range.`,
          };
        }
      }
      if (wrapped.truncUnit === "year" && /^\d{4}/.test(v)) {
        const y = Number(v.slice(0, 4));
        return {
          rewriteText: maybeWrap(`${colText} >= '${y}-01-01' AND ${colText} < '${y + 1}-01-01'`),
          role: "RANGE",
          note: `Rewrote DATE_TRUNC('year', ${colText}) to half-open year range.`,
        };
      }
    }
    return {
      rewriteText: "",
      role: "RANGE",
      note: `Replace DATE_TRUNC(..., ${colText}) with >= period_start AND < next_period_start.`,
    };
  }

  // 7. COALESCE(col, fallback) / ISNULL(col, fallback)
  if (wrapped.kind === "COALESCE_ISNULL" && wrapped.fallbackTokens) {
    const fb = wrapped.fallbackTokens;
    const fbText = fb.map((t) => t.raw).join(" ").trim();
    if (op === "=") {
      if (isSimpleLiteralOrParam(fb) && isSimpleLiteralOrParam(cleanOther)) {
        if (tokensEqualConstant(fb, cleanOther)) {
          return {
            rewriteText: `(${colText} = ${otherText} OR ${colText} IS NULL)`,
            role: "EQUALITY",
            note: `Rewrote ${wrapped.funcName}(${colText}, ${fbText}) = ${otherText} to (${colText} = ${otherText} OR ${colText} IS NULL) so the index can seek both branches.`,
          };
        }
        // Distinct non-null literals: fallback cannot equal target
        if (cleanOther[0].type !== "param" && fb[0].type !== "param") {
          return {
            rewriteText: `${colText} = ${otherText}`,
            role: "EQUALITY",
            note: `Simplified ${wrapped.funcName}(${colText}, ${fbText}) = ${otherText} to ${colText} = ${otherText} because fallback ${fbText} never matches ${otherText}.`,
          };
        }
        return {
          rewriteText: `(${colText} = ${otherText} OR (${colText} IS NULL AND ${otherText} = ${fbText}))`,
          role: "EQUALITY",
          note: `Rewrote ${wrapped.funcName}(${colText}, ${fbText}) = ${otherText} into explicit NULL-safe SARGable branches.`,
        };
      }
    }
    if ((op === "<>" || op === "!=") && tokensEqualConstant(fb, cleanOther)) {
      return {
        rewriteText: maybeWrap(`${colText} IS NOT NULL AND ${colText} ${op} ${otherText}`),
        role: "RANGE",
        note: `Rewrote ${wrapped.funcName}(${colText}, ${fbText}) ${op} ${otherText} to explicit non-NULL comparison.`,
      };
    }
    return {
      rewriteText: "",
      role: op === "=" ? "EQUALITY" : "RANGE",
      note: `Avoid ${wrapped.funcName}(${colText}, ...) in predicates; expand into explicit (${colText} IS NULL / ${colText} = ...) conditions.`,
    };
  }

  // 8. Arithmetic on column: col + 1 = 10 -> col = 9
  if (wrapped.kind === "ARITHMETIC" && wrapped.arithmeticOp && wrapped.arithmeticConstTokens) {
    const kNum = parseNumericToken(stripOuterParens(wrapped.arithmeticConstTokens));
    const rhsNum = parseNumericToken(cleanOther);
    const aOp = wrapped.arithmeticOp;
    const role: RecommendedIndex["columns"][number]["role"] = op === "=" ? "EQUALITY" : "RANGE";

    if (kNum !== null && rhsNum !== null) {
      let computed: number | null = null;
      let newOp = op;
      if (aOp === "+") computed = rhsNum - kNum;
      else if (aOp === "-") computed = rhsNum + kNum;
      else if (aOp === "*" && kNum !== 0) {
        computed = rhsNum / kNum;
        if (kNum < 0) newOp = flipOp(op);
      } else if (aOp === "/" && kNum !== 0) {
        computed = rhsNum * kNum;
        if (kNum < 0) newOp = flipOp(op);
      }
      if (computed !== null && Number.isFinite(computed)) {
        const formatted = formatNumberClean(computed);
        return {
          rewriteText: `${colText} ${newOp} ${formatted}`,
          role,
          note: `Algebraically isolated ${colText}: rewrote ${colText} ${aOp} ${formatNumberClean(kNum)} ${op} ${formatNumberClean(rhsNum)} to ${colText} ${newOp} ${formatted}.`,
        };
      }
    }

    const constRaw = wrapped.arithmeticConstTokens.map((t) => t.raw).join(" ").trim();
    if (aOp === "+") {
      return {
        rewriteText: `${colText} ${op} ${otherText} - ${constRaw}`,
        role,
        note: `Moved arithmetic (+ ${constRaw}) to the right-hand side so ${colText} remains bare for index seeking.`,
      };
    }
    if (aOp === "-") {
      return {
        rewriteText: `${colText} ${op} ${otherText} + ${constRaw}`,
        role,
        note: `Moved arithmetic (- ${constRaw}) to the right-hand side so ${colText} remains bare for index seeking.`,
      };
    }
    if (aOp === "*" && kNum !== 0) {
      const newOp = kNum !== null && kNum < 0 ? flipOp(op) : op;
      return {
        rewriteText: `${colText} ${newOp} (${otherText}) / ${constRaw}`,
        role,
        note: `Moved multiplication (* ${constRaw}) to the right-hand side so ${colText} remains SARGable.`,
      };
    }
    if (aOp === "/") {
      const newOp = kNum !== null && kNum < 0 ? flipOp(op) : op;
      return {
        rewriteText: `${colText} ${newOp} (${otherText}) * ${constRaw}`,
        role,
        note: `Moved division (/ ${constRaw}) to the right-hand side so ${colText} remains SARGable.`,
      };
    }
  }

  // 9. MONTH(col) standalone or other non-rewritable functions
  if (wrapped.kind === "MONTH" || wrapped.kind === "DATEPART_MONTH" || wrapped.kind === "EXTRACT_MONTH") {
    return {
      rewriteText: "",
      role: "RANGE",
      note: `${wrapped.funcName}(${colText}) prevents index seek; combine with a year bound into a half-open date range (>= 'YYYY-MM-01' AND < 'YYYY-NM-01') or index a persisted computed column.`,
    };
  }

  return {
    rewriteText: "",
    role: op === "=" ? "EQUALITY" : "RANGE",
    note: `Avoid wrapping ${colText} in ${wrapped.funcName}(); move computation to the literal/parameter side or create an expression/persisted computed column index.`,
  };
}

function isLeadingWildcardPattern(rhsTokens: SqlToken[]): boolean {
  const clean = stripOuterParens(rhsTokens);
  if (clean.length === 0) return false;
  if (clean[0].type === "string") {
    return clean[0].value.startsWith("%") || clean[0].value.startsWith("_");
  }
  return false;
}

function isTrailingWildcardPattern(rhsTokens: SqlToken[]): boolean {
  const clean = stripOuterParens(rhsTokens);
  if (clean.length === 1 && clean[0].type === "string") {
    const v = clean[0].value;
    return !v.startsWith("%") && !v.startsWith("_") && (v.endsWith("%") || v.endsWith("_"));
  }
  return false;
}

/**
 * Analyzes an atomic or parenthesized predicate expression inside WHERE or JOIN ... ON.
 */
function analyzePredicateList(
  predTokens: SqlToken[],
  ctx: AnalysisContext,
  scope: ScopeContext,
  isJoinOn: boolean,
  analyzeSubqueryFn: (subTokens: SqlToken[], parentScope: ScopeContext) => void
): void {
  const segments = splitBooleanClause(predTokens);
  const orColumnGroups = new Set<string>();
  let hasOr = false;
  const orSegmentStart = segments[0]?.tokens[0]?.start ?? 0;
  const orSegmentEnd =
    segments[segments.length - 1]?.tokens[segments[segments.length - 1].tokens.length - 1]?.end ?? 0;

  // Track YEAR(col) and MONTH(col) within the same pure-AND chain for combined YYYY-MM-01 rewrite
  const hasAnyOrAtLevel = segments.some((s) => s.connector === "OR");
  const ymCandidates: YearMonthCandidate[] = [];

  for (let segIdx = 0; segIdx < segments.length; segIdx++) {
    const seg = segments[segIdx];
    const tokSlice = stripOuterParens(seg.tokens);
    if (tokSlice.length === 0) continue;

    if (seg.connector === "OR") hasOr = true;

    // Collect distinct columns across OR segments (at this boolean level)
    if (hasAnyOrAtLevel) {
      const cols = extractColumnRefsFromExpr(tokSlice);
      if (cols.length === 1) {
        orColumnGroups.add(cols[0].raw.toLowerCase());
      } else if (cols.length > 1) {
        orColumnGroups.add(`__multi_${segIdx}`);
      }
    }

    // If stripping outer parens reveals nested AND/OR (e.g. `(a = 1 OR b = 2)`), recurse
    const subSplits = splitBooleanClause(tokSlice);
    if (subSplits.length > 1) {
      analyzePredicateList(tokSlice, ctx, scope, isJoinOn, analyzeSubqueryFn);
      continue;
    }

    // Handle leading `NOT`
    let work = tokSlice;
    let leadingNot = false;
    if (work[0]?.upper === "NOT") {
      leadingNot = true;
      work = stripOuterParens(work.slice(1));
      const innerSplits = splitBooleanClause(work);
      if (innerSplits.length > 1) {
        analyzePredicateList(work, ctx, scope, isJoinOn, analyzeSubqueryFn);
        continue;
      }
    }

    if (work.length === 0) continue;

    // 1. EXISTS (SELECT ...)
    if (work[0].upper === "EXISTS" && work[1]?.raw === "(") {
      const closeIdx = findMatchingParen(work, 1);
      analyzeSubqueryFn(work.slice(2, closeIdx), scope);
      continue;
    }

    const rawFragment = ctx.query.slice(work[0].start, work[work.length - 1].end).trim();

    // 2. Look for top-level IN / NOT IN
    let inIdx = -1;
    let isNotIn = false;
    let depth = 0;
    for (let i = 0; i < work.length; i++) {
      if (work[i].raw === "(") depth++;
      else if (work[i].raw === ")") depth--;
      else if (depth === 0) {
        if (work[i].upper === "NOT" && work[i + 1]?.upper === "IN") {
          inIdx = i + 1;
          isNotIn = true;
          break;
        }
        if (work[i].upper === "IN") {
          inIdx = i;
          isNotIn = leadingNot;
          break;
        }
      }
    }

    if (inIdx > 0 && work[inIdx + 1]?.raw === "(") {
      const lhsTokens = work.slice(0, isNotIn && !leadingNot ? inIdx - 1 : inIdx);
      const closeParen = findMatchingParen(work, inIdx + 1);
      const innerList = work.slice(inIdx + 2, closeParen);

      const wrappedLhs = analyzeWrappedExpr(lhsTokens);
      if (wrappedLhs) {
        addIssue(ctx, {
          severity: "CRITICAL",
          category: "NON_SARGABLE_PREDICATE",
          title: `Non-SARGable ${wrappedLhs.funcName}() inside IN predicate`,
          fragment: rawFragment,
          impact: "Wrapping a filtered column in a function before IN (...) prevents an index seek and forces a scan.",
          fixExplanation: `Remove ${wrappedLhs.funcName}() from ${wrappedLhs.col.raw} and normalize the IN list values instead.`,
        });
      } else {
        const lhsCol = parsePureColumnRef(lhsTokens);
        if (lhsCol && !isNotIn) {
          recordColumnUsage(ctx, scope, lhsCol, "EQUALITY", undefined, rawFragment);
        }
      }

      if (innerList[0]?.upper === "SELECT" || innerList[0]?.upper === "WITH") {
        // Analyze subquery first so any inner predicate rewrites can be folded into NOT EXISTS
        analyzeSubqueryFn(innerList, scope);

        if (isNotIn) {
          addIssue(ctx, {
            severity: "CRITICAL",
            category: "SUBQUERY_OR_NOT_IN_RISK",
            title: "NOT IN (SELECT ...) NULL-trap and anti-join risk",
            fragment: rawFragment,
            impact:
              "If the subquery returns even a single NULL, NOT IN evaluates to UNKNOWN and silently returns 0 rows. It also frequently blocks efficient anti-join execution.",
            fixExplanation:
              "Rewrite using NOT EXISTS (SELECT 1 FROM ... WHERE inner.col = outer.col) or LEFT JOIN ... WHERE inner.key IS NULL.",
          });

          const rewrite = tryRewriteNotInToNotExists(
            ctx,
            scope,
            lhsTokens,
            innerList,
            work[0].start,
            work[closeParen].end
          );
          if (rewrite) {
            ctx.replacements.push(rewrite);
          }
        }
      }
      continue;
    }

    // 3. Look for top-level LIKE / ILIKE / NOT LIKE / NOT ILIKE
    let likeIdx = -1;
    let isNotLike = false;
    depth = 0;
    for (let i = 0; i < work.length; i++) {
      if (work[i].raw === "(") depth++;
      else if (work[i].raw === ")") depth--;
      else if (depth === 0) {
        if (work[i].upper === "NOT" && (work[i + 1]?.upper === "LIKE" || work[i + 1]?.upper === "ILIKE")) {
          likeIdx = i + 1;
          isNotLike = true;
          break;
        }
        if (work[i].upper === "LIKE" || work[i].upper === "ILIKE") {
          likeIdx = i;
          isNotLike = leadingNot;
          break;
        }
      }
    }

    if (likeIdx > 0) {
      const lhsTokens = work.slice(0, isNotLike && !leadingNot ? likeIdx - 1 : likeIdx);
      const rhsTokens = work.slice(likeIdx + 1);
      const wrappedLhs = analyzeWrappedExpr(lhsTokens);
      const lhsCol = wrappedLhs?.col ?? parsePureColumnRef(lhsTokens);
      const leadingWild = isLeadingWildcardPattern(rhsTokens);

      if (wrappedLhs) {
        const likeOp = work[likeIdx].upper;
        const msg =
          ctx.dialect === "postgres" && likeOp === "LIKE" && wrappedLhs.kind === "UPPER_LOWER"
            ? `${lhsCol?.raw ?? "col"} ILIKE ${ctx.query.slice(rhsTokens[0].start, rhsTokens[rhsTokens.length - 1].end).trim()}`
            : wrappedLhs.kind === "UPPER_LOWER" && lhsCol
            ? `${lhsCol.raw} ${likeOp} ${ctx.query.slice(rhsTokens[0].start, rhsTokens[rhsTokens.length - 1].end).trim()}`
            : "";

        addIssue(ctx, {
          severity: "CRITICAL",
          category: "NON_SARGABLE_PREDICATE",
          title: `Non-SARGable ${wrappedLhs.funcName}() combined with ${likeOp}`,
          fragment: rawFragment,
          impact: `Applying ${wrappedLhs.funcName}() to ${wrappedLhs.col.raw} disables standard B-Tree prefix index seeks.`,
          fixExplanation:
            ctx.dialect === "postgres"
              ? "Remove LOWER()/UPPER() and use ILIKE with a GIN pg_trgm index, or index LOWER(col) with text_pattern_ops."
              : "Remove LOWER()/UPPER() and rely on case-insensitive (CI) collation or Full-Text search.",
        });

        if (msg && !leadingWild) {
          ctx.replacements.push({
            start: work[0].start,
            end: work[work.length - 1].end,
            replacement: msg,
          });
        }
      }

      if (leadingWild) {
        addIssue(ctx, {
          severity: "HIGH",
          category: "LEADING_WILDCARD_LIKE",
          title: `Leading wildcard ${work[likeIdx].upper} disables B-Tree index seek`,
          fragment: rawFragment,
          impact:
            "A leading '%' or '_' wildcard forces a full table or index scan (O(N) row evaluation) because B-Tree indexes only order by string prefix.",
          fixExplanation:
            "In PostgreSQL, create a GIN trigram index (pg_trgm) which accelerates '%term%' LIKE/ILIKE queries. In SQL Server, use a Full-Text Index with CONTAINS() / FREETEXT().",
        });
        if (lhsCol) {
          recordColumnUsage(ctx, scope, lhsCol, "GIN_TRGM", undefined, rawFragment);
        }
      } else if (lhsCol && isTrailingWildcardPattern(rhsTokens) && !isNotLike) {
        recordColumnUsage(ctx, scope, lhsCol, "RANGE", undefined, rawFragment);
      }
      continue;
    }

    // 4. Look for top-level BETWEEN
    let betweenIdx = -1;
    depth = 0;
    for (let i = 0; i < work.length; i++) {
      if (work[i].raw === "(") depth++;
      else if (work[i].raw === ")") depth--;
      else if (depth === 0 && work[i].upper === "BETWEEN") {
        betweenIdx = i;
        break;
      }
    }

    if (betweenIdx > 0) {
      const lhsTokens =
        work[betweenIdx - 1]?.upper === "NOT" ? work.slice(0, betweenIdx - 1) : work.slice(0, betweenIdx);
      const wrappedLhs = analyzeWrappedExpr(lhsTokens);
      if (wrappedLhs) {
        addIssue(ctx, {
          severity: "CRITICAL",
          category: "NON_SARGABLE_PREDICATE",
          title: `Non-SARGable ${wrappedLhs.funcName}() inside BETWEEN predicate`,
          fragment: rawFragment,
          impact: `Wrapping ${wrappedLhs.col.raw} in ${wrappedLhs.funcName}() prevents B-Tree range seeks.`,
          fixExplanation: `Compare ${wrappedLhs.col.raw} directly using half-open range bounds (>= start AND < end).`,
        });
        recordColumnUsage(ctx, scope, wrappedLhs.col, "RANGE", undefined, rawFragment);
      } else {
        const lhsCol = parsePureColumnRef(lhsTokens);
        if (lhsCol) {
          recordColumnUsage(ctx, scope, lhsCol, "RANGE", undefined, rawFragment);
        }
      }
      continue;
    }

    // 5. Look for IS [NOT] NULL
    let isNullIdx = -1;
    depth = 0;
    for (let i = 0; i < work.length; i++) {
      if (work[i].raw === "(") depth++;
      else if (work[i].raw === ")") depth--;
      else if (depth === 0 && work[i].upper === "IS") {
        isNullIdx = i;
        break;
      }
    }
    if (isNullIdx > 0) {
      const lhsTokens = work.slice(0, isNullIdx);
      const isNotNull = work[isNullIdx + 1]?.upper === "NOT";
      const wrappedLhs = analyzeWrappedExpr(lhsTokens);
      if (wrappedLhs) {
        addIssue(ctx, {
          severity: "CRITICAL",
          category: "NON_SARGABLE_PREDICATE",
          title: `Non-SARGable ${wrappedLhs.funcName}() with IS ${isNotNull ? "NOT " : ""}NULL`,
          fragment: rawFragment,
          impact: `Wrapping ${wrappedLhs.col.raw} prevents index lookup for NULL checks.`,
          fixExplanation: `Check ${wrappedLhs.col.raw} IS ${isNotNull ? "NOT " : ""}NULL directly (or add a partial/filtered index).`,
        });
      } else {
        const lhsCol = parsePureColumnRef(lhsTokens);
        if (lhsCol) {
          recordColumnUsage(ctx, scope, lhsCol, isNotNull ? "RANGE" : "EQUALITY", undefined, rawFragment);
        }
      }
      continue;
    }

    // 6. Standard comparison: <lhs> <op> <rhs>
    let opIdx = -1;
    depth = 0;
    for (let i = 0; i < work.length; i++) {
      if (work[i].raw === "(") depth++;
      else if (work[i].raw === ")") depth--;
      else if (depth === 0 && COMPARISON_OPS.has(work[i].raw)) {
        opIdx = i;
        break;
      }
    }

    if (opIdx > 0 && opIdx < work.length - 1) {
      const lhsTokens = work.slice(0, opIdx);
      const op = work[opIdx].raw;
      const rhsTokens = work.slice(opIdx + 1);

      // Recurse into scalar subquery on RHS if present: `col = (SELECT ...)`
      const rhsClean = stripOuterParens(rhsTokens);
      if (rhsClean[0]?.upper === "SELECT" || rhsClean[0]?.upper === "WITH") {
        analyzeSubqueryFn(rhsClean, scope);
      }

      const lhsCol = parsePureColumnRef(lhsTokens);
      const rhsCol = parsePureColumnRef(rhsTokens);
      const wrappedLhs = lhsCol ? null : analyzeWrappedExpr(lhsTokens);
      const wrappedRhs = rhsCol ? null : analyzeWrappedExpr(rhsTokens);

      // Check for Non-SARGable predicate on either side
      if (wrappedLhs || wrappedRhs) {
        const primaryWrapped = wrappedLhs ?? wrappedRhs!;
        const effectiveOp = wrappedLhs ? op : flipOp(op);
        const otherSide = wrappedLhs ? rhsTokens : lhsTokens;

        // Track YEAR + MONTH combination candidates when in pure-AND context
        if (
          !hasAnyOrAtLevel &&
          effectiveOp === "=" &&
          (primaryWrapped.kind === "YEAR" ||
            primaryWrapped.kind === "DATEPART_YEAR" ||
            primaryWrapped.kind === "EXTRACT_YEAR" ||
            primaryWrapped.kind === "MONTH" ||
            primaryWrapped.kind === "DATEPART_MONTH" ||
            primaryWrapped.kind === "EXTRACT_MONTH")
        ) {
          const val = parseNumericToken(stripOuterParens(otherSide));
          if (val !== null) {
            ymCandidates.push({
              kind:
                primaryWrapped.kind === "YEAR" ||
                primaryWrapped.kind === "DATEPART_YEAR" ||
                primaryWrapped.kind === "EXTRACT_YEAR"
                  ? "YEAR"
                  : "MONTH",
              col: primaryWrapped.col,
              value: val,
              predStart: work[0].start,
              predEnd: work[work.length - 1].end,
              precedingAndStart: seg.connectorTok?.start,
              followingAndEnd: segments[segIdx + 1]?.connectorTok?.end,
            });
          }
        }

        const rewriteInfo = buildSargableRewrite(
          primaryWrapped,
          effectiveOp,
          otherSide,
          ctx.query,
          ctx.dialect,
          hasAnyOrAtLevel
        );

        const issueTitle =
          primaryWrapped.kind === "ARITHMETIC"
            ? `Non-SARGable arithmetic on column ${primaryWrapped.col.raw}`
            : primaryWrapped.funcName === "::"
            ? `Non-SARGable type cast (::) on ${primaryWrapped.col.raw}`
            : `Non-SARGable predicate: ${primaryWrapped.funcName}(${primaryWrapped.col.raw})`;

        addIssue(ctx, {
          severity: "CRITICAL",
          category: "NON_SARGABLE_PREDICATE",
          title: issueTitle,
          fragment: rawFragment,
          impact: `Applying ${primaryWrapped.funcName === "::" ? "type casting" : primaryWrapped.kind === "ARITHMETIC" ? "arithmetic" : `${primaryWrapped.funcName}()`} directly to ${primaryWrapped.col.raw} prevents B-Tree index seeks and forces full index/table scans.`,
          fixExplanation:
            rewriteInfo?.note ??
            `Rewrite predicate so ${primaryWrapped.col.raw} appears unmodified on one side of the comparison.`,
        });

        if (rewriteInfo?.rewriteText) {
          ctx.replacements.push({
            start: work[0].start,
            end: work[work.length - 1].end,
            replacement: rewriteInfo.rewriteText,
          });
        }

        // Still record the unwrapped column usage so indexes are recommended for the rewritten SARGable query!
        const role = isJoinOn && (wrappedRhs || rhsCol) ? "JOIN" : rewriteInfo?.role ?? (effectiveOp === "=" ? "EQUALITY" : "RANGE");
        recordColumnUsage(ctx, scope, primaryWrapped.col, role, undefined, rawFragment);
        if (rhsCol && wrappedLhs) {
          recordColumnUsage(ctx, scope, rhsCol, isJoinOn ? "JOIN" : "EQUALITY", undefined, rawFragment);
        } else if (wrappedRhs && lhsCol) {
          recordColumnUsage(ctx, scope, lhsCol, isJoinOn ? "JOIN" : "EQUALITY", undefined, rawFragment);
        } else if (wrappedLhs && wrappedRhs && wrappedLhs.col.raw.toLowerCase() !== wrappedRhs.col.raw.toLowerCase()) {
          recordColumnUsage(ctx, scope, wrappedRhs.col, isJoinOn ? "JOIN" : "EQUALITY", undefined, rawFragment);
        }
        continue;
      }

      // Pure SARGable comparison
      if (lhsCol && rhsCol) {
        const lhsTbl = resolveColumnTable(lhsCol, scope, ctx);
        const rhsTbl = resolveColumnTable(rhsCol, scope, ctx);
        const isCrossTableJoin = Boolean(lhsTbl && rhsTbl && lhsTbl.key !== rhsTbl.key);
        const role = (isJoinOn || isCrossTableJoin) && op === "=" ? "JOIN" : op === "=" ? "EQUALITY" : "RANGE";
        recordColumnUsage(ctx, scope, lhsCol, role, undefined, rawFragment);
        recordColumnUsage(ctx, scope, rhsCol, role, undefined, rawFragment);
      } else if (lhsCol) {
        const role = op === "=" ? "EQUALITY" : "RANGE";
        recordColumnUsage(ctx, scope, lhsCol, role, undefined, rawFragment);
      } else if (rhsCol) {
        const role = op === "=" ? "EQUALITY" : "RANGE";
        recordColumnUsage(ctx, scope, rhsCol, role, undefined, rawFragment);
      }
    }
  }

  // Combine YEAR(col) = Y AND MONTH(col) = M on the same column if both appeared
  if (ymCandidates.length >= 2) {
    const years = ymCandidates.filter((c) => c.kind === "YEAR" && c.value >= 1000 && c.value <= 9999);
    const months = ymCandidates.filter((c) => c.kind === "MONTH" && c.value >= 1 && c.value <= 12);
    for (const y of years) {
      const m = months.find((mc) => mc.col.raw.toLowerCase() === y.col.raw.toLowerCase());
      if (!m) continue;
      const ymStr = `${String(y.value).padStart(4, "0")}-${String(m.value).padStart(2, "0")}`;
      const range = addOneMonthIso(ymStr);
      if (!range) continue;

      // Remove individual replacements on y and m and emit a combined month range + delete redundant MONTH clause
      ctx.replacements = ctx.replacements.filter(
        (r) =>
          !(r.start === y.predStart && r.end === y.predEnd) &&
          !(r.start === m.predStart && r.end === m.predEnd)
      );
      ctx.replacements.push({
        start: y.predStart,
        end: y.predEnd,
        replacement: `${y.col.raw} >= '${range.start}' AND ${y.col.raw} < '${range.end}'`,
      });
      if (m.precedingAndStart !== undefined) {
        ctx.replacements.push({
          start: m.precedingAndStart,
          end: m.predEnd,
          replacement: "",
        });
      } else if (m.followingAndEnd !== undefined) {
        ctx.replacements.push({
          start: m.predStart,
          end: m.followingAndEnd,
          replacement: "",
        });
      }
    }
  }

  // Detect OR across different columns
  if (hasOr && orColumnGroups.size > 1) {
    const fragment = ctx.query.slice(orSegmentStart, orSegmentEnd).trim();
    addIssue(ctx, {
      severity: "HIGH",
      category: "SUBQUERY_OR_NOT_IN_RISK",
      title: "OR across different columns hinders single B-Tree index seek",
      fragment,
      impact:
        "An OR predicate spanning distinct columns often forces a full scan or expensive index-merge/bitmap-or plan instead of a clean single index seek.",
      fixExplanation:
        "Consider rewriting disjoint OR branches into two indexed SELECT queries combined with UNION ALL (or UNION if rows can overlap), each seeking its own dedicated index.",
    });
  }
}

/**
 * Attempts to rewrite `lhs NOT IN (SELECT col FROM tbl [WHERE ...])` to `NOT EXISTS (...)`.
 */
function tryRewriteNotInToNotExists(
  ctx: AnalysisContext,
  outerScope: ScopeContext,
  lhsTokens: SqlToken[],
  subTokens: SqlToken[],
  fullStart: number,
  fullEnd: number
): TextReplacement | null {
  if (subTokens[0]?.upper !== "SELECT") return null;
  // Locate top-level FROM and optional WHERE inside subquery
  let depth = 0;
  let fromIdx = -1;
  let whereIdx = -1;
  let stopIdx = subTokens.length;

  for (let i = 1; i < subTokens.length; i++) {
    const t = subTokens[i];
    if (t.raw === "(") depth++;
    else if (t.raw === ")") depth--;
    else if (depth === 0) {
      if (t.upper === "UNION" || t.upper === "INTERSECT" || t.upper === "EXCEPT") {
        return null; // Too complex for simple NOT EXISTS rewrite
      }
      if (t.upper === "FROM" && fromIdx === -1) fromIdx = i;
      else if (t.upper === "WHERE" && fromIdx !== -1 && whereIdx === -1) whereIdx = i;
      else if (
        fromIdx !== -1 &&
        (t.upper === "GROUP" || t.upper === "HAVING" || t.upper === "ORDER" || t.upper === "LIMIT" || t.upper === "OFFSET")
      ) {
        stopIdx = i;
        break;
      }
    }
  }

  if (fromIdx <= 1) return null;
  const projTokens = subTokens.slice(1, fromIdx);
  // Skip DISTINCT if present in single-column projection
  const projClean = projTokens[0]?.upper === "DISTINCT" ? projTokens.slice(1) : projTokens;
  if (projClean.some((t) => t.raw === ",")) return null;
  const innerCol = parsePureColumnRef(projClean);
  if (!innerCol) return null;

  const lhsCol = parsePureColumnRef(lhsTokens);
  if (lhsCol) {
    recordColumnUsage(ctx, outerScope, lhsCol, "JOIN", undefined, "NOT EXISTS anti-join");
  }

  // Record anti-join index key on subquery table
  const subFromEnd = whereIdx !== -1 ? whereIdx : stopIdx;
  const subScope: ScopeContext = { tables: [], aliasMap: new Map(outerScope.aliasMap) };
  let fIdx = fromIdx + 1;
  if (fIdx < subFromEnd) {
    parseTableFactor(subTokens, fIdx, ctx, subScope, () => {});
    recordColumnUsage(ctx, subScope, innerCol, "JOIN", undefined, "NOT EXISTS anti-join");
  }

  const lhsText = sliceRaw(ctx.query, lhsTokens, 0, lhsTokens.length - 1);
  const fromEndIdx = whereIdx !== -1 ? whereIdx - 1 : stopIdx - 1;
  const fromClauseText = sliceRaw(ctx.query, subTokens, fromIdx, fromEndIdx);
  if (!fromClauseText) return null;

  if (whereIdx !== -1 && whereIdx + 1 < stopIdx) {
    const wStartOffset = subTokens[whereIdx + 1].start;
    const wEndOffset = subTokens[stopIdx - 1].end;
    const innerWhereRaw = ctx.query.slice(wStartOffset, wEndOffset).trim();
    const innerReplacements = ctx.replacements
      .filter((r) => r.start >= wStartOffset && r.end <= wEndOffset)
      .map((r) => ({
        start: r.start - wStartOffset,
        end: r.end - wStartOffset,
        replacement: r.replacement,
      }));
    const innerWhereRewritten = applyReplacements(innerWhereRaw, innerReplacements);
    // Remove child replacements inside the outer NOT IN span so only the outer rewrite applies
    ctx.replacements = ctx.replacements.filter((r) => r.start < fullStart || r.end > fullEnd);
    return {
      start: fullStart,
      end: fullEnd,
      replacement: `NOT EXISTS (SELECT 1 ${fromClauseText} WHERE ${innerCol.raw} = ${lhsText} AND (${innerWhereRewritten}))`,
    };
  }

  return {
    start: fullStart,
    end: fullEnd,
    replacement: `NOT EXISTS (SELECT 1 ${fromClauseText} WHERE ${innerCol.raw} = ${lhsText})`,
  };
}

/**
 * Splits a comma-separated list (SELECT list, GROUP BY, ORDER BY) at paren depth 0.
 */
function splitCommaItems(tokens: SqlToken[]): SqlToken[][] {
  return splitTopLevelArgs(tokens).filter((item) => item.length > 0);
}

/**
 * Checks SELECT projection list for `SELECT *`, `SELECT alias.*` (ignoring COUNT(*)),
 * and scalar correlated subqueries.
 */
function analyzeSelectProjection(
  projTokens: SqlToken[],
  ctx: AnalysisContext,
  scope: ScopeContext,
  analyzeSubqueryFn: (subTokens: SqlToken[], parentScope: ScopeContext) => void
): void {
  const items = splitCommaItems(projTokens);
  for (const item of items) {
    // Strip leading DISTINCT / DISTINCT ON (...) / TOP N
    let work = item;
    if (work[0]?.upper === "DISTINCT") {
      work = work.slice(1);
      if (work[0]?.upper === "ON" && work[1]?.raw === "(") {
        work = work.slice(findMatchingParen(work, 1) + 1);
      }
    }
    if (work[0]?.upper === "TOP") {
      if (work[1]?.raw === "(") {
        work = work.slice(findMatchingParen(work, 1) + 1);
      } else if (work[1]) {
        work = work.slice(2);
      }
      if (work[0]?.upper === "PERCENT") work = work.slice(1);
    }

    if (work.length === 0) continue;

    // `SELECT *`
    if (work.length === 1 && work[0].raw === "*") {
      addIssue(ctx, {
        severity: "HIGH",
        category: "SELECT_STAR_OVERHEAD",
        title: "SELECT * prevents covering indexes and adds serialization overhead",
        fragment: "SELECT *",
        impact:
          "Fetches every column (including wide NVARCHAR/TEXT/JSONB payloads), forces Key Lookups instead of index-only scans, increases network I/O, and degrades Dapper/ORM mapping.",
        fixExplanation:
          "Specify only the exact columns required by the caller (e.g. SELECT o.id, o.status, o.total) to unlock covering indexes.",
      });
      ctx.replacements.push({
        start: work[0].start,
        end: work[0].end,
        replacement: "* /* specify explicit column list */",
      });
      continue;
    }

    // `SELECT alias.*` or `SELECT schema.table.*`
    if (work.length >= 3 && work[work.length - 1].raw === "*" && work[work.length - 2].raw === ".") {
      const prefix = work.slice(0, -2);
      if (prefix.every((t) => isIdentToken(t) || t.raw === ".")) {
        const frag = sliceRaw(ctx.query, work, 0, work.length - 1);
        addIssue(ctx, {
          severity: "HIGH",
          category: "SELECT_STAR_OVERHEAD",
          title: `SELECT ${frag} breaks covering indexes and fetches unnecessary columns`,
          fragment: `SELECT ${frag}`,
          impact:
            "Expanding all columns from an alias prevents index-only/covering scans, adds network transfer overhead, and risks brittle Dapper mapping on schema changes.",
          fixExplanation: `Replace ${frag} with an explicit column projection list.`,
        });
        ctx.replacements.push({
          start: work[0].start,
          end: work[work.length - 1].end,
          replacement: `${frag} /* specify explicit column list */`,
        });
        continue;
      }
    }

    // Scan for scalar subqueries inside SELECT items (e.g. correlated N+1 subquery)
    for (let i = 0; i < work.length; i++) {
      if (work[i].raw === "(" && (work[i + 1]?.upper === "SELECT" || work[i + 1]?.upper === "WITH")) {
        const closeIdx = findMatchingParen(work, i);
        const sub = work.slice(i + 1, closeIdx);
        const outerAliases = new Set(scope.tables.map((t) => (t.alias || t.shortName).toLowerCase()));
        const innerRefs = extractColumnRefsFromExpr(sub);
        const touchesOuter = innerRefs.some((r) => r.qualifier && outerAliases.has(r.qualifier.toLowerCase()));
        if (touchesOuter) {
          addIssue(ctx, {
            severity: "HIGH",
            category: "SUBQUERY_OR_NOT_IN_RISK",
            title: "Correlated scalar subquery in SELECT projection",
            fragment: sliceRaw(ctx.query, work, i, closeIdx),
            impact:
              "A correlated subquery in the SELECT list can execute once per outer row (row-by-row nested loop overhead).",
            fixExplanation:
              "Replace the correlated scalar subquery with a pre-aggregated CTE / derived table LEFT JOIN or CROSS APPLY.",
          });
        }
        analyzeSubqueryFn(sub, scope);
        i = closeIdx;
      }
    }
  }
}

/**
 * Checks whether a SELECT query is a pure scalar aggregate (e.g. SELECT COUNT(*) FROM tbl without GROUP BY).
 */
function isPureScalarAggregate(projTokens: SqlToken[], hasGroupBy: boolean): boolean {
  if (hasGroupBy) return false;
  const items = splitCommaItems(projTokens);
  if (items.length === 0) return false;
  return items.every((item) => {
    const first = item[0];
    return (
      first?.type === "word" &&
      (first.upper === "COUNT" ||
        first.upper === "SUM" ||
        first.upper === "AVG" ||
        first.upper === "MIN" ||
        first.upper === "MAX") &&
      item[1]?.raw === "("
    );
  });
}

/**
 * Parses and analyzes a single SELECT/UPDATE/DELETE statement or CTE/subquery block.
 */
function analyzeStatementBlock(
  tokens: SqlToken[],
  ctx: AnalysisContext,
  parentScope: ScopeContext | null,
  isTopLevel: boolean
): void {
  if (tokens.length === 0) return;

  const scope: ScopeContext = {
    tables: [],
    aliasMap: new Map(parentScope ? parentScope.aliasMap : []),
  };

  let idx = 0;

  // Handle CTEs: WITH [RECURSIVE] cte1 [(cols)] AS (...), cte2 AS (...)
  if (tokens[idx]?.upper === "WITH") {
    idx++;
    if (tokens[idx]?.upper === "RECURSIVE") idx++;

    while (idx < tokens.length) {
      if (!isIdentToken(tokens[idx])) break;
      const cteName = tokens[idx].value;
      ctx.cteNames.add(cteName.toLowerCase());
      idx++;

      // Optional CTE column list `(col1, col2)`
      if (tokens[idx]?.raw === "(") {
        idx = findMatchingParen(tokens, idx) + 1;
      }

      if (tokens[idx]?.upper === "AS") idx++;
      // Optional MATERIALIZED / NOT MATERIALIZED in Postgres
      if (tokens[idx]?.upper === "NOT" && tokens[idx + 1]?.upper === "MATERIALIZED") idx += 2;
      else if (tokens[idx]?.upper === "MATERIALIZED") idx += 1;

      if (tokens[idx]?.raw === "(") {
        const closeIdx = findMatchingParen(tokens, idx);
        analyzeStatementBlock(tokens.slice(idx + 1, closeIdx), ctx, scope, false);
        idx = closeIdx + 1;
      }

      if (tokens[idx]?.raw === ",") {
        idx++;
        continue;
      }
      break;
    }
  }

  // Handle UNION / INTERSECT / EXCEPT at top level of this token block
  const setOpIndices: number[] = [];
  {
    let depth = 0;
    for (let i = idx; i < tokens.length; i++) {
      if (tokens[i].raw === "(") depth++;
      else if (tokens[i].raw === ")") depth--;
      else if (
        depth === 0 &&
        (tokens[i].upper === "UNION" || tokens[i].upper === "INTERSECT" || tokens[i].upper === "EXCEPT")
      ) {
        setOpIndices.push(i);
      }
    }
  }

  if (setOpIndices.length > 0) {
    let start = idx;
    for (const opIdx of setOpIndices) {
      analyzeStatementBlock(tokens.slice(start, opIdx), ctx, scope, isTopLevel);
      start = opIdx + 1;
      if (tokens[start]?.upper === "ALL" || tokens[start]?.upper === "DISTINCT") start++;
    }
    analyzeStatementBlock(tokens.slice(start), ctx, scope, isTopLevel);
    return;
  }

  const analyzeSubquery = (subTokens: SqlToken[], s: ScopeContext): void => {
    analyzeStatementBlock(subTokens, ctx, s, false);
  };

  // Support UPDATE / DELETE queries cleanly as well as SELECT
  if (tokens[idx]?.upper === "DELETE") {
    idx++;
    if (tokens[idx]?.upper === "FROM") idx++;
    idx = parseTableFactor(tokens, idx, ctx, scope, analyzeSubquery);
    if (tokens[idx]?.upper === "WHERE") {
      let endIdx = tokens.length;
      for (let i = idx + 1; i < tokens.length; i++) {
        if (tokens[i].upper === "RETURNING" || tokens[i].raw === ";") {
          endIdx = i;
          break;
        }
      }
      analyzePredicateList(tokens.slice(idx + 1, endIdx), ctx, scope, false, analyzeSubquery);
    }
    return;
  }

  if (tokens[idx]?.upper === "UPDATE") {
    idx++;
    idx = parseTableFactor(tokens, idx, ctx, scope, analyzeSubquery);
    let whereStart = -1;
    let fromStart = -1;
    let depth = 0;
    for (let i = idx; i < tokens.length; i++) {
      if (tokens[i].raw === "(") depth++;
      else if (tokens[i].raw === ")") depth--;
      else if (depth === 0) {
        if (tokens[i].upper === "FROM" && fromStart === -1) fromStart = i;
        if (tokens[i].upper === "WHERE" && whereStart === -1) whereStart = i;
      }
    }
    if (fromStart !== -1) {
      let fIdx = fromStart + 1;
      while (fIdx < tokens.length && !CLAUSE_STOP_KEYWORDS.has(tokens[fIdx].upper)) {
        fIdx = parseTableFactor(tokens, fIdx, ctx, scope, analyzeSubquery);
        if (tokens[fIdx]?.raw === ",") fIdx++;
        else break;
      }
    }
    if (whereStart !== -1) {
      const endIdx = tokens.findIndex((t, ti) => ti > whereStart && (t.upper === "RETURNING" || t.raw === ";"));
      analyzePredicateList(
        tokens.slice(whereStart + 1, endIdx === -1 ? tokens.length : endIdx),
        ctx,
        scope,
        false,
        analyzeSubquery
      );
    }
    return;
  }

  if (tokens[idx]?.upper !== "SELECT") {
    return;
  }

  // Locate top-level clauses in this SELECT block
  let selectStart = idx + 1;
  let hasTopPagination = false;
  let hasLimitOrFetch = false;

  // Check SELECT [DISTINCT [ON (...)]] [TOP N]
  {
    let p = selectStart;
    if (tokens[p]?.upper === "DISTINCT") {
      p++;
      if (tokens[p]?.upper === "ON" && tokens[p + 1]?.raw === "(") {
        p = findMatchingParen(tokens, p + 1) + 1;
      }
    }
    if (tokens[p]?.upper === "TOP") {
      hasTopPagination = true;
    }
  }

  let depth = 0;
  let fromIdx = -1;
  let whereIdx = -1;
  let groupByIdx = -1;
  let havingIdx = -1;
  let orderByIdx = -1;
  let limitIdx = -1;
  let endBlockIdx = tokens.length;

  for (let i = selectStart; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.raw === "(") depth++;
    else if (t.raw === ")") depth--;
    else if (depth === 0) {
      if (t.raw === ";") {
        endBlockIdx = i;
        break;
      }
      if (t.upper === "FROM" && fromIdx === -1) fromIdx = i;
      else if (t.upper === "WHERE" && whereIdx === -1) whereIdx = i;
      else if (t.upper === "GROUP" && tokens[i + 1]?.upper === "BY" && groupByIdx === -1) groupByIdx = i;
      else if (t.upper === "HAVING" && havingIdx === -1) havingIdx = i;
      else if (t.upper === "ORDER" && tokens[i + 1]?.upper === "BY" && orderByIdx === -1) orderByIdx = i;
      else if (t.upper === "LIMIT" || (t.upper === "FETCH" && (tokens[i + 1]?.upper === "NEXT" || tokens[i + 1]?.upper === "FIRST"))) {
        hasLimitOrFetch = true;
        if (limitIdx === -1) limitIdx = i;
      } else if (t.upper === "OFFSET" && limitIdx === -1) {
        limitIdx = i;
      }
    }
  }

  const projEnd =
    fromIdx !== -1
      ? fromIdx
      : whereIdx !== -1
      ? whereIdx
      : orderByIdx !== -1
      ? orderByIdx
      : limitIdx !== -1
      ? limitIdx
      : endBlockIdx;
  const projTokens = tokens.slice(selectStart, projEnd);

  // Parse FROM + JOINs FIRST so scope.aliasMap is fully populated before analyzing SELECT/WHERE/ORDER BY!
  if (fromIdx !== -1) {
    const fromEnd =
      whereIdx !== -1
        ? whereIdx
        : groupByIdx !== -1
        ? groupByIdx
        : havingIdx !== -1
        ? havingIdx
        : orderByIdx !== -1
        ? orderByIdx
        : limitIdx !== -1
        ? limitIdx
        : endBlockIdx;

    let fIdx = fromIdx + 1;
    while (fIdx < fromEnd) {
      const tok = tokens[fIdx];

      // Comma-separated implicit join
      if (tok.raw === ",") {
        fIdx++;
        continue;
      }

      // Explicit JOIN / APPLY
      if (
        tok.upper === "JOIN" ||
        tok.upper === "INNER" ||
        tok.upper === "LEFT" ||
        tok.upper === "RIGHT" ||
        tok.upper === "FULL" ||
        tok.upper === "CROSS" ||
        tok.upper === "NATURAL"
      ) {
        let isApply = false;
        while (fIdx < fromEnd) {
          const jTok = tokens[fIdx].upper;
          fIdx++;
          if (jTok === "JOIN") break;
          if (jTok === "APPLY") {
            isApply = true;
            break;
          }
        }
        if (fIdx < fromEnd) {
          fIdx = parseTableFactor(tokens, fIdx, ctx, scope, analyzeSubquery);
        }
        if (!isApply && fIdx < fromEnd && tokens[fIdx].upper === "ON") {
          const onStart = fIdx + 1;
          let onDepth = 0;
          let onEnd = onStart;
          while (onEnd < fromEnd) {
            if (tokens[onEnd].raw === "(") onDepth++;
            else if (tokens[onEnd].raw === ")") onDepth--;
            else if (
              onDepth === 0 &&
              (tokens[onEnd].raw === "," ||
                tokens[onEnd].upper === "JOIN" ||
                tokens[onEnd].upper === "INNER" ||
                tokens[onEnd].upper === "LEFT" ||
                tokens[onEnd].upper === "RIGHT" ||
                tokens[onEnd].upper === "FULL" ||
                tokens[onEnd].upper === "CROSS" ||
                tokens[onEnd].upper === "NATURAL" ||
                CLAUSE_STOP_KEYWORDS.has(tokens[onEnd].upper))
            ) {
              break;
            }
            onEnd++;
          }
          analyzePredicateList(tokens.slice(onStart, onEnd), ctx, scope, true, analyzeSubquery);
          fIdx = onEnd;
        } else if (!isApply && fIdx < fromEnd && tokens[fIdx].upper === "USING" && tokens[fIdx + 1]?.raw === "(") {
          const closeUsing = findMatchingParen(tokens, fIdx + 1);
          const usingCols = splitCommaItems(tokens.slice(fIdx + 2, closeUsing));
          for (const uc of usingCols) {
            const colRef = parsePureColumnRef(uc);
            if (colRef) {
              for (const t of scope.tables) {
                if (!t.isCte) {
                  addUsage(ctx, {
                    tableKey: t.key,
                    table: t.table,
                    alias: t.alias,
                    column: colRef.column,
                    role: "JOIN",
                    source: "USING",
                  });
                }
              }
            }
          }
          fIdx = closeUsing + 1;
        }
        continue;
      }

      // First table in FROM
      fIdx = parseTableFactor(tokens, fIdx, ctx, scope, analyzeSubquery);
    }
  }

  // Analyze SELECT projections
  analyzeSelectProjection(projTokens, ctx, scope, analyzeSubquery);

  // Analyze WHERE clause
  if (whereIdx !== -1) {
    const whereEnd =
      groupByIdx !== -1
        ? groupByIdx
        : havingIdx !== -1
        ? havingIdx
        : orderByIdx !== -1
        ? orderByIdx
        : limitIdx !== -1
        ? limitIdx
        : endBlockIdx;
    const whereTokens = tokens.slice(whereIdx + 1, whereEnd);
    analyzePredicateList(whereTokens, ctx, scope, false, analyzeSubquery);
  }

  // Analyze GROUP BY clause
  if (groupByIdx !== -1) {
    const groupEnd =
      havingIdx !== -1
        ? havingIdx
        : orderByIdx !== -1
        ? orderByIdx
        : limitIdx !== -1
        ? limitIdx
        : endBlockIdx;
    const groupItems = splitCommaItems(tokens.slice(groupByIdx + 2, groupEnd));
    for (const gi of groupItems) {
      const col = parsePureColumnRef(gi);
      if (col) {
        recordColumnUsage(ctx, scope, col, "SORT", "ASC", "GROUP BY");
      }
    }
  }

  // Analyze HAVING clause
  if (havingIdx !== -1) {
    const havingEnd = orderByIdx !== -1 ? orderByIdx : limitIdx !== -1 ? limitIdx : endBlockIdx;
    analyzePredicateList(tokens.slice(havingIdx + 1, havingEnd), ctx, scope, false, analyzeSubquery);
  }

  // Analyze ORDER BY clause
  if (orderByIdx !== -1) {
    const orderEnd = limitIdx !== -1 ? limitIdx : endBlockIdx;
    const orderTokens = tokens.slice(orderByIdx + 2, orderEnd);
    const orderItems = splitCommaItems(orderTokens);
    const orderFragment = sliceRaw(ctx.query, tokens, orderByIdx, orderEnd - 1);
    const sortTables = new Set<string>();
    let hasExprSort = false;

    for (const item of orderItems) {
      let dir: "ASC" | "DESC" = "ASC";
      let colSlice = item;
      // Strip trailing NULLS FIRST / NULLS LAST
      if (
        colSlice.length >= 2 &&
        colSlice[colSlice.length - 2].upper === "NULLS" &&
        (colSlice[colSlice.length - 1].upper === "FIRST" || colSlice[colSlice.length - 1].upper === "LAST")
      ) {
        colSlice = colSlice.slice(0, -2);
      }
      if (colSlice.length >= 1) {
        const last = colSlice[colSlice.length - 1];
        if (last.upper === "DESC") {
          dir = "DESC";
          colSlice = colSlice.slice(0, -1);
        } else if (last.upper === "ASC") {
          dir = "ASC";
          colSlice = colSlice.slice(0, -1);
        }
      }

      const col = parsePureColumnRef(colSlice);
      if (col) {
        const tbl = resolveColumnTable(col, scope, ctx);
        if (tbl && !tbl.isCte) {
          sortTables.add(tbl.key);
          recordColumnUsage(ctx, scope, col, "SORT", dir, orderFragment);
        }
      } else if (colSlice.length > 0 && colSlice[0].type !== "number") {
        hasExprSort = true;
      }
    }

    if (hasExprSort) {
      addIssue(ctx, {
        severity: "HIGH",
        category: "UNINDEXED_SORT",
        title: "ORDER BY uses an expression/function instead of an indexable column",
        fragment: orderFragment,
        impact:
          "Sorting by computed expressions forces an in-memory/tempdb Sort operation on the entire candidate set.",
        fixExplanation:
          "Sort directly on an indexed column or create an expression/computed column index matching the sort expression.",
      });
    } else if (sortTables.size > 1) {
      addIssue(ctx, {
        severity: "HIGH",
        category: "UNINDEXED_SORT",
        title: "ORDER BY spans columns from multiple tables",
        fragment: orderFragment,
        impact:
          "No single-table B-Tree index can satisfy a sort across multiple tables, forcing a materialization and full Sort operator.",
        fixExplanation:
          "Keep ORDER BY columns aligned to the driving table's composite index prefix whenever possible, or paginate after filtering to minimal rows.",
      });
    } else if (orderItems.length > 0 && scope.tables.some((t) => !t.isCte)) {
      addIssue(ctx, {
        severity: "MEDIUM",
        category: "UNINDEXED_SORT",
        title: "ORDER BY requires aligned composite index to avoid sort spill",
        fragment: orderFragment,
        impact:
          "Without a composite index trailing the equality/join keys with matching sort direction, the engine must buffer and sort all matching rows in memory or temp disk.",
        fixExplanation:
          "Append the ORDER BY column(s) and direction(s) after EQUALITY/JOIN columns in the recommended composite index.",
      });
    }
  }

  // Check pagination on outer query (non-scalar-aggregate SELECT)
  if (
    isTopLevel &&
    !hasTopPagination &&
    !hasLimitOrFetch &&
    fromIdx !== -1 &&
    !isPureScalarAggregate(projTokens, groupByIdx !== -1)
  ) {
    const frag =
      orderByIdx !== -1
        ? sliceRaw(ctx.query, tokens, orderByIdx, (limitIdx !== -1 ? limitIdx : endBlockIdx) - 1)
        : sliceRaw(ctx.query, tokens, idx, Math.min(idx + 5, endBlockIdx - 1));
    addIssue(ctx, {
      severity: "MEDIUM",
      category: "MISSING_PAGINATION_LIMIT",
      title:
        orderByIdx !== -1
          ? "ORDER BY without pagination (LIMIT / TOP / OFFSET FETCH)"
          : "Unbounded SELECT without LIMIT / TOP / OFFSET FETCH",
      fragment: frag,
      impact:
        orderByIdx !== -1
          ? "Sorting an unbounded result set without LIMIT/TOP/OFFSET FETCH prevents Top-N heap sort optimization and can transfer excessive rows."
          : "An unbounded SELECT can return arbitrarily large result sets, causing memory pressure and network timeouts.",
      fixExplanation:
        ctx.dialect === "sqlserver"
          ? "Add TOP (@limit) or ORDER BY ... OFFSET @offset ROWS FETCH NEXT @limit ROWS ONLY."
          : "Add LIMIT @limit OFFSET @offset (or keyset cursor pagination WHERE id > @lastId ORDER BY id LIMIT @limit).",
    });
  }
}

/**
 * Applies non-overlapping text replacements cleanly from right to left.
 */
function applyReplacements(query: string, replacements: TextReplacement[]): string {
  if (replacements.length === 0) return query;

  // Sort by start ascending, wider span first in case of exact start ties
  const sorted = [...replacements].sort((a, b) => a.start - b.start || b.end - a.end);
  const nonOverlapping: TextReplacement[] = [];
  let lastEnd = -1;
  for (const r of sorted) {
    if (r.start >= lastEnd) {
      nonOverlapping.push(r);
      lastEnd = r.end;
    }
  }

  let result = query;
  for (let i = nonOverlapping.length - 1; i >= 0; i--) {
    const r = nonOverlapping[i];
    result = result.slice(0, r.start) + r.replacement + result.slice(r.end);
  }
  return result.trim();
}

/**
 * Formats rewritten SQL cleanly while preserving comments, strings, parameters, and unknown dialects.
 */
function formatSql(sql: string): string {
  const trimmed = sql.trim();
  if (!trimmed) return "";

  const tokens = tokenizeSql(trimmed);
  const sig = tokens.filter((t) => t.type !== "whitespace");
  if (sig.length === 0) return trimmed;

  const out: string[] = [];
  let depth = 0;
  let inBetween = false;
  let currentClause = "";

  const pushNewline = (extraIndent = 0): void => {
    const indent = "  ".repeat(Math.max(0, depth + extraIndent));
    out.push("\n" + indent);
  };

  for (let i = 0; i < sig.length; i++) {
    const t = sig[i];
    const prev = i > 0 ? sig[i - 1] : undefined;
    const next = i + 1 < sig.length ? sig[i + 1] : undefined;

    if (t.type === "comment") {
      if (out.length > 0 && !out[out.length - 1].endsWith("\n")) {
        out.push(" ");
      }
      out.push(t.raw);
      if (t.raw.startsWith("--")) {
        pushNewline();
      }
      continue;
    }

    const displayRaw = t.type === "word" && MAJOR_FORMAT_KEYWORDS.has(t.upper) ? t.upper : t.raw;

    if (t.raw === "(") {
      const noSpaceBefore =
        prev &&
        (prev.raw === "(" ||
          (prev.type === "word" && !MAJOR_FORMAT_KEYWORDS.has(prev.upper)) ||
          prev.upper === "CAST" ||
          prev.upper === "CONVERT" ||
          prev.upper === "EXTRACT" ||
          prev.upper === "DATEPART" ||
          prev.upper === "DATE_PART" ||
          prev.upper === "DATE_TRUNC" ||
          prev.upper === "COALESCE" ||
          prev.upper === "ISNULL" ||
          prev.upper === "YEAR" ||
          prev.upper === "MONTH" ||
          prev.upper === "UPPER" ||
          prev.upper === "LOWER" ||
          prev.upper === "LEFT" ||
          prev.upper === "SUBSTRING" ||
          prev.upper === "COUNT" ||
          prev.upper === "SUM" ||
          prev.upper === "AVG" ||
          prev.upper === "MIN" ||
          prev.upper === "MAX" ||
          prev.upper === "DATEFROMPARTS" ||
          prev.upper === "DATEADD" ||
          prev.upper === "make_date");
      if (out.length > 0 && !noSpaceBefore && !out[out.length - 1].endsWith("\n")) {
        out.push(" ");
      }
      out.push("(");
      depth++;
      continue;
    }

    if (t.raw === ")") {
      depth = Math.max(0, depth - 1);
      out.push(")");
      continue;
    }

    if (t.raw === "," || t.raw === ";") {
      out.push(t.raw);
      continue;
    }

    if (t.raw === "." || t.raw === "::") {
      out.push(t.raw);
      continue;
    }

    // Track BETWEEN ... AND so BETWEEN bounds stay inline
    if (t.upper === "BETWEEN") inBetween = true;
    if (t.upper === "AND" && inBetween) {
      inBetween = false;
      out.push(" AND");
      continue;
    }

    // Break onto new lines for major clauses at current block depth
    const isMajorBreak =
      t.upper === "SELECT" ||
      t.upper === "FROM" ||
      t.upper === "WHERE" ||
      t.upper === "HAVING" ||
      t.upper === "LIMIT" ||
      t.upper === "OFFSET" ||
      t.upper === "FETCH" ||
      t.upper === "UNION" ||
      t.upper === "INTERSECT" ||
      t.upper === "EXCEPT" ||
      t.upper === "RETURNING" ||
      (t.upper === "GROUP" && next?.upper === "BY") ||
      (t.upper === "ORDER" && next?.upper === "BY") ||
      t.upper === "INNER" ||
      t.upper === "LEFT" ||
      t.upper === "RIGHT" ||
      t.upper === "FULL" ||
      (t.upper === "CROSS" && (next?.upper === "JOIN" || next?.upper === "APPLY")) ||
      (t.upper === "OUTER" && next?.upper === "APPLY") ||
      (t.upper === "JOIN" &&
        prev?.upper !== "INNER" &&
        prev?.upper !== "LEFT" &&
        prev?.upper !== "RIGHT" &&
        prev?.upper !== "FULL" &&
        prev?.upper !== "CROSS" &&
        prev?.upper !== "NATURAL" &&
        prev?.upper !== "OUTER");

    if (isMajorBreak && out.length > 0) {
      if (t.upper === "SELECT" || t.upper === "FROM" || t.upper === "WHERE" || t.upper === "GROUP" || t.upper === "ORDER" || t.upper === "HAVING" || t.upper === "LIMIT") {
        currentClause = t.upper;
      }
      if (!(prev?.raw === "(")) {
        pushNewline();
      }
      out.push(displayRaw);
      continue;
    }

    if (t.upper === "AND" && depth === 0 && (currentClause === "WHERE" || currentClause === "HAVING")) {
      // Keep paired half-open range bounds `col >= ... AND col < ...` on the same line
      const isRangeUpperHalf =
        (next?.type === "word" || next?.type === "quoted_ident") &&
        ((sig[i + 2]?.raw === "<" || sig[i + 2]?.raw === "<=") ||
          (sig[i + 2]?.raw === "." && (sig[i + 4]?.raw === "<" || sig[i + 4]?.raw === "<=")));
      if (isRangeUpperHalf) {
        out.push(" AND");
      } else {
        pushNewline(1);
        out.push("AND");
      }
      continue;
    }

    const noSpaceAfterPrev =
      !prev ||
      prev.raw === "(" ||
      prev.raw === "." ||
      prev.raw === "::" ||
      (prev.type === "comment" && prev.raw.startsWith("--")) ||
      (prev.raw === "-" && (prev === sig[0] || sig[i - 2]?.type === "op" || sig[i - 2]?.raw === "(" || sig[i - 2]?.raw === ","));

    if (!noSpaceAfterPrev && !out[out.length - 1]?.endsWith("\n")) {
      out.push(" ");
    }
    out.push(displayRaw);
  }

  return out
    .join("")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function sanitizeIdentForName(name: string): string {
  const short = name.includes(".") ? name.split(".").pop() ?? name : name;
  return short.replace(/[^A-Za-z0-9_]/g, "_").replace(/^_+|_+$/g, "").toLowerCase() || "tbl";
}

function formatPgTableName(table: string): string {
  return table
    .split(".")
    .map((part) => (/^[A-Za-z_][A-Za-z0-9_$]*$/.test(part) ? part : `"${part.replace(/"/g, '""')}"`))
    .join(".");
}

function formatMssqlTableName(table: string): string {
  return table
    .split(".")
    .map((part) => (/^[A-Za-z_][A-Za-z0-9_]*$/.test(part) ? part : `[${part.replace(/\]/g, "]]")}]`))
    .join(".");
}

function formatIdentCol(col: string, dialect: "postgres" | "sqlserver"): string {
  if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(col)) return col;
  return dialect === "postgres" ? `"${col.replace(/"/g, '""')}"` : `[${col.replace(/\]/g, "]]")}]`;
}

/**
 * Generates composite B-Tree and GIN_TRGM/Full-Text index recommendations per table/alias,
 * ordering columns by selectivity: EQUALITY -> JOIN -> RANGE -> SORT (with DESC if specified).
 */
function buildRecommendedIndexes(ctx: AnalysisContext): RecommendedIndex[] {
  const grouped = new Map<string, { table: string; alias: string; usages: ColumnUsage[] }>();

  for (const u of ctx.usages) {
    let bucket = grouped.get(u.tableKey);
    if (!bucket) {
      bucket = { table: u.table, alias: u.alias, usages: [] };
      grouped.set(u.tableKey, bucket);
    }
    bucket.usages.push(u);
  }

  const recommendations: RecommendedIndex[] = [];
  const usedIndexNames = new Set<string>();

  const uniqueIndexName = (base: string): string => {
    const truncated = base.slice(0, 60).replace(/_+$/, "") || "idx_custom";
    if (!usedIndexNames.has(truncated)) {
      usedIndexNames.add(truncated);
      return truncated;
    }
    let counter = 2;
    while (usedIndexNames.has(`${truncated.slice(0, 56).replace(/_+$/, "")}_${counter}`)) {
      counter++;
    }
    const next = `${truncated.slice(0, 56).replace(/_+$/, "")}_${counter}`;
    usedIndexNames.add(next);
    return next;
  };

  for (const bucket of grouped.values()) {
    const trgmCols = new Map<string, ColumnUsage>();
    const btreeCols = new Map<
      string,
      {
        column: string;
        role: "EQUALITY" | "JOIN" | "RANGE" | "SORT";
        direction?: "ASC" | "DESC";
      }
    >();

    for (const u of bucket.usages) {
      const colKey = u.column.toLowerCase();
      if (u.role === "GIN_TRGM") {
        if (!trgmCols.has(colKey)) trgmCols.set(colKey, u);
        continue;
      }

      const existing = btreeCols.get(colKey);
      if (!existing) {
        btreeCols.set(colKey, {
          column: u.column,
          role: u.role,
          ...(u.role === "SORT" && u.direction ? { direction: u.direction } : u.direction === "DESC" ? { direction: "DESC" } : {}),
        });
      } else {
        // Keep highest-selectivity role (EQUALITY < JOIN < RANGE < SORT), but preserve DESC if specified
        if (ROLE_PRIORITY[u.role] < ROLE_PRIORITY[existing.role]) {
          existing.role = u.role;
          if (existing.direction === "ASC" && existing.role !== "SORT") {
            delete existing.direction;
          }
        }
        if (u.direction === "DESC") {
          existing.direction = "DESC";
        } else if (existing.role === "SORT" && !existing.direction && u.direction) {
          existing.direction = u.direction;
        }
      }
    }

    const orderedBtreeCols = Array.from(btreeCols.values()).sort(
      (a, b) => ROLE_PRIORITY[a.role] - ROLE_PRIORITY[b.role]
    );

    const cleanTable = sanitizeIdentForName(bucket.table);
    const pgTable = formatPgTableName(bucket.table);
    const mssqlTable = formatMssqlTableName(bucket.table);

    if (orderedBtreeCols.length > 0) {
      const colSuffix = orderedBtreeCols.map((c) => sanitizeIdentForName(c.column)).join("_");
      const indexName = uniqueIndexName(`idx_${cleanTable}_${colSuffix}`);
      const pgColSpecs = orderedBtreeCols
        .map((c) => `${formatIdentCol(c.column, "postgres")}${c.direction === "DESC" ? " DESC" : ""}`)
        .join(", ");
      const mssqlColSpecs = orderedBtreeCols
        .map((c) => `${formatIdentCol(c.column, "sqlserver")}${c.direction === "DESC" ? " DESC" : ""}`)
        .join(", ");

      const roleSummary = orderedBtreeCols
        .map((c) => `${c.column} (${c.role}${c.direction ? ` ${c.direction}` : ""})`)
        .join(" -> ");

      recommendations.push({
        table: bucket.table,
        ...(bucket.alias ? { alias: bucket.alias } : {}),
        columns: orderedBtreeCols,
        indexName,
        postgresDdl: `CREATE INDEX CONCURRENTLY IF NOT EXISTS ${indexName} ON ${pgTable} (${pgColSpecs});`,
        sqlServerDdl: `CREATE NONCLUSTERED INDEX ${indexName} ON ${mssqlTable} (${mssqlColSpecs}) WITH (ONLINE = ON);`,
        rationale: `Ordered by B-Tree selectivity (EQUALITY -> JOIN -> RANGE -> SORT): ${roleSummary}.`,
      });
    }

    for (const trgm of trgmCols.values()) {
      const cleanCol = sanitizeIdentForName(trgm.column);
      const indexName = uniqueIndexName(`idx_${cleanTable}_${cleanCol}_trgm`);
      const pgCol = formatIdentCol(trgm.column, "postgres");
      const mssqlCol = formatIdentCol(trgm.column, "sqlserver");

      recommendations.push({
        table: bucket.table,
        ...(bucket.alias ? { alias: bucket.alias } : {}),
        columns: [{ column: trgm.column, role: "GIN_TRGM" }],
        indexName,
        postgresDdl: `CREATE INDEX CONCURRENTLY IF NOT EXISTS ${indexName} ON ${pgTable} USING GIN (${pgCol} gin_trgm_ops);`,
        sqlServerDdl: `CREATE FULLTEXT INDEX ON ${mssqlTable} (${mssqlCol}) KEY INDEX PK_${cleanTable};`,
        rationale: `Leading-wildcard LIKE/ILIKE on ${trgm.column} requires a GIN trigram index (pg_trgm) in PostgreSQL or a Full-Text Index (with CONTAINS) in SQL Server.`,
      });
    }
  }

  return recommendations;
}

/**
 * Adds UNINDEXED_FILTER_OR_JOIN advisory when SARGable filter/join columns exist on non-PK patterns.
 */
function emitUnindexedFilterAdvisory(ctx: AnalysisContext): void {
  const filterOrJoinCols = ctx.usages.filter((u) => u.role === "EQUALITY" || u.role === "JOIN" || u.role === "RANGE");
  if (filterOrJoinCols.length === 0) return;

  // Avoid noisy advisory for a trivial single-column `id = ...` lookup with no joins
  if (
    filterOrJoinCols.length === 1 &&
    filterOrJoinCols[0].role === "EQUALITY" &&
    /^id$/i.test(filterOrJoinCols[0].column) &&
    ctx.tablesDetected.length <= 1
  ) {
    return;
  }

  const colList = Array.from(
    new Set(filterOrJoinCols.map((u) => `${u.alias || u.table}.${u.column} (${u.role})`))
  ).join(", ");

  addIssue(
    ctx,
    {
      severity: "MEDIUM",
      category: "UNINDEXED_FILTER_OR_JOIN",
      title: "Filter and JOIN columns require explicit composite indexing",
      fragment: colList,
      impact:
        "PostgreSQL and SQL Server do not automatically create indexes on foreign keys or WHERE filter predicates; missing indexes force sequential scans or nested-loop table scans.",
      fixExplanation:
        "Apply the recommended composite index(es) ordered EQUALITY -> JOIN -> RANGE -> SORT in indexScript.",
    },
    "UNINDEXED_FILTER_OR_JOIN::summary"
  );
}

function buildIndexScript(
  recommendations: RecommendedIndex[],
  dialect: "postgres" | "sqlserver"
): string {
  if (recommendations.length === 0) return "";

  const lines: string[] = [];
  if (dialect === "postgres") {
    lines.push("-- PostgreSQL Online Index Migration Script");
    if (recommendations.some((r) => r.columns.some((c) => c.role === "GIN_TRGM"))) {
      lines.push("CREATE EXTENSION IF NOT EXISTS pg_trgm;");
    }
    for (const rec of recommendations) {
      lines.push(`-- ${rec.table}${rec.alias ? ` (${rec.alias})` : ""}: ${rec.rationale}`);
      lines.push(rec.postgresDdl);
    }
  } else {
    lines.push("-- SQL Server Online Index Migration Script");
    if (recommendations.some((r) => r.columns.some((c) => c.role === "GIN_TRGM"))) {
      lines.push("-- Note: Ensure a FULLTEXT CATALOG exists and replace PK_<table> with actual primary key index name.");
    }
    for (const rec of recommendations) {
      lines.push(`-- ${rec.table}${rec.alias ? ` (${rec.alias})` : ""}: ${rec.rationale}`);
      lines.push(rec.sqlServerDdl);
    }
  }

  return lines.join("\n");
}

function computeHealthScore(issues: SqlIssue[]): number {
  let score = 100;
  for (const issue of issues) {
    score -= ISSUE_SEVERITY_PENALTY[issue.severity];
  }
  return Math.max(0, Math.min(100, score));
}

/**
 * Analyzes a SQL query for dialect, table/alias mapping, Non-SARGable predicates,
 * anti-patterns, SARGable rewrites, and composite index DDL recommendations.
 */
export function analyzeSqlQuery(input: SqlSurgeonInput): SqlSurgeonResult {
  const rawQuery = input.query ?? "";
  const allTokens = tokenizeSql(rawQuery);
  const sigTokens = significantTokens(allTokens);
  const detectedDialect = detectDialect(sigTokens, input.dialect);

  if (sigTokens.length === 0) {
    return {
      detectedDialect,
      healthScore: 100,
      tablesDetected: [],
      issues: [],
      rewrittenQuery: rawQuery.trim(),
      recommendedIndexes: [],
      indexScript: "",
    };
  }

  const ctx: AnalysisContext = {
    query: rawQuery,
    dialect: detectedDialect,
    cteNames: new Set<string>(),
    tablesDetected: [],
    tableSeenKeys: new Set<string>(),
    globalAliasMap: new Map<string, TableEntry>(),
    issues: [],
    issueDedupe: new Set<string>(),
    replacements: [],
    usages: [],
  };

  // Support semicolon-separated multi-statement SQL if provided
  let stmtStart = 0;
  let depth = 0;
  const statements: SqlToken[][] = [];
  for (let i = 0; i < sigTokens.length; i++) {
    if (sigTokens[i].raw === "(") depth++;
    else if (sigTokens[i].raw === ")") depth = Math.max(0, depth - 1);
    else if (sigTokens[i].raw === ";" && depth === 0) {
      if (i > stmtStart) statements.push(sigTokens.slice(stmtStart, i));
      stmtStart = i + 1;
    }
  }
  if (stmtStart < sigTokens.length) {
    statements.push(sigTokens.slice(stmtStart));
  }

  for (const stmt of statements) {
    analyzeStatementBlock(stmt, ctx, null, true);
  }

  emitUnindexedFilterAdvisory(ctx);

  const rewrittenRaw = applyReplacements(rawQuery, ctx.replacements);
  const rewrittenQuery = formatSql(rewrittenRaw);
  const recommendedIndexes = buildRecommendedIndexes(ctx);
  const indexScript = buildIndexScript(recommendedIndexes, detectedDialect);
  const healthScore = computeHealthScore(ctx.issues);

  return {
    detectedDialect,
    healthScore,
    tablesDetected: ctx.tablesDetected,
    issues: ctx.issues,
    rewrittenQuery,
    recommendedIndexes,
    indexScript,
  };
}
