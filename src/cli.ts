#!/usr/bin/env node

import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { Command, Option } from "commander";
import {
  compareContracts,
  type ContractSourceFormat,
} from "./core/contractGuard.js";
import { performErrorAutopsy } from "./core/errorAutopsy.js";
import { forgePolyglotArtifacts } from "./core/polyglotForge.js";
import { auditPrDiff } from "./core/prGatekeeper.js";
import { analyzeSqlQuery, type SqlDialect } from "./core/sqlSurgeon.js";
import { startWebStudio } from "./studio/webServer.js";

const RULES_START_MARKER = "<!-- DEV-CORTEX-MCP:START -->";
const RULES_END_MARKER = "<!-- DEV-CORTEX-MCP:END -->";

interface McpServerEntry {
  command: string;
  args: string[];
}

interface PrCommandOptions {
  diff?: string;
  staged?: boolean;
  base?: string;
  strict?: boolean;
  json?: boolean;
}

interface ForgeCommandOptions {
  name?: string;
  maxLen?: string;
  namespace?: string;
  dialect: "postgres" | "sqlserver" | "both";
  outDir?: string;
  json?: boolean;
}

interface SqlCommandOptions {
  dialect: SqlDialect;
  json?: boolean;
}

interface ContractCommandOptions {
  json?: boolean;
}

interface AutopsyCommandOptions {
  root?: string;
  radius?: string;
  json?: boolean;
}

interface StudioCommandOptions {
  port: string;
  open: boolean;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function resolveDistIndexPath(): string {
  const selfPath = fileURLToPath(import.meta.url);
  const selfDir = path.dirname(selfPath);
  if (selfPath.endsWith(".ts")) {
    return path.resolve(selfDir, "..", "dist", "index.js");
  }
  return path.resolve(selfDir, "index.js");
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function readRequiredFile(filePath: string, label: string): string {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`${label} not found: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  if (!stat.isFile()) {
    throw new Error(`${label} is not a regular file: ${resolved}`);
  }
  return fs.readFileSync(resolved, "utf8");
}

function looksLikeFilePath(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || /[\r\n]/.test(trimmed)) {
    return false;
  }
  if (/^(?:\.\.?[\\/]|\/(?![*])|[A-Za-z]:[\\/])/.test(trimmed)) {
    return true;
  }
  if (/^https?:\/\//i.test(trimmed) || /\/\*|\*\//.test(trimmed)) {
    return false;
  }
  if (
    !/\s/.test(trimmed) &&
    (/\.(?:sql|log|txt|trace|json|cs|ts|diff|patch)$/i.test(trimmed) ||
      (/[\\/]/.test(trimmed) && !/[=();'"*?:]/.test(trimmed)))
  ) {
    return true;
  }
  if (
    /[\\/]/.test(trimmed) &&
    /\.(?:sql|log|txt|trace|json|cs|ts|diff|patch)$/i.test(trimmed) &&
    !/[=();'"*?]/.test(trimmed) &&
    !/^(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|WITH|EXPLAIN|MERGE|EXEC|CALL|Error|System\.|TypeError|ReferenceError)\b/i.test(
      trimmed
    )
  ) {
    return true;
  }
  return false;
}

function readFileOrRawInput(inputOrPath: string): string {
  const resolved = path.resolve(inputOrPath);
  if (fs.existsSync(resolved)) {
    const stat = fs.statSync(resolved);
    if (stat.isFile()) {
      return fs.readFileSync(resolved, "utf8");
    }
    throw new Error(`Input path exists and is not a regular file: ${resolved}`);
  }
  if (looksLikeFilePath(inputOrPath)) {
    throw new Error(`Input file not found: ${resolved}`);
  }
  return inputOrPath;
}

function parseIntegerOption(
  raw: string,
  flagName: string,
  min: number,
  max?: number,
): number {
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    throw new Error(`Invalid integer value for ${flagName}: "${raw}"`);
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < min || (max !== undefined && parsed > max)) {
    const bounds = max !== undefined ? `${min}..${max}` : `>= ${min}`;
    throw new Error(`Value for ${flagName} must be an integer (${bounds}), got ${raw}`);
  }
  return parsed;
}

function printSection(title: string, content: string): void {
  console.log("");
  console.log(`--- ${title} ---`);
  console.log(content.trimEnd());
}

function stripJsonCommentsAndTrailingCommas(raw: string): string {
  // Pass 1: strip // line comments and /* */ block comments outside string literals
  let noComments = "";
  let inString = false;
  let i = 0;

  while (i < raw.length) {
    const ch = raw[i];
    const next = raw[i + 1];

    if (inString) {
      noComments += ch;
      if (ch === "\\" && i + 1 < raw.length) {
        noComments += raw[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      i++;
      continue;
    }

    if (ch === '"') {
      inString = true;
      noComments += ch;
      i++;
      continue;
    }

    if (ch === "/" && next === "/") {
      i += 2;
      while (i < raw.length && raw[i] !== "\n" && raw[i] !== "\r") {
        i++;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      i += 2;
      while (i < raw.length && !(raw[i] === "*" && raw[i + 1] === "/")) {
        if (raw[i] === "\n" || raw[i] === "\r") {
          noComments += raw[i];
        }
        i++;
      }
      if (i >= raw.length) {
        throw new Error("Unterminated /* */ block comment in JSONC.");
      }
      i += 2;
      continue;
    }

    noComments += ch;
    i++;
  }

  // Pass 2: strip trailing commas before } or ] outside string literals
  let out = "";
  inString = false;
  for (let j = 0; j < noComments.length; j++) {
    const ch = noComments[j];
    if (inString) {
      out += ch;
      if (ch === "\\" && j + 1 < noComments.length) {
        out += noComments[j + 1];
        j++;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === ",") {
      let k = j + 1;
      while (k < noComments.length && /\s/.test(noComments[k])) {
        k++;
      }
      if (k < noComments.length && (noComments[k] === "}" || noComments[k] === "]")) {
        continue;
      }
    }

    out += ch;
  }

  return out;
}

interface PreparedFileWrite {
  filePath: string;
  content: string;
  status: "created" | "updated" | "appended";
}

function prepareMcpJsonWrite(
  targetDir: string,
  distIndexPath: string,
): PreparedFileWrite {
  const vscodeDir = path.join(targetDir, ".vscode");
  if (fs.existsSync(vscodeDir) && !fs.statSync(vscodeDir).isDirectory()) {
    throw new Error(`.vscode path exists and is not a directory: ${vscodeDir}`);
  }

  const mcpJsonPath = path.join(vscodeDir, "mcp.json");
  const existed = fs.existsSync(mcpJsonPath);
  const serverEntry: McpServerEntry = {
    command: "node",
    args: [distIndexPath],
  };

  let config: Record<string, unknown> = {};

  if (existed) {
    if (!fs.statSync(mcpJsonPath).isFile()) {
      throw new Error(`Expected ${mcpJsonPath} to be a regular file.`);
    }
    const raw = fs.readFileSync(mcpJsonPath, "utf8").replace(/^\uFEFF/, "").trim();
    if (raw.length > 0) {
      let parsed: unknown;
      try {
        const normalized = stripJsonCommentsAndTrailingCommas(raw).trim();
        parsed = normalized.length > 0 ? JSON.parse(normalized) : {};
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(`Invalid JSON in existing ${mcpJsonPath}: ${msg}`);
      }
      if (!isPlainObject(parsed)) {
        throw new Error(`Expected JSON object in ${mcpJsonPath}`);
      }
      config = { ...parsed };
    }
  }

  if (config.servers !== undefined && !isPlainObject(config.servers)) {
    throw new Error(`Expected 'servers' to be a JSON object in ${mcpJsonPath}`);
  }
  if (config.mcpServers !== undefined && !isPlainObject(config.mcpServers)) {
    throw new Error(`Expected 'mcpServers' to be a JSON object in ${mcpJsonPath}`);
  }

  const hasServers = isPlainObject(config.servers);
  const hasMcpServers = isPlainObject(config.mcpServers);

  if (hasServers) {
    config.servers = {
      ...(config.servers as Record<string, unknown>),
      "dev-cortex": serverEntry,
    };
  }

  if (hasMcpServers) {
    config.mcpServers = {
      ...(config.mcpServers as Record<string, unknown>),
      "dev-cortex": serverEntry,
    };
  }

  if (!hasServers && !hasMcpServers) {
    config.servers = {
      "dev-cortex": serverEntry,
    };
  }

  return {
    filePath: mcpJsonPath,
    content: `${JSON.stringify(config, null, 2)}\n`,
    status: existed ? "updated" : "created",
  };
}

function buildDevCortexRulesBlock(): string {
  return `${RULES_START_MARKER}
## Dev Cortex MCP — Engineering Guardrails & Automation

This project has **dev-cortex** configured in \`.vscode/mcp.json\`. Use these 5 \`cortex_*\` MCP tools alongside any existing workspace rules (including \`token-diet\`):

- **\`cortex_pr_gatekeeper\`**: Audit unified git diffs before opening or merging a PR for 8 high-risk patterns (\`N_PLUS_ONE_IN_LOOP\`, \`RAW_SQL_INTERPOLATION\`, \`SWALLOWED_EXCEPTIONS\`, \`HARDCODED_SECRETS\`, \`SYNC_OVER_ASYNC_OR_UNAWAITED\`, \`MISSING_CANCELLATION_TOKEN\`, \`ERP_STRING_OVERFLOW_RISK\`, \`UNBOUNDED_SELECT_OR_MISSING_DISPOSE\`) and generate an Executive PR Markdown summary.
- **\`cortex_polyglot_forge\`**: Convert JSON payloads or SQL \`CREATE TABLE\` DDL into synchronized .NET 8 immutable records, Dapper repositories (\`IDbConnection\` + \`DynamicParameters\` + \`CommandDefinition\`), ERP string sanitizers, TypeScript + Zod v4 schemas, and PostgreSQL/SQL Server DDL.
- **\`cortex_sql_surgeon\`**: Analyze SQL queries for Non-SARGable predicates (\`YEAR()\`, \`UPPER()\`, \`CAST()\`, \`COALESCE()\`), \`SELECT *\`, and leading-wildcard \`LIKE '%...'\`; produce SARGable rewrites and selectivity-ordered composite \`CREATE INDEX\` scripts.
- **\`cortex_contract_guard\`**: Detect schema drift (missing fields, type mismatches, nullability drift) between backend C# records/classes (\`[JsonPropertyName]\`) and frontend TypeScript interfaces or JSON payloads, and generate synchronization patches.
- **\`cortex_error_autopsy\`**: Parse .NET, Node.js/TypeScript, SQL Server, and PostgreSQL stack traces, correlate frames to local source files, extract suspicious expressions, and synthesize a defensive fix plus an xUnit or Vitest unit test.
${RULES_END_MARKER}`;
}

function prepareDelimitedRulesWrite(
  filePath: string,
  block: string,
): PreparedFileWrite {
  if (!fs.existsSync(filePath)) {
    return {
      filePath,
      content: `${block}\n`,
      status: "created",
    };
  }

  const stat = fs.statSync(filePath);
  if (!stat.isFile()) {
    throw new Error(`Rules path exists and is not a file: ${filePath}`);
  }

  const existing = fs.readFileSync(filePath, "utf8");
  const startIdx = existing.indexOf(RULES_START_MARKER);
  if (startIdx === -1 && existing.includes(RULES_END_MARKER)) {
    throw new Error(`Found ${RULES_END_MARKER} without matching ${RULES_START_MARKER} in ${filePath}`);
  }
  const endIdx =
    startIdx !== -1
      ? existing.indexOf(RULES_END_MARKER, startIdx + RULES_START_MARKER.length)
      : -1;

  if (startIdx !== -1 && endIdx === -1) {
    throw new Error(`Found ${RULES_START_MARKER} without matching ${RULES_END_MARKER} in ${filePath}`);
  }

  if (startIdx !== -1 && endIdx !== -1) {
    const before = existing.slice(0, startIdx);
    const after = existing.slice(endIdx + RULES_END_MARKER.length);
    const merged = `${before}${block}${after}`;
    const normalized = merged.endsWith("\n") ? merged : `${merged}\n`;
    return {
      filePath,
      content: normalized,
      status: "updated",
    };
  }

  if (existing.trim().length === 0) {
    return {
      filePath,
      content: `${block}\n`,
      status: "appended",
    };
  }

  const trimmedEnd = existing.replace(/[ \t]*(\r?\n)+$/, "");
  return {
    filePath,
    content: `${trimmedEnd}\n\n${block}\n`,
    status: "appended",
  };
}

function handleInit(targetDirArg?: string): void {
  const targetDir = path.resolve(targetDirArg ?? process.cwd());

  if (fs.existsSync(targetDir) && !fs.statSync(targetDir).isDirectory()) {
    throw new Error(`Target path is not a directory: ${targetDir}`);
  }

  const distIndexPath = resolveDistIndexPath();
  const mcpPlan = prepareMcpJsonWrite(targetDir, distIndexPath);
  const rulesBlock = buildDevCortexRulesBlock();

  const rulesFiles = [".antigravityrules", ".cursorrules"] as const;
  const rulePlans = rulesFiles.map((filename) => ({
    filename,
    plan: prepareDelimitedRulesWrite(path.join(targetDir, filename), rulesBlock),
  }));

  // Commit all validated changes only after every target file passes validation
  fs.mkdirSync(targetDir, { recursive: true });
  fs.mkdirSync(path.dirname(mcpPlan.filePath), { recursive: true });
  fs.writeFileSync(mcpPlan.filePath, mcpPlan.content, "utf8");
  for (const item of rulePlans) {
    fs.writeFileSync(item.plan.filePath, item.plan.content, "utf8");
  }

  console.log("=== Dev Cortex MCP Initialized ===");
  console.log(`Target Project   : ${targetDir}`);
  console.log(`MCP Server Entry : ${distIndexPath}`);
  console.log("Updated Files    :");
  console.log(`  - ${path.relative(targetDir, mcpPlan.filePath)} (${mcpPlan.status})`);
  for (const item of rulePlans) {
    console.log(`  - ${item.filename} (${item.plan.status})`);
  }
}

async function handlePr(
  targetDirArg: string | undefined,
  options: PrCommandOptions,
): Promise<void> {
  let diffText: string | undefined;
  if (options.diff !== undefined) {
    const rawDiff =
      options.diff === "-"
        ? await readStdin()
        : readRequiredFile(options.diff, "Diff file");
    diffText = rawDiff.trim().length > 0 ? rawDiff : "# empty diff\n";
  }

  let resolvedTargetDir: string | undefined;
  if (targetDirArg !== undefined) {
    resolvedTargetDir = path.resolve(targetDirArg);
    if (!fs.existsSync(resolvedTargetDir) || !fs.statSync(resolvedTargetDir).isDirectory()) {
      throw new Error(`Target directory not found: ${resolvedTargetDir}`);
    }
  } else {
    resolvedTargetDir = process.cwd();
  }

  let baseBranch: string | undefined;
  if (options.base !== undefined) {
    const trimmedBase = options.base.trim();
    if (trimmedBase.length === 0) {
      throw new Error("Base branch must not be empty.");
    }
    if (trimmedBase.startsWith("-")) {
      throw new Error("Base branch must not start with '-'.");
    }
    baseBranch = trimmedBase;
  }

  const result = auditPrDiff({
    targetDir: resolvedTargetDir,
    diffText,
    stagedOnly: Boolean(options.staged),
    baseBranch,
  });

  if (options.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log("=== Dev Cortex PR Gatekeeper ===");
    console.log(`PR Readiness Score : ${result.score}/100`);
    console.log(`Status             : ${result.status}`);
    console.log(
      `Summary            : ${result.summary.filesChanged} file(s), +${result.summary.addedLines}/-${result.summary.removedLines} lines | CRITICAL: ${result.summary.criticalCount}, HIGH: ${result.summary.highCount}, MEDIUM: ${result.summary.mediumCount}`,
    );

    if (result.findings.length === 0) {
      printSection("Findings", "No risk findings detected.");
    } else {
      const formattedFindings = result.findings
        .map((f) => {
          const lines = [
            `[${f.severity}] ${f.id} (${f.category}) - ${f.title}`,
            `  Location   : ${f.file}:${f.line}`,
            `  Snippet    : ${f.snippet}`,
            `  Details    : ${f.explanation}`,
            `  Remediation: ${f.remediation}`,
          ];
          return lines.join("\n");
        })
        .join("\n\n");
      printSection(`Findings (${result.findings.length})`, formattedFindings);
    }

    printSection("Executive PR Markdown", result.prMarkdown);
  }

  if (options.strict && result.status === "BLOCKED") {
    process.exitCode = 1;
  }
}

function sanitizeFilenameBase(value: string, fallback: string): string {
  const cleaned = value.replace(/[^a-zA-Z0-9_.-]/g, "_").replace(/^[_.]+|[_.]+$/g, "");
  return cleaned.length > 0 ? cleaned : fallback;
}

async function handleForge(
  inputFile: string,
  options: ForgeCommandOptions,
): Promise<void> {
  const inputSource =
    inputFile === "-"
      ? await readStdin()
      : readRequiredFile(inputFile, "Input file");

  if (inputSource.trim().length === 0) {
    throw new Error("Input file is empty.");
  }

  const maxStringLengthDefault =
    options.maxLen !== undefined
      ? parseIntegerOption(options.maxLen, "--max-len", 1, 65535)
      : undefined;

  const result = forgePolyglotArtifacts({
    inputSource,
    entityName: options.name?.trim() || undefined,
    maxStringLengthDefault,
    namespace: options.namespace?.trim() || undefined,
    dialect: options.dialect,
  });

  const writtenFiles: string[] = [];
  if (options.outDir !== undefined) {
    const outDir = path.resolve(options.outDir);
    if (fs.existsSync(outDir) && !fs.statSync(outDir).isDirectory()) {
      throw new Error(`Output path exists and is not a directory: ${outDir}`);
    }
    fs.mkdirSync(outDir, { recursive: true });

    const entityBase = sanitizeFilenameBase(result.entityName, "GeneratedEntity");
    const camelBase = entityBase.charAt(0).toLowerCase() + entityBase.slice(1);
    const tableBase = sanitizeFilenameBase(result.tableName, entityBase.toLowerCase());

    const outputs: Array<{ filename: string; content: string }> = [
      { filename: `${entityBase}.cs`, content: result.artifacts.csharpRecords },
      { filename: `${entityBase}Repository.cs`, content: result.artifacts.dapperRepository },
      { filename: `${entityBase}ErpSanitizer.cs`, content: result.artifacts.erpSanitizer },
      { filename: `${camelBase}.schema.ts`, content: result.artifacts.typescriptZod },
      { filename: `${tableBase}.sql`, content: result.artifacts.sqlDdl },
    ];

    for (const item of outputs) {
      const dest = path.join(outDir, item.filename);
      const body = item.content.endsWith("\n") ? item.content : `${item.content}\n`;
      fs.writeFileSync(dest, body, "utf8");
      writtenFiles.push(dest);
    }
  }

  if (options.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  console.log("=== Dev Cortex Polyglot Forge ===");
  console.log(`Source Kind        : ${result.sourceKind}`);
  console.log(`Entity Name        : ${result.entityName}`);
  console.log(`Table Name         : ${result.tableName}`);
  console.log(`Fields Inferred    : ${result.fields.length}`);
  console.log(`Nested Entities    : ${result.nestedEntitiesCount}`);
  console.log(`Default Max Length : ${result.maxStringLengthDefault}`);

  if (writtenFiles.length > 0) {
    printSection("Written Artifact Files", writtenFiles.join("\n"));
  }

  printSection("1. C# Records (.NET 8)", result.artifacts.csharpRecords);
  printSection("2. Dapper Repository", result.artifacts.dapperRepository);
  printSection("3. ERP Sanitizer", result.artifacts.erpSanitizer);
  printSection("4. TypeScript + Zod Schema", result.artifacts.typescriptZod);
  printSection("5. SQL DDL", result.artifacts.sqlDdl);
}

async function handleSql(
  queryOrFile: string,
  options: SqlCommandOptions,
): Promise<void> {
  const query =
    queryOrFile === "-" ? await readStdin() : readFileOrRawInput(queryOrFile);

  if (query.trim().length === 0) {
    throw new Error("SQL query input is empty.");
  }

  const result = analyzeSqlQuery({
    query,
    dialect: options.dialect,
  });

  if (options.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  console.log("=== Dev Cortex SQL Surgeon ===");
  console.log(`Detected Dialect : ${result.detectedDialect}`);
  console.log(`Health Score     : ${result.healthScore}/100`);
  console.log(
    `Tables Detected  : ${
      result.tablesDetected.length > 0
        ? result.tablesDetected.map((t) => (t.alias ? `${t.table} (${t.alias})` : t.table)).join(", ")
        : "none"
    }`,
  );

  if (result.issues.length === 0) {
    printSection("Issues", "No SQL performance issues detected.");
  } else {
    const formattedIssues = result.issues
      .map((issue) =>
        [
          `[${issue.severity}] ${issue.id} (${issue.category}) - ${issue.title}`,
          `  Fragment : ${issue.fragment}`,
          `  Impact   : ${issue.impact}`,
          `  Fix      : ${issue.fixExplanation}`,
        ].join("\n"),
      )
      .join("\n\n");
    printSection(`Issues (${result.issues.length})`, formattedIssues);
  }

  printSection("Rewritten SARGable Query", result.rewrittenQuery);
  printSection(
    "Recommended Index Script",
    result.indexScript.trim().length > 0
      ? result.indexScript
      : "-- No additional indexes recommended.",
  );
}

function inferContractFormatFromPath(filePath: string): ContractSourceFormat {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === ".cs") return "csharp";
  if (ext === ".ts" || ext === ".tsx" || ext === ".mts" || ext === ".cts") {
    return "typescript";
  }
  if (ext === ".json") return "json";
  return "auto";
}

function handleContract(
  csharpFile: string,
  tsFile: string,
  options: ContractCommandOptions,
): void {
  const backendSource = readRequiredFile(csharpFile, "Backend contract file");
  const frontendSource = readRequiredFile(tsFile, "Frontend contract file");

  const result = compareContracts({
    backendSource,
    frontendSource,
    backendFormat: inferContractFormatFromPath(csharpFile),
    frontendFormat: inferContractFormatFromPath(tsFile),
  });

  if (options.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  console.log("=== Dev Cortex Contract Guard ===");
  console.log(`Compatibility Score : ${result.compatibilityScore}/100`);
  console.log(`Compatible          : ${result.compatible ? "YES" : "NO"}`);
  console.log(
    `Contracts           : ${result.backendName} <-> ${result.frontendName} (Matched Fields: ${result.matchedFieldsCount})`,
  );

  if (result.mismatches.length === 0) {
    printSection("Mismatches", "Contracts are fully synchronized.");
  } else {
    const formattedMismatches = result.mismatches
      .map((m) =>
        [
          `[${m.severity}] ${m.id} (${m.kind}) on "${m.fieldName}"`,
          `  Backend Type  : ${m.backendType ?? "(missing)"}`,
          `  Frontend Type : ${m.frontendType ?? "(missing)"}`,
          `  Message       : ${m.message}`,
          `  Suggested Fix : ${m.suggestedFix}`,
        ].join("\n"),
      )
      .join("\n\n");
    printSection(`Mismatches (${result.mismatches.length})`, formattedMismatches);
  }

  printSection("Synchronized TypeScript Patch", result.patches.typescriptInterface);
  printSection("Synchronized C# Patch", result.patches.csharpRecord);
  printSection("Unified Diff Summary", result.patches.unifiedDiffSummary);
}

async function handleAutopsy(
  stackTraceOrFile: string,
  options: AutopsyCommandOptions,
): Promise<void> {
  const stackTrace =
    stackTraceOrFile === "-"
      ? await readStdin()
      : readFileOrRawInput(stackTraceOrFile);

  if (stackTrace.trim().length === 0) {
    throw new Error("Stack trace input is empty.");
  }

  let projectRoot: string | undefined;
  if (options.root !== undefined) {
    const candidateRoot = path.resolve(options.root);
    if (!fs.existsSync(candidateRoot) || !fs.statSync(candidateRoot).isDirectory()) {
      throw new Error(`Project root directory not found: ${candidateRoot}`);
    }
    const realRoot = fs.realpathSync(candidateRoot);
    if (path.parse(realRoot).root === realRoot) {
      throw new Error("Project root cannot be a filesystem root directory.");
    }
    projectRoot = realRoot;
  }

  const contextRadius =
    options.radius !== undefined
      ? parseIntegerOption(options.radius, "--radius", 0, 50)
      : undefined;

  const result = performErrorAutopsy({
    stackTrace,
    projectRoot,
    contextRadius,
    allowArbitraryFileReads: false,
  });

  if (options.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  console.log("=== Dev Cortex Error Autopsy ===");
  console.log(`Runtime          : ${result.runtime}`);
  console.log(`Exception Type   : ${result.exceptionType}`);
  console.log(`Error Message    : ${result.errorMessage}`);
  if (result.sqlErrorCode) {
    console.log(`SQL Error Code   : ${result.sqlErrorCode}`);
  }
  if (result.sqlDiagnosis) {
    console.log(`SQL Diagnosis    : ${result.sqlDiagnosis}`);
  }
  if (result.primaryFrame) {
    const loc = result.primaryFrame.resolvedPath ?? result.primaryFrame.filePath ?? "unknown";
    const linePart = result.primaryFrame.line !== undefined ? `:${result.primaryFrame.line}` : "";
    console.log(`Primary Frame    : ${result.primaryFrame.method} (${loc}${linePart})`);
  }

  if (result.codeContext) {
    printSection(
      `Code Context Window (${result.codeContext.filePath}:${result.codeContext.crashLine})`,
      result.codeContext.rendered,
    );
  }

  if (result.suspiciousExpressions.length > 0) {
    printSection(
      "Suspicious Expressions",
      result.suspiciousExpressions.map((expr) => `- ${expr}`).join("\n"),
    );
  }

  printSection("Root Cause", result.rootCause);
  printSection("Defensive Fix", result.defensiveFix);
  printSection(
    `Unit Test Suggestion (${result.unitTestSuggestion.framework})`,
    result.unitTestSuggestion.code,
  );
}

function openBrowserBestEffort(url: string): void {
  try {
    let command: string;
    let args: string[];

    if (process.platform === "win32") {
      command = "cmd";
      args = ["/c", "start", "", url];
    } else if (process.platform === "darwin") {
      command = "open";
      args = [url];
    } else {
      command = "xdg-open";
      args = [url];
    }

    const child = spawn(command, args, {
      detached: true,
      stdio: "ignore",
      windowsHide: true,
    });
    child.on("error", () => {
      // Ignore browser launch failures cleanly in headless/CLI environments.
    });
    child.unref();
  } catch {
    // Ignore browser launch failures cleanly.
  }
}

async function waitForShutdownSignal(closeServer: () => Promise<void>): Promise<void> {
  await new Promise<void>((resolve) => {
    let closing = false;
    const onSignal = (signal: NodeJS.Signals): void => {
      if (closing) return;
      closing = true;
      process.removeListener("SIGINT", onSigInt);
      process.removeListener("SIGTERM", onSigTerm);
      console.log(`\nReceived ${signal}. Shutting down Dev Cortex Web Studio...`);
      void closeServer()
        .catch(() => {
          // Best-effort graceful server close on exit.
        })
        .finally(() => resolve());
    };

    const onSigInt = (): void => onSignal("SIGINT");
    const onSigTerm = (): void => onSignal("SIGTERM");

    process.once("SIGINT", onSigInt);
    process.once("SIGTERM", onSigTerm);
  });
}

async function handleStudio(options: StudioCommandOptions): Promise<void> {
  const port = parseIntegerOption(options.port, "--port", 0, 65535);
  const handle = await startWebStudio({ port });
  const studioUrl = `http://127.0.0.1:${handle.port}`;

  console.log(`Dev Cortex Web Studio listening at ${studioUrl}`);
  console.log("Press Ctrl+C to stop.");

  if (options.open) {
    openBrowserBestEffort(studioUrl);
  }

  await waitForShutdownSignal(handle.close);
}

function buildProgram(): Command {
  const program = new Command();

  program
    .name("dev-cortex")
    .description(
      "Enterprise Developer Cortex: Pre-PR Audits, Polyglot Code Generation, SQL Optimization, Contract Guard & StackTrace Autopsy",
    )
    .version("1.0.0");

  program
    .command("init")
    .description(
      "Merge dev-cortex into .vscode/mcp.json and delimited blocks in .antigravityrules / .cursorrules",
    )
    .argument("[targetDir]", "Target project directory (defaults to current working directory)")
    .action((targetDir?: string) => {
      handleInit(targetDir);
    });

  program
    .command("pr")
    .description("Audit a git diff or working tree for corporate risk patterns and generate PR Markdown")
    .argument("[targetDir]", "Target repository directory (defaults to current working directory)")
    .option("--diff <file>", "Read unified diff from file path (or '-' for stdin)")
    .option("--staged", "Audit staged changes only (git diff --cached)")
    .option("--base <branch>", "Compare against base branch (e.g. main)")
    .option("--strict", "Exit with code 1 when PR status is BLOCKED")
    .option("--json", "Output raw JSON result")
    .action(async (targetDir: string | undefined, options: PrCommandOptions) => {
      await handlePr(targetDir, options);
    });

  program
    .command("forge")
    .description(
      "Generate .NET 8 Records, Dapper Repo, ERP Sanitizer, TypeScript+Zod & SQL DDL from JSON or SQL DDL",
    )
    .argument("<inputFile>", "Path to JSON sample or SQL CREATE TABLE DDL file (or '-' for stdin)")
    .option("--name <EntityName>", "Override generated entity name")
    .option("--max-len <number>", "Default max string length for VARCHAR/ERP sanitizer")
    .option("--namespace <namespace>", "Optional .NET namespace for generated C# artifacts")
    .addOption(
      new Option("--dialect <dialect>", "Target SQL dialect for generated DDL")
        .choices(["postgres", "sqlserver", "both"])
        .default("both"),
    )
    .option("--out-dir <dir>", "Write the 5 generated artifacts to the specified directory")
    .option("--json", "Output raw JSON result")
    .action(async (inputFile: string, options: ForgeCommandOptions) => {
      await handleForge(inputFile, options);
    });

  program
    .command("sql")
    .description("Analyze SQL query performance, rewrite Non-SARGable predicates & recommend indexes")
    .argument("<queryOrFile>", "SQL file path, raw SQL query string, or '-' for stdin")
    .addOption(
      new Option("--dialect <dialect>", "SQL dialect")
        .choices(["postgres", "sqlserver", "auto"])
        .default("auto"),
    )
    .option("--json", "Output raw JSON result")
    .action(async (queryOrFile: string, options: SqlCommandOptions) => {
      await handleSql(queryOrFile, options);
    });

  program
    .command("contract")
    .description("Detect contract drift between backend C#/JSON and frontend TypeScript/JSON files")
    .argument("<csharpFile>", "Path to backend C# or JSON contract file")
    .argument("<tsFile>", "Path to frontend TypeScript or JSON contract file")
    .option("--json", "Output raw JSON result")
    .action((csharpFile: string, tsFile: string, options: ContractCommandOptions) => {
      handleContract(csharpFile, tsFile, options);
    });

  program
    .command("autopsy")
    .description("Diagnose a .NET, Node.js, or SQL stack trace and correlate local source context")
    .argument("<stackTraceOrFile>", "Stack trace file path, raw stack trace text, or '-' for stdin")
    .option("--root <projectRoot>", "Project root directory for local file correlation")
    .option("--radius <number>", "Context lines before and after the crash line")
    .option("--json", "Output raw JSON result")
    .action(async (stackTraceOrFile: string, options: AutopsyCommandOptions) => {
      await handleAutopsy(stackTraceOrFile, options);
    });

  program
    .command("studio")
    .description("Start the local Dev Cortex Web Studio workbench server")
    .option("--port <number>", "HTTP port to listen on", "4321")
    .option("--no-open", "Do not automatically open the browser")
    .action(async (options: StudioCommandOptions) => {
      await handleStudio(options);
    });

  return program;
}

async function main(): Promise<void> {
  const program = buildProgram();
  await program.parseAsync(process.argv);
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`Error: ${message}`);
  process.exit(1);
});
