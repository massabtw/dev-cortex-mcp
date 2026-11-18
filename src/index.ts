#!/usr/bin/env node

import * as fs from "node:fs";
import * as path from "node:path";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type CallToolResult,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { compareContracts, type ContractGuardResult } from "./core/contractGuard.js";
import { performErrorAutopsy, type ErrorAutopsyResult } from "./core/errorAutopsy.js";
import { forgePolyglotArtifacts, type PolyglotForgeResult } from "./core/polyglotForge.js";
import { auditPrDiff, type PrGatekeeperResult } from "./core/prGatekeeper.js";
import { analyzeSqlQuery, type SqlSurgeonResult } from "./core/sqlSurgeon.js";

const PrGatekeeperArgsSchema = z.object({
  targetDir: z.string().optional(),
  diffText: z.string().optional(),
  stagedOnly: z.boolean().optional(),
  baseBranch: z
    .string()
    .refine(
      (val) => !val.trim().startsWith("-"),
      "baseBranch must not start with '-'",
    )
    .optional(),
}).strict();

const PolyglotForgeArgsSchema = z.object({
  inputSource: z
    .string()
    .refine(
      (val) => val.trim().length > 0,
      "inputSource must be a non-empty JSON or SQL DDL string",
    ),
  entityName: z.string().optional(),
  maxStringLengthDefault: z
    .number()
    .int("maxStringLengthDefault must be an integer")
    .min(1, "maxStringLengthDefault must be at least 1")
    .max(65535, "maxStringLengthDefault must not exceed 65535")
    .optional(),
  namespace: z.string().optional(),
  dialect: z.enum(["postgres", "sqlserver", "both"]).optional(),
}).strict();

const SqlSurgeonArgsSchema = z.object({
  query: z
    .string()
    .refine((val) => val.trim().length > 0, "query must be a non-empty SQL string"),
  dialect: z.enum(["postgres", "sqlserver", "auto"]).optional(),
}).strict();

const ContractGuardArgsSchema = z.object({
  backendSource: z
    .string()
    .refine(
      (val) => val.trim().length > 0,
      "backendSource must be a non-empty contract string",
    ),
  frontendSource: z
    .string()
    .refine(
      (val) => val.trim().length > 0,
      "frontendSource must be a non-empty contract string",
    ),
  backendFormat: z.enum(["auto", "csharp", "typescript", "json"]).optional(),
  frontendFormat: z.enum(["auto", "csharp", "typescript", "json"]).optional(),
}).strict();

const ErrorAutopsyArgsSchema = z.object({
  stackTrace: z
    .string()
    .refine(
      (val) => val.trim().length > 0,
      "stackTrace must be a non-empty stack trace string",
    ),
  projectRoot: z.string().optional(),
  contextRadius: z
    .number()
    .int("contextRadius must be an integer")
    .min(0, "contextRadius must be at least 0")
    .max(50, "contextRadius must not exceed 50")
    .optional(),
}).strict();

const TOOLS: Tool[] = [
  {
    name: "cortex_pr_gatekeeper",
    description:
      "Audit a unified git diff (provided directly via diffText or read from a git repository via targetDir) for 8 corporate defect patterns: N+1 DB/HTTP calls in loops, raw SQL interpolation, swallowed catch exceptions, hardcoded secrets, sync-over-async (.Result/.Wait()) or unawaited calls, missing CancellationToken, ERP fixed-length string overflow risks, and SELECT */undisposed connections. Returns quality score (0-100), status (READY/NEEDS_WORK/BLOCKED), prioritized findings, and an executive PR Markdown report.",
    annotations: {
      title: "Pre-PR Git Diff Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        targetDir: {
          type: "string",
          description:
            "Directory of the git repository to diff when diffText is omitted (defaults to current working directory).",
        },
        diffText: {
          type: "string",
          description:
            "Raw unified git diff text to audit directly. When non-empty, takes precedence over running git diff.",
        },
        stagedOnly: {
          type: "boolean",
          description:
            "When acquiring diff via git, audit only staged changes (git diff --cached). Defaults to false.",
        },
        baseBranch: {
          type: "string",
          description:
            "Optional base branch to diff against (e.g. 'main' or 'develop') using git diff <baseBranch>...HEAD.",
        },
      },
      required: [],
      additionalProperties: false,
    },
  },
  {
    name: "cortex_polyglot_forge",
    description:
      "Convert a JSON payload (single object or array of objects) or SQL CREATE TABLE DDL (PostgreSQL / SQL Server) into 5 production-ready polyglot artifacts: .NET 8 immutable C# Records with [JsonPropertyName], parameterized Dapper Repository with CancellationToken, compiled-Regex ERP String Sanitizer respecting column limits, TypeScript interfaces + Zod v4 schemas, and PostgreSQL/SQL Server CREATE TABLE DDL.",
    annotations: {
      title: "Polyglot Code Generator",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        inputSource: {
          type: "string",
          description:
            "Sample JSON payload (object or array of objects) or SQL CREATE TABLE DDL statement.",
        },
        entityName: {
          type: "string",
          description:
            "Optional PascalCase entity name (e.g. 'ErpProduct'). Inferred from SQL table name or defaults to 'GeneratedEntity' when omitted.",
        },
        maxStringLengthDefault: {
          type: "integer",
          minimum: 1,
          maximum: 65535,
          description:
            "Default maximum string length for inferred string columns and ERP sanitizer truncation (defaults to 60).",
        },
        namespace: {
          type: "string",
          description:
            "Optional .NET namespace for generated C# Records, Dapper Repository, and ERP Sanitizer.",
        },
        dialect: {
          type: "string",
          enum: ["postgres", "sqlserver", "both"],
          description:
            "Target SQL dialect for generated DDL and Dapper queries ('postgres', 'sqlserver', or 'both'; defaults to 'both').",
        },
      },
      required: ["inputSource"],
      additionalProperties: false,
    },
  },
  {
    name: "cortex_sql_surgeon",
    description:
      "Analyze a PostgreSQL or SQL Server query for performance anti-patterns and SARGability traps (UPPER/LOWER/YEAR/MONTH/CAST/CONVERT/COALESCE/ISNULL/arithmetic on columns, leading-wildcard LIKE, SELECT *, NOT IN subqueries, cross-column OR, missing pagination). Returns healthScore (0-100), categorized issues, SARGable rewrittenQuery, and composite CREATE INDEX scripts ordered by selectivity (EQUALITY -> JOIN -> RANGE -> SORT).",
    annotations: {
      title: "SQL SARGability & Index Surgeon",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description:
            "SQL query (or semicolon-separated SQL statements) to analyze and rewrite.",
        },
        dialect: {
          type: "string",
          enum: ["postgres", "sqlserver", "auto"],
          description:
            "SQL dialect ('postgres', 'sqlserver', or 'auto' to auto-detect; defaults to 'auto').",
        },
      },
      required: ["query"],
      additionalProperties: false,
    },
  },
  {
    name: "cortex_contract_guard",
    description:
      "Detect schema drift between a backend contract (C# positional record, C# class/record properties, or JSON/JSON Schema) and a frontend contract (TypeScript interface/type alias or JSON/JSON Schema). Normalizes PascalCase/camelCase and [JsonPropertyName], catches missing fields, type mismatches (e.g. decimal vs string), and nullability drift, and outputs compatibilityScore (0-100) plus synchronized TS, C#, and diff patches.",
    annotations: {
      title: "C# <-> TS Contract Guard",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        backendSource: {
          type: "string",
          description:
            "Backend contract definition (C# record/class source code or JSON payload/schema).",
        },
        frontendSource: {
          type: "string",
          description:
            "Frontend contract definition (TypeScript interface/type source code or JSON payload/schema).",
        },
        backendFormat: {
          type: "string",
          enum: ["auto", "csharp", "typescript", "json"],
          description:
            "Optional format hint for backendSource ('auto', 'csharp', 'typescript', or 'json'; defaults to 'auto').",
        },
        frontendFormat: {
          type: "string",
          enum: ["auto", "csharp", "typescript", "json"],
          description:
            "Optional format hint for frontendSource ('auto', 'csharp', 'typescript', or 'json'; defaults to 'auto').",
        },
      },
      required: ["backendSource", "frontendSource"],
      additionalProperties: false,
    },
  },
  {
    name: "cortex_error_autopsy",
    description:
      "Perform root-cause autopsy on .NET, Node.js/TypeScript, and SQL Server/PostgreSQL stack traces. Parses inner exception chains and SQL error codes (8152, 2627, 2601, 547, 515, 1205, 23505, 22001, etc.), correlates stack frames to local files under projectRoot, extracts the surrounding code context window, identifies suspicious expressions, and generates a surgical defensive fix plus an xUnit or Vitest regression test.",
    annotations: {
      title: "StackTrace Autopsy & Correlator",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        stackTrace: {
          type: "string",
          description:
            "Raw .NET, Node.js/TypeScript, or SQL Server/PostgreSQL exception message and stack trace.",
        },
        projectRoot: {
          type: "string",
          description:
            "Optional local repository root used to correlate stack frame paths to source files.",
        },
        contextRadius: {
          type: "integer",
          minimum: 0,
          maximum: 50,
          description:
            "Number of source lines to include before and after the crash line (defaults to 7).",
        },
      },
      required: ["stackTrace"],
      additionalProperties: false,
    },
  },
];

function textResult(text: string, isError = false): CallToolResult {
  if (isError) {
    return {
      content: [{ type: "text", text }],
      isError: true,
    };
  }
  return {
    content: [{ type: "text", text }],
  };
}

function formatError(err: unknown): string {
  if (err instanceof z.ZodError) {
    return err.issues
      .map((issue) => `${issue.path.join(".") || "arguments"}: ${issue.message}`)
      .join("; ");
  }
  return err instanceof Error ? err.message : String(err);
}

function optionalTrimmed(value: string | undefined): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function codeFence(language: string, code: string): string {
  const fence = code.includes("```") ? "````" : "```";
  return `${fence}${language}\n${code}\n${fence}`;
}

function escapeTableCell(value: string): string {
  return value.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function escapeInlineCode(value: string): string {
  return value.replace(/`/g, "\\`").replace(/\r?\n/g, " ");
}

function formatPrGatekeeperResult(result: PrGatekeeperResult): string {
  return result.prMarkdown;
}

function formatPolyglotForgeResult(result: PolyglotForgeResult): string {
  const lines: string[] = [
    `# Polyglot Forge — ${escapeInlineCode(result.entityName)}`,
    "",
    `**Source Kind:** \`${result.sourceKind}\` | **Table:** \`${escapeInlineCode(result.tableName)}\` | **Default Max Length:** ${result.maxStringLengthDefault} | **Fields:** ${result.fields.length} | **Nested Entities:** ${result.nestedEntitiesCount}`,
    "",
    "## Inferred Schema Fields",
    "",
  ];

  if (result.fields.length === 0) {
    lines.push("_No fields inferred._");
  } else {
    lines.push(
      "| Field | Kind | Nullable | MaxLen | C# Type | TS Type | Postgres | SQL Server |",
    );
    lines.push(
      "| --- | --- | :---: | ---: | --- | --- | --- | --- |",
    );
    for (const field of result.fields) {
      lines.push(
        `| \`${escapeTableCell(field.originalName)}\` | ${field.inferredKind} | ${field.nullable ? "Yes" : "No"} | ${field.maxLength ?? "-"} | \`${escapeTableCell(field.csharpType)}\` | \`${escapeTableCell(field.tsType)}\` | \`${escapeTableCell(field.postgresType)}\` | \`${escapeTableCell(field.sqlServerType)}\` |`,
      );
    }
  }

  lines.push(
    "",
    "## 1. C# Records (.NET 8)",
    "",
    codeFence("csharp", result.artifacts.csharpRecords),
    "",
    "## 2. Dapper Repository",
    "",
    codeFence("csharp", result.artifacts.dapperRepository),
    "",
    "## 3. ERP Sanitizer & Validator",
    "",
    codeFence("csharp", result.artifacts.erpSanitizer),
    "",
    "## 4. TypeScript Interfaces & Zod v4 Schemas",
    "",
    codeFence("typescript", result.artifacts.typescriptZod),
    "",
    "## 5. SQL DDL",
    "",
    codeFence("sql", result.artifacts.sqlDdl),
  );

  return lines.join("\n");
}

function formatSqlSurgeonResult(result: SqlSurgeonResult): string {
  const lines: string[] = [
    "# SQL Surgeon Analysis",
    "",
    `**Detected Dialect:** \`${result.detectedDialect}\` | **Health Score:** \`${result.healthScore}/100\` | **Issues Found:** ${result.issues.length}`,
    "",
  ];

  if (result.tablesDetected.length > 0) {
    const tablesText = result.tablesDetected
      .map((t) => (t.alias && t.alias !== t.table ? `\`${t.table}\` (\`${t.alias}\`)` : `\`${t.table}\``))
      .join(", ");
    lines.push(`**Tables Detected:** ${tablesText}`, "");
  } else {
    lines.push("**Tables Detected:** _None detected._", "");
  }

  lines.push("## Issues", "");
  if (result.issues.length === 0) {
    lines.push("No SARGability or SQL performance issues detected.", "");
  } else {
    for (const issue of result.issues) {
      lines.push(`### [${issue.id}] ${issue.severity} — ${issue.category}: ${issue.title}`);
      lines.push(`- **Fragment:** \`${escapeInlineCode(issue.fragment)}\``);
      lines.push(`- **Impact:** ${issue.impact}`);
      lines.push(`- **Fix:** ${issue.fixExplanation}`);
      lines.push("");
    }
  }

  lines.push(
    "## SARGable Rewritten Query",
    "",
    codeFence("sql", result.rewrittenQuery || "-- No SQL rewrite required."),
    "",
    `## Recommended Indexes (${result.recommendedIndexes.length})`,
    "",
  );

  if (result.recommendedIndexes.length === 0) {
    lines.push("_No composite indexes recommended._", "");
  } else {
    for (const idx of result.recommendedIndexes) {
      const cols = idx.columns
        .map((c) => `${c.column} [${c.role}${c.direction ? ` ${c.direction}` : ""}]`)
        .join(", ");
      lines.push(
        `- **\`${idx.indexName}\`** on \`${idx.table}\`${idx.alias ? ` (\`${idx.alias}\`)` : ""}: \`${cols}\``,
      );
      lines.push(`  - **Rationale:** ${idx.rationale}`);
    }
    lines.push("");
  }

  lines.push("## CREATE INDEX Script", "");
  if (result.indexScript.trim().length > 0) {
    lines.push(codeFence("sql", result.indexScript));
  } else {
    lines.push("_No index DDL generated._");
  }

  return lines.join("\n");
}

function formatContractGuardResult(result: ContractGuardResult): string {
  const lines: string[] = [
    "# Contract Guard Drift Report",
    "",
    `**Compatible:** \`${result.compatible}\` | **Compatibility Score:** \`${result.compatibilityScore}/100\` | **Matched Fields:** ${result.matchedFieldsCount} | **Mismatches:** ${result.mismatches.length}`,
    "",
    `**Backend Contract:** \`${result.backendName}\` | **Frontend Contract:** \`${result.frontendName}\``,
    "",
    "## Mismatches",
    "",
  ];

  if (result.mismatches.length === 0) {
    lines.push("No contract drift detected between backend and frontend schemas.", "");
  } else {
    for (const mismatch of result.mismatches) {
      lines.push(
        `### [${mismatch.id}] ${mismatch.severity} — ${mismatch.kind}: \`${mismatch.fieldName}\``,
      );
      lines.push(
        `- **Backend Type:** \`${mismatch.backendType ?? "N/A"}\` | **Frontend Type:** \`${mismatch.frontendType ?? "N/A"}\``,
      );
      lines.push(`- **Message:** ${mismatch.message}`);
      lines.push(`- **Suggested Fix:** ${mismatch.suggestedFix}`);
      lines.push("");
    }
  }

  lines.push(
    "## Synchronization Patches",
    "",
    "### TypeScript Interface",
    "",
    codeFence("typescript", result.patches.typescriptInterface),
    "",
    "### C# Record",
    "",
    codeFence("csharp", result.patches.csharpRecord),
    "",
    "### Unified Diff Summary",
    "",
    codeFence("diff", result.patches.unifiedDiffSummary),
  );

  return lines.join("\n");
}

function formatErrorAutopsyResult(result: ErrorAutopsyResult): string {
  const lines: string[] = [
    "# Error Autopsy Report",
    "",
    `**Runtime:** \`${result.runtime}\` | **Exception:** \`${result.exceptionType}\``,
    "",
    `**Error Message:** ${result.errorMessage}`,
    "",
  ];

  if (result.sqlErrorCode || result.sqlDiagnosis) {
    lines.push(
      `**SQL Error Code:** \`${result.sqlErrorCode ?? "N/A"}\` | **SQL Diagnosis:** ${result.sqlDiagnosis ?? "N/A"}`,
      "",
    );
  }

  if (result.primaryFrame) {
    const loc = result.primaryFrame.resolvedPath ?? result.primaryFrame.filePath ?? "unknown";
    const linePart =
      result.primaryFrame.line !== undefined
        ? `:${result.primaryFrame.line}${result.primaryFrame.column !== undefined ? `:${result.primaryFrame.column}` : ""}`
        : "";
    lines.push(
      `**Primary Frame:** \`${result.primaryFrame.method}\` at \`${loc}${linePart}\` (${result.primaryFrame.existsLocally ? "resolved locally" : "not found locally"})`,
      "",
    );
  }

  lines.push(`## Stack Frames (${result.frames.length})`, "");
  if (result.frames.length === 0) {
    lines.push("_No structured stack frames parsed._", "");
  } else {
    for (const frame of result.frames) {
      const target = frame.resolvedPath ?? frame.filePath;
      const lineStr =
        frame.line !== undefined
          ? `:${frame.line}${frame.column !== undefined ? `:${frame.column}` : ""}`
          : "";
      const locStr = target ? ` at \`${target}${lineStr}\`` : "";
      const localTag = frame.existsLocally ? " [LOCAL]" : "";
      lines.push(`- [${frame.runtime}] \`${frame.method}\`${locStr}${localTag}`);
    }
    lines.push("");
  }

  lines.push("## Correlated Code Context", "");
  if (result.codeContext) {
    lines.push(
      `File: \`${result.codeContext.filePath}\` (L${result.codeContext.startLine}-L${result.codeContext.endLine}, crash line \`L${result.codeContext.crashLine}\`)`,
      "",
      codeFence("text", result.codeContext.rendered),
      "",
    );
  } else {
    lines.push("_No local source file correlated for the parsed stack frames._", "");
  }

  lines.push("## Suspicious Expressions", "");
  if (result.suspiciousExpressions.length === 0) {
    lines.push("_No specific suspicious expressions isolated._", "");
  } else {
    for (const expr of result.suspiciousExpressions) {
      lines.push(`- \`${escapeInlineCode(expr)}\``);
    }
    lines.push("");
  }

  const fixLang =
    result.unitTestSuggestion.framework === "Vitest"
      ? "typescript"
      : result.runtime === "sql"
        ? "sql"
        : "csharp";
  const testLang =
    result.unitTestSuggestion.framework === "Vitest" ? "typescript" : "csharp";

  lines.push(
    "## Root Cause",
    "",
    result.rootCause,
    "",
    "## Defensive Fix",
    "",
    codeFence(fixLang, result.defensiveFix),
    "",
    `## Suggested Unit Test (${result.unitTestSuggestion.framework})`,
    "",
    codeFence(testLang, result.unitTestSuggestion.code),
  );

  return lines.join("\n");
}

const server = new Server(
  {
    name: "dev-cortex-mcp",
    version: "1.0.0",
  },
  {
    capabilities: {
      tools: {},
    },
  },
);

server.onerror = (error: Error): void => {
  process.stderr.write(`[dev-cortex-mcp] Server error: ${error.stack ?? error.message}\n`);
};

server.setRequestHandler(ListToolsRequestSchema, async () => {
  return { tools: TOOLS };
});

server.setRequestHandler(CallToolRequestSchema, async (request): Promise<CallToolResult> => {
  const { name, arguments: rawArgs } = request.params;
  const safeArgs = rawArgs ?? {};

  try {
    switch (name) {
      case "cortex_pr_gatekeeper": {
        const args = PrGatekeeperArgsSchema.parse(safeArgs);
        const diffText = optionalTrimmed(args.diffText);
        if (args.diffText !== undefined && !diffText) {
          throw new Error("diffText must be a non-empty unified diff string when provided.");
        }
        const targetDir = optionalTrimmed(args.targetDir);
        if (args.targetDir !== undefined && !targetDir) {
          throw new Error("targetDir must be a non-empty directory path when provided.");
        }
        const baseBranch = optionalTrimmed(args.baseBranch);
        if (args.baseBranch !== undefined && !baseBranch) {
          throw new Error("baseBranch must not be empty when provided.");
        }

        let resolvedDir: string | undefined;
        if (!diffText) {
          resolvedDir = path.resolve(targetDir ?? process.cwd());
          if (!fs.existsSync(resolvedDir) || !fs.statSync(resolvedDir).isDirectory()) {
            throw new Error(`Target directory does not exist: ${resolvedDir}`);
          }
        } else if (targetDir) {
          resolvedDir = path.resolve(targetDir);
        }

        const result = auditPrDiff({
          targetDir: resolvedDir,
          diffText: diffText !== undefined ? args.diffText : undefined,
          stagedOnly: args.stagedOnly,
          baseBranch,
        });

        return textResult(formatPrGatekeeperResult(result));
      }

      case "cortex_polyglot_forge": {
        const args = PolyglotForgeArgsSchema.parse(safeArgs);
        const result = forgePolyglotArtifacts({
          inputSource: args.inputSource,
          entityName: optionalTrimmed(args.entityName),
          maxStringLengthDefault: args.maxStringLengthDefault,
          namespace: optionalTrimmed(args.namespace),
          dialect: args.dialect,
        });

        return textResult(formatPolyglotForgeResult(result));
      }

      case "cortex_sql_surgeon": {
        const args = SqlSurgeonArgsSchema.parse(safeArgs);
        const result = analyzeSqlQuery({
          query: args.query,
          dialect: args.dialect,
        });

        return textResult(formatSqlSurgeonResult(result));
      }

      case "cortex_contract_guard": {
        const args = ContractGuardArgsSchema.parse(safeArgs);
        const result = compareContracts({
          backendSource: args.backendSource,
          frontendSource: args.frontendSource,
          backendFormat: args.backendFormat,
          frontendFormat: args.frontendFormat,
        });

        return textResult(formatContractGuardResult(result));
      }

      case "cortex_error_autopsy": {
        const args = ErrorAutopsyArgsSchema.parse(safeArgs);
        const projectRoot = optionalTrimmed(args.projectRoot);
        if (args.projectRoot !== undefined && !projectRoot) {
          throw new Error("projectRoot must be a non-empty directory path when provided.");
        }
        let resolvedRoot: string | undefined;
        if (projectRoot) {
          const candidateRoot = path.resolve(projectRoot);
          if (!fs.existsSync(candidateRoot) || !fs.statSync(candidateRoot).isDirectory()) {
            throw new Error(`Project root directory does not exist: ${candidateRoot}`);
          }
          const realRoot = fs.realpathSync(candidateRoot);
          if (path.parse(realRoot).root === realRoot) {
            throw new Error("projectRoot cannot be a filesystem root directory.");
          }
          resolvedRoot = realRoot;
        }
        const result = performErrorAutopsy({
          stackTrace: args.stackTrace,
          projectRoot: resolvedRoot,
          contextRadius: args.contextRadius,
          allowArbitraryFileReads: false,
        });

        return textResult(formatErrorAutopsyResult(result));
      }

      default:
        return textResult(`Error: Unknown tool '${name}'`, true);
    }
  } catch (err: unknown) {
    return textResult(`Error: ${formatError(err)}`, true);
  }
});

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err: unknown) => {
  const detail = err instanceof Error ? (err.stack ?? err.message) : String(err);
  process.stderr.write(`Fatal error starting dev-cortex-mcp: ${detail}\n`);
  process.exit(1);
});
