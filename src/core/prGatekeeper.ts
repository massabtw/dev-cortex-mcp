import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import path from "node:path";

/** Severity level of a PR gatekeeper finding. */
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM";

/** Supported corporate defect categories detected in unified git diffs. */
export type BugCategory =
  | "N_PLUS_ONE_IN_LOOP"
  | "RAW_SQL_INTERPOLATION"
  | "SWALLOWED_EXCEPTIONS"
  | "HARDCODED_SECRETS"
  | "SYNC_OVER_ASYNC_OR_UNAWAITED"
  | "MISSING_CANCELLATION_TOKEN"
  | "ERP_STRING_OVERFLOW_RISK"
  | "UNBOUNDED_SELECT_OR_MISSING_DISPOSE";

/** Individual audit finding bound to a file and target line number. */
export interface PrFinding {
  id: string;
  category: BugCategory;
  severity: Severity;
  title: string;
  file: string;
  line: number;
  snippet: string;
  explanation: string;
  remediation: string;
}

/** Aggregated diff metrics for an architectural layer. */
export interface LayerSummary {
  layer: string;
  files: string[];
  addedLines: number;
  removedLines: number;
}

/** Input options for the Pre-PR Git Diff Auditor. */
export interface PrGatekeeperInput {
  targetDir?: string;
  diffText?: string;
  stagedOnly?: boolean;
  baseBranch?: string;
}

/** Complete audit score, status, findings, layers, and executive PR markdown. */
export interface PrGatekeeperResult {
  score: number;
  status: "READY" | "NEEDS_WORK" | "BLOCKED";
  summary: {
    filesChanged: number;
    addedLines: number;
    removedLines: number;
    criticalCount: number;
    highCount: number;
    mediumCount: number;
  };
  layers: LayerSummary[];
  findings: PrFinding[];
  prMarkdown: string;
}

interface ParsedLine {
  lineNumber: number;
  text: string;
  isAdded: boolean;
  hadRemovedBefore: boolean;
}

interface ParsedHunk {
  oldStart: number;
  newStart: number;
  headerContext: string;
  lines: ParsedLine[];
}

interface ParsedFileDiff {
  file: string;
  addedLines: number;
  removedLines: number;
  hunks: ParsedHunk[];
}

type FileKind = "csharp" | "typescript" | "sql" | "config" | "doc" | "lockfile" | "other";

interface MultiLineStringState {
  kind: "template" | "csharp_verbatim" | "csharp_verbatim_interp" | "csharp_raw" | "csharp_raw_interp";
  startLine: number;
  firstAddedLine: number | null;
  firstAddedInterpLine: number | null;
  firstAddedInterpText: string | null;
  hasAddedLine: boolean;
  buffer: string;
  taggedSafe: boolean;
  rawQuoteCount?: number;
  rawDollarCount?: number;
}

interface LexedLine {
  raw: string;
  codeWithoutComments: string;
  codeSkeleton: string;
}

interface LexerState {
  inBlockComment: boolean;
  multiLineString: MultiLineStringState | null;
}

interface LoopEntry {
  kind: "braced" | "single";
  depth: number;
  line: number;
  isAdded: boolean;
  enteredBodyBrace?: boolean;
}

interface CatchEntry {
  depth: number;
  startLine: number;
  touched: boolean;
  bodyCode: string;
}

interface PendingHeader {
  kind: "loop" | "catch" | "do";
  parenDepth: number;
  waitingForBody: boolean;
  startLine: number;
  isAdded: boolean;
  touched: boolean;
}

interface PendingAsyncMethod {
  startLine: number;
  isAdded: boolean;
  text: string;
  parenDepth: number;
  hasTestAttribute: boolean;
}

interface PendingCallCheck {
  methodName: string;
  startLine: number;
  isAdded: boolean;
  parenDepth: number;
  argText: string;
}

const LAYER_ORDER = [
  "API/Controllers",
  "Core/Domain",
  "Data/Repositories/SQL",
  "Frontend/UI",
  "Infra/Config/Tests",
] as const;

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
};

const DB_HTTP_CALL_IN_LOOP_RE =
  /\b(?:QueryAsync|QueryFirstOrDefaultAsync|QuerySingleOrDefaultAsync|QueryFirstAsync|QuerySingleAsync|QueryMultipleAsync|ExecuteAsync|ExecuteScalarAsync|SaveChangesAsync|ToListAsync|FirstOrDefaultAsync|SingleOrDefaultAsync|GetAsync|PostAsync|PutAsync|DeleteAsync|SendAsync)\b|\bprisma\.(?:\$queryRaw|\$executeRaw|\$queryRawUnsafe|\$executeRawUnsafe|[a-zA-Z_]\w*\.(?:findMany|findFirst|findUnique|create|update|upsert|delete|deleteMany|updateMany|count|aggregate))|(?<![.\w$])fetch\s*\(|\baxios(?:\.(?:get|post|put|delete|patch|request))?\s*\(|\b(?:db|pool|client|conn|connection)\.(?:query|execute)\s*\(/;

const UNAWAITED_ASYNC_CALL_RE =
  /\b(?:QueryAsync|QueryFirstOrDefaultAsync|QuerySingleOrDefaultAsync|QueryFirstAsync|QuerySingleAsync|QueryMultipleAsync|ExecuteAsync|ExecuteScalarAsync|SaveChangesAsync|ToListAsync|FirstOrDefaultAsync|SingleOrDefaultAsync|GetAsync|PostAsync|PutAsync|DeleteAsync|SendAsync|GetStringAsync|GetFromJsonAsync|PostAsJsonAsync)\s*(?:<[^>]+>)?\s*\(|\bprisma\.(?:\$queryRaw|\$executeRaw|\$queryRawUnsafe|\$executeRawUnsafe|[a-zA-Z_]\w*\.(?:findMany|findFirst|findUnique|create|update|upsert|delete|deleteMany|updateMany|count|aggregate))\s*\(|(?<![.\w$])fetch\s*\(|\baxios(?:\.(?:get|post|put|delete|patch|request))?\s*\(|\b(?:db|pool|client)\.(?:query|execute)\s*\(/;

const DAPPER_METHODS_RE =
  /\.\s*(QueryAsync|QueryFirstOrDefaultAsync|QuerySingleOrDefaultAsync|QueryFirstAsync|QuerySingleAsync|QueryMultipleAsync|ExecuteAsync|ExecuteScalarAsync)\s*(?:<[^>]+>)?\s*\(/;

const SQL_CLAUSE_RE =
  /(?:\bSELECT\s+(?:\*|[A-Za-z_\[`"@$\{][\w.\[\], *${}]{0,120}?)\s+FROM\s+[A-Za-z_\[`"@$\{](?=[\s\S]{0,200}?(?:\bWHERE\b|\bJOIN\b|\bORDER\s+BY\b|\bGROUP\s+BY\b|\bHAVING\b|\bLIMIT\b|\bOFFSET\b|\bUNION\b|\bINTO\b|[A-Za-z_]\w*\.[A-Za-z_]\w*|\$\{|\{)|[\s\S]*)|(?:\bSELECT\s+\*\s+FROM\b)|\bINSERT\s+INTO\s+[A-Za-z_\[`"@$\{]|\bUPDATE\s+[A-Za-z_\[`"#@][\w.\[\]]*\s+SET\b|\bDELETE\s+FROM\s+[A-Za-z_\[`"@$\{]|\bMERGE\s+(?:INTO\s+)?[A-Za-z_\[`"#@]|\bEXEC(?:UTE)?\s+(?:dbo\.|sp_|xp_)?[A-Za-z_\[`"@][\w.]*\s+(?:@|\$\{|\{)|\b(?:WHERE|HAVING)\s+[A-Za-z_\[`"@][\w.\[\]]*\s*(?:=|!=|<>|>=|<=|>|<|\bLIKE\b|\bILIKE\b|\bIN\s*\()|\bORDER\s+BY\s+(?:\$\{|\{)|\bFROM\s+(?:\$\{|\{))/i;

function isLikelySqlText(text: string): boolean {
  if (!SQL_CLAUSE_RE.test(text)) return false;
  // Extra guard against natural-language `Select <noun> from <expr>` sentences lacking SQL syntax
  const selectMatch = /\bSELECT\b([\s\S]{0,160}?)\bFROM\b\s*([^\r\n;]*)/i.exec(text);
  if (selectMatch) {
    const proj = selectMatch[1].trim();
    const afterFrom = selectMatch[2].trim();
    const isAllCapsSelect = /\bSELECT\b/.test(text) && /\bFROM\b/.test(text);
    const hasSqlMarkers =
      proj.includes("*") ||
      proj.includes(",") ||
      proj.includes("(") ||
      proj.includes(".") ||
      proj.includes("${") ||
      proj.includes("{") ||
      /\b(?:DISTINCT|TOP|WHERE|JOIN|ORDER\s+BY|GROUP\s+BY|HAVING|LIMIT|OFFSET|UNION|INTO)\b/i.test(text) ||
      /^(?:\$\{[^}]+\}|\{[^}]+\})\s*(?:$|;|,|\b(?:AS|WHERE|(?:INNER|LEFT|RIGHT|FULL|CROSS)?\s*JOIN|ORDER\s+BY|GROUP\s+BY|HAVING|LIMIT|OFFSET|UNION|INTERSECT|EXCEPT|ON|USING)\b)/i.test(
        afterFrom
      ) ||
      /^[A-Za-z_\[`"][\w.\[\]`"]*\s*(?:;|$|\s+(?:AS\s+)?[A-Za-z_]\w*\s*(?:$|;|\bWHERE\b|\bJOIN\b))/i.test(afterFrom);
    if (!isAllCapsSelect && !hasSqlMarkers) {
      return false;
    }
  }
  return true;
}

const SECRET_TOKEN_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "OpenAI/Stripe-style API key", regex: /\bsk-(?:proj-|live-|test-|svcacct-|ant-api\d*-)?[A-Za-z0-9_-]{16,}\b/ },
  { label: "Stripe live publishable/restricted key", regex: /\b(?:pk|rk)_live_[A-Za-z0-9]{16,}\b/ },
  { label: "GitHub personal/OAuth token", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { label: "AWS access key ID", regex: /\b(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}\b/ },
  { label: "Slack token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: "Google API key", regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { label: "SendGrid API key", regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/ },
  { label: "Private key material", regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/ },
  { label: "Hardcoded JWT token", regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
];

const ERP_PROTHEUS_FIELD_RE = /^[A-Z][0-9A-Z]_[A-Z0-9_]{2,}$/;
const ERP_COMMON_FIELDS_RE =
  /^(?:Descr|Descricao|Description|Nome|Name|RazaoSocial|NomeFantasia|Codigo|Code|Notes|Observacao|Observacoes|Obs|Historico|Complemento|MensagemNota|MensNota|InfCpl|Logradouro|Endereco|Bairro|Cidade|Referencia|XProd)$/i;
const ERP_STRICT_PORTUGUESE_FIELDS_RE =
  /^(?:Descr|Descricao|Nome|RazaoSocial|NomeFantasia|Codigo|Observacao|Observacoes|Obs|Historico|Complemento|MensagemNota|MensNota|InfCpl|Logradouro|Endereco|Referencia|XProd)$/i;
const ERP_UNTRUSTED_SOURCE_RE =
  /\b(?:request|req|dto|input|payload|body|command|cmd|model|params|query|form|webhook|message|msg|event|evt|item|row|data|src|source|api|external)\b(?:\s*\?\.|\s*\.|\[)/i;
const ERP_GUARD_RE =
  /(?:\bTruncate\b|\bSubstring\b|\bSubString\b|\.slice\s*\(|\bSanitize\w*\s*\(|\bMaxLength\b|\bClamp\w*\s*\(|\bLimit\w*\s*\(|\bMath\.(?:Min|min)\s*\(|\[\.\.)/;

/**
 * Audits a unified git diff (provided directly or retrieved via git CLI) for corporate
 * risk patterns, computes a quality score and gate status, summarizes changes by layer,
 * and generates an executive PR Markdown description.
 */
export function auditPrDiff(input: PrGatekeeperInput): PrGatekeeperResult {
  const safeInput: PrGatekeeperInput = input ?? {};
  const rawDiff = acquireDiffText(safeInput);
  const parsedFiles = parseUnifiedDiff(rawDiff);

  const findings: PrFinding[] = [];
  const seenKeys = new Set<string>();

  const pushFinding = (candidate: Omit<PrFinding, "id">): void => {
    const key = `${candidate.file}:${candidate.line}:${candidate.category}`;
    if (seenKeys.has(key)) {
      return;
    }
    seenKeys.add(key);
    findings.push({ id: "", ...candidate });
  };

  for (const fileDiff of parsedFiles) {
    analyzeFileDiff(fileDiff, pushFinding);
  }

  findings.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileOrderDiff = a.file.localeCompare(b.file);
    if (fileOrderDiff !== 0) return fileOrderDiff;
    return a.line - b.line;
  });

  for (let i = 0; i < findings.length; i++) {
    findings[i].id = `PR-${String(i + 1).padStart(3, "0")}`;
  }

  let addedLines = 0;
  let removedLines = 0;
  for (const fileDiff of parsedFiles) {
    addedLines += fileDiff.addedLines;
    removedLines += fileDiff.removedLines;
  }

  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  for (const finding of findings) {
    if (finding.severity === "CRITICAL") criticalCount++;
    else if (finding.severity === "HIGH") highCount++;
    else mediumCount++;
  }

  const rawScore = 100 - criticalCount * 25 - highCount * 12 - mediumCount * 5;
  const score = Math.max(0, Math.min(100, rawScore));

  let status: "READY" | "NEEDS_WORK" | "BLOCKED";
  if (score < 60 || criticalCount > 0) {
    status = "BLOCKED";
  } else if (score < 85) {
    status = "NEEDS_WORK";
  } else {
    status = "READY";
  }

  const layers = buildLayerSummaries(parsedFiles);
  const summary = {
    filesChanged: parsedFiles.length,
    addedLines,
    removedLines,
    criticalCount,
    highCount,
    mediumCount,
  };

  const prMarkdown = generatePrMarkdown({
    score,
    status,
    summary,
    layers,
    findings,
  });

  return {
    score,
    status,
    summary,
    layers,
    findings,
    prMarkdown,
  };
}

function acquireDiffText(input: PrGatekeeperInput): string {
  if (typeof input.diffText === "string") {
    if (input.diffText.trim().length > 0) {
      return input.diffText;
    }
    throw new Error("diffText must be a non-empty unified diff string when provided.");
  }

  const cwd =
    typeof input.targetDir === "string" && input.targetDir.trim().length > 0
      ? path.resolve(input.targetDir)
      : process.cwd();

  if (!fs.existsSync(cwd) || !fs.statSync(cwd).isDirectory()) {
    throw new Error(`Target directory does not exist: ${cwd}`);
  }

  if (typeof input.baseBranch === "string") {
    const trimmedBranch = input.baseBranch.trim();
    if (trimmedBranch.length === 0) {
      throw new Error("baseBranch must not be empty when provided.");
    }
    if (trimmedBranch.startsWith("-")) {
      throw new Error("baseBranch must not start with '-'.");
    }
  }

  const workTreeCheck = tryGitCommand(cwd, ["rev-parse", "--is-inside-work-tree"]);
  if (!workTreeCheck.ok) {
    throw new Error(
      `Target directory is not a valid git repository: ${cwd} (${workTreeCheck.errorMessage})`
    );
  }
  if (workTreeCheck.stdout.trim() !== "true") {
    throw new Error(`Target directory is not a valid git repository: ${cwd}`);
  }

  const baseArgs = ["diff", "--no-color", "--no-ext-diff"];

  if (input.stagedOnly) {
    const cached = tryGitCommand(cwd, [...baseArgs, "--cached"]);
    if (!cached.ok) {
      throw new Error(`Failed to read staged git diff: ${cached.errorMessage}`);
    }
    return cached.stdout;
  }

  if (typeof input.baseBranch === "string" && input.baseBranch.trim().length > 0) {
    const branch = input.baseBranch.trim();
    const verifyBranch = tryGitCommand(cwd, ["rev-parse", "--verify", "--end-of-options", `${branch}^{commit}`]);
    if (!verifyBranch.ok) {
      const verifyObj = tryGitCommand(cwd, ["rev-parse", "--verify", "--end-of-options", branch]);
      if (!verifyObj.ok) {
        throw new Error(`Invalid base branch or revision '${branch}': ${verifyObj.errorMessage}`);
      }
    }

    const tripleDot = tryGitCommand(cwd, [...baseArgs, `${branch}...HEAD`, "--"]);
    if (tripleDot.ok && tripleDot.stdout.trim().length > 0) {
      return tripleDot.stdout;
    }
    const directBranch = tryGitCommand(cwd, [...baseArgs, branch, "--"]);
    if (directBranch.ok) {
      return directBranch.stdout;
    }
    throw new Error(`Failed to diff against base branch '${branch}': ${directBranch.errorMessage}`);
  }

  const headDiff = tryGitCommand(cwd, [...baseArgs, "HEAD", "--"]);
  if (headDiff.ok) {
    return headDiff.stdout;
  }

  const cachedDiff = tryGitCommand(cwd, [...baseArgs, "--cached"]);
  if (cachedDiff.ok && cachedDiff.stdout.trim().length > 0) {
    return cachedDiff.stdout;
  }

  const workingDiff = tryGitCommand(cwd, baseArgs);
  if (!workingDiff.ok) {
    throw new Error(`Failed to execute git diff: ${workingDiff.errorMessage}`);
  }
  return workingDiff.stdout;
}

function tryGitCommand(
  cwd: string,
  args: string[],
): { ok: true; stdout: string } | { ok: false; errorMessage: string } {
  try {
    const stdout = execFileSync("git", args, {
      cwd,
      encoding: "utf8",
      timeout: 15000,
      maxBuffer: 25 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { ok: true, stdout };
  } catch (err: unknown) {
    const stderr =
      err && typeof err === "object" && "stderr" in err && Buffer.isBuffer((err as { stderr: unknown }).stderr)
        ? (err as { stderr: Buffer }).stderr.toString("utf8").trim()
        : err && typeof err === "object" && "stderr" in err && typeof (err as { stderr: unknown }).stderr === "string"
          ? ((err as { stderr: string }).stderr).trim()
          : "";
    const msg = stderr || (err instanceof Error ? err.message : String(err));
    return { ok: false, errorMessage: msg };
  }
}

function parseUnifiedDiff(diffText: string): ParsedFileDiff[] {
  const normalized = diffText.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = normalized.split("\n");

  const filesByName = new Map<string, ParsedFileDiff>();
  const fileOrder: ParsedFileDiff[] = [];

  let currentFile: ParsedFileDiff | null = null;
  let currentFileIsProvisional = false;
  let currentHunk: ParsedHunk | null = null;
  let pendingOldPath: string | null = null;
  let currentNewLine = 0;
  let oldRemaining = 0;
  let newRemaining = 0;
  let inHunk = false;
  let sawRemovedSinceLastKeptLine = false;

  const ensureFile = (filePath: string): ParsedFileDiff => {
    const clean = filePath || "unknown";
    let existing = filesByName.get(clean);
    if (!existing) {
      existing = {
        file: clean,
        addedLines: 0,
        removedLines: 0,
        hunks: [],
      };
      filesByName.set(clean, existing);
      fileOrder.push(existing);
    }
    return existing;
  };

  const replaceOrEnsureFile = (filePath: string): ParsedFileDiff => {
    const clean = filePath || "unknown";
    if (
      currentFile &&
      currentFileIsProvisional &&
      currentFile.file !== clean &&
      currentFile.hunks.length === 0 &&
      currentFile.addedLines === 0 &&
      currentFile.removedLines === 0
    ) {
      filesByName.delete(currentFile.file);
      const existing = filesByName.get(clean);
      if (existing) {
        const oldIdx = fileOrder.indexOf(currentFile);
        if (oldIdx !== -1) fileOrder.splice(oldIdx, 1);
        return existing;
      }
      currentFile.file = clean;
      filesByName.set(clean, currentFile);
      return currentFile;
    }
    return ensureFile(clean);
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const nextLine = i + 1 < lines.length ? lines[i + 1] : "";

    if (line.startsWith("diff --git ")) {
      const parsedGitPaths = parseDiffGitHeader(line);
      currentFile = parsedGitPaths ? ensureFile(parsedGitPaths.newPath) : null;
      currentFileIsProvisional = currentFile !== null;
      currentHunk = null;
      pendingOldPath = parsedGitPaths ? parsedGitPaths.oldPath : null;
      inHunk = false;
      oldRemaining = 0;
      newRemaining = 0;
      sawRemovedSinceLastKeptLine = false;
      continue;
    }

    if (line.startsWith("rename to ") && !inHunk) {
      const renamed = normalizeDiffPath(line.slice("rename to ".length));
      if (renamed) {
        currentFile = replaceOrEnsureFile(renamed);
        currentFileIsProvisional = false;
      }
      continue;
    }

    const looksLikeFileHeaderPair =
      line.startsWith("--- ") &&
      nextLine.startsWith("+++ ") &&
      (!inHunk ||
        ((line.startsWith("--- a/") || line === "--- /dev/null") &&
          (nextLine.startsWith("+++ b/") || nextLine === "+++ /dev/null")));

    if (looksLikeFileHeaderPair) {
      const oldCandidate = normalizeDiffPath(line.slice(4));
      pendingOldPath = oldCandidate === "/dev/null" ? null : oldCandidate;
      currentHunk = null;
      inHunk = false;
      oldRemaining = 0;
      newRemaining = 0;
      sawRemovedSinceLastKeptLine = false;
      continue;
    }

    if (line.startsWith("+++ ") && !inHunk) {
      const newCandidate = normalizeDiffPath(line.slice(4));
      const resolvedPath =
        newCandidate === "/dev/null" ? pendingOldPath ?? "unknown" : newCandidate;
      currentFile = replaceOrEnsureFile(resolvedPath);
      currentFileIsProvisional = false;
      currentHunk = null;
      sawRemovedSinceLastKeptLine = false;
      continue;
    }

    const hunkMatch = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$/.exec(line);
    if (hunkMatch) {
      if (!currentFile) {
        currentFile = ensureFile(pendingOldPath ?? "unknown");
      }
      const oldStart = Number.parseInt(hunkMatch[1], 10);
      const oldCount = hunkMatch[2] !== undefined ? Number.parseInt(hunkMatch[2], 10) : 1;
      const newStart = Number.parseInt(hunkMatch[3], 10);
      const newCount = hunkMatch[4] !== undefined ? Number.parseInt(hunkMatch[4], 10) : 1;
      const headerContext = hunkMatch[5].trim();

      currentHunk = {
        oldStart,
        newStart,
        headerContext,
        lines: [],
      };
      currentFile.hunks.push(currentHunk);
      currentNewLine = newStart;
      oldRemaining = oldCount;
      newRemaining = newCount;
      inHunk = oldRemaining > 0 || newRemaining > 0;
      sawRemovedSinceLastKeptLine = false;
      continue;
    }

    if (!currentHunk) {
      continue;
    }

    if (line.startsWith("\\ No newline at end of file")) {
      continue;
    }

    if (line.startsWith("+")) {
      currentFile!.addedLines++;
      currentHunk.lines.push({
        lineNumber: currentNewLine,
        text: line.slice(1),
        isAdded: true,
        hadRemovedBefore: sawRemovedSinceLastKeptLine,
      });
      currentNewLine++;
      if (newRemaining > 0) newRemaining--;
      sawRemovedSinceLastKeptLine = false;
      if (oldRemaining <= 0 && newRemaining <= 0) inHunk = false;
      continue;
    }

    if (line.startsWith("-")) {
      currentFile!.removedLines++;
      if (oldRemaining > 0) oldRemaining--;
      sawRemovedSinceLastKeptLine = true;
      if (oldRemaining <= 0 && newRemaining <= 0) inHunk = false;
      continue;
    }

    if (line.startsWith(" ") || (inHunk && line === "")) {
      const content = line.startsWith(" ") ? line.slice(1) : "";
      currentHunk.lines.push({
        lineNumber: currentNewLine,
        text: content,
        isAdded: false,
        hadRemovedBefore: sawRemovedSinceLastKeptLine,
      });
      currentNewLine++;
      if (oldRemaining > 0) oldRemaining--;
      if (newRemaining > 0) newRemaining--;
      sawRemovedSinceLastKeptLine = false;
      if (oldRemaining <= 0 && newRemaining <= 0) inHunk = false;
    }
  }

  return fileOrder;
}

function parseDiffGitHeader(line: string): { oldPath: string; newPath: string } | null {
  const rest = line.slice("diff --git ".length).trim();

  // Handle quoted left side: `"a/..." "b/..."` or `"a/..." b/...`
  if (rest.startsWith('"')) {
    let i = 1;
    let oldQuoted = "";
    while (i < rest.length) {
      if (rest[i] === "\\" && i + 1 < rest.length) {
        oldQuoted += rest[i + 1];
        i += 2;
        continue;
      }
      if (rest[i] === '"') {
        i++;
        break;
      }
      oldQuoted += rest[i++];
    }
    const afterOld = rest.slice(i).trim();
    const oldPath = oldQuoted.startsWith("a/") ? oldQuoted.slice(2) : oldQuoted;
    if (afterOld.startsWith('"') && afterOld.endsWith('"') && afterOld.length >= 2) {
      const newQuoted = afterOld.slice(1, -1);
      return { oldPath, newPath: newQuoted.startsWith("b/") ? newQuoted.slice(2) : newQuoted };
    }
    if (afterOld.startsWith("b/")) {
      return { oldPath, newPath: afterOld.slice(2) };
    }
  }

  // Handle unquoted left side + quoted right side: `a/simple.cs "b/with space.cs"`
  if (rest.startsWith("a/") && rest.endsWith('"')) {
    const rightQuoteIdx = rest.lastIndexOf(' "b/');
    if (rightQuoteIdx !== -1) {
      const oldPath = rest.slice(2, rightQuoteIdx).trim();
      const newPath = rest.slice(rightQuoteIdx + 4, -1);
      return { oldPath, newPath };
    }
  }

  // Handle unquoted paths containing `" b/"` when oldPath === newPath (`a/<P> b/<P>`)
  if (rest.startsWith("a/") && rest.length % 2 === 1) {
    const mid = (rest.length - 1) / 2;
    if (rest[mid] === " " && rest.slice(mid + 1, mid + 3) === "b/") {
      const left = rest.slice(2, mid);
      const right = rest.slice(mid + 3);
      if (left === right) {
        return { oldPath: left, newPath: right };
      }
    }
  }

  const simpleMatch = /^a\/(.+?)\s+b\/(.+)$/.exec(rest);
  if (simpleMatch) {
    return { oldPath: simpleMatch[1], newPath: simpleMatch[2] };
  }
  return null;
}

function normalizeDiffPath(raw: string): string {
  let trimmed = raw.trim();
  const tabIdx = trimmed.indexOf("\t");
  if (tabIdx !== -1) {
    trimmed = trimmed.slice(0, tabIdx).trim();
  }
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    trimmed = trimmed.slice(1, -1);
  }
  if (trimmed === "/dev/null") {
    return trimmed;
  }
  if (trimmed.startsWith("a/") || trimmed.startsWith("b/")) {
    return trimmed.slice(2);
  }
  return trimmed;
}

function classifyFileKind(filePath: string): FileKind {
  const lower = filePath.toLowerCase();
  const base = path.posix.basename(lower.replace(/\\/g, "/"));

  if (
    base === "package-lock.json" ||
    base === "yarn.lock" ||
    base === "pnpm-lock.yaml" ||
    base.endsWith(".lock")
  ) {
    return "lockfile";
  }
  if (lower.endsWith(".cs")) return "csharp";
  if (/\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(lower)) return "typescript";
  if (lower.endsWith(".sql")) return "sql";
  if (/\.(?:md|txt|rst)$/.test(lower)) return "doc";
  if (
    base.startsWith(".env") ||
    /\.(?:json|ya?ml|toml|ini|conf|config|xml|properties|env)$/.test(lower)
  ) {
    return "config";
  }
  return "other";
}

function classifyLayer(filePath: string): string {
  const normalized = filePath.replace(/\\/g, "/");
  const lower = normalized.toLowerCase();

  if (
    /(?:^|\/)(?:tests?|__tests__|specs?)(?:\/|$)/i.test(lower) ||
    /\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(lower) ||
    /(?:tests?|spec)\.cs$/i.test(lower) ||
    /(?:^|\/)(?:\.github|\.gitlab|docker|k8s|helm|terraform|infra|deploy|scripts|ci)(?:\/|$)/i.test(
      lower
    ) ||
    /(?:^|\/)(?:dockerfile.*|docker-compose.*|\.env.*|appsettings.*\.json|package\.json|package-lock\.json|tsconfig.*\.json|.*\.csproj|.*\.sln|.*\.props|.*\.targets|.*\.ya?ml|.*\.toml|.*\.ini|.*\.tf|readme\.md|changelog\.md)$/i.test(
      lower
    )
  ) {
    return "Infra/Config/Tests";
  }

  if (
    lower.endsWith(".sql") ||
    /(?:^|\/)(?:data|repositor(?:y|ies)|dal|persistence|db|database|migrations?|seeds?|ef|dapper|prisma|queries|stored.?procedures?)(?:\/|$)/i.test(
      lower
    ) ||
    /(?:repository|repo|dao|dbcontext|migration|store|query|queries)\.(?:cs|ts|js)$/i.test(
      lower
    ) ||
    lower.endsWith("schema.prisma")
  ) {
    return "Data/Repositories/SQL";
  }

  if (
    /(?:^|\/)(?:api|controllers?|endpoints?|routes?|routers?|handlers?|middleware|filters?|grpc|graphql|mcp|webhooks?)(?:\/|$)/i.test(
      lower
    ) ||
    /(?:controller|endpoint|router|route|handler|middleware)\.(?:cs|ts|js)$/i.test(lower) ||
    /(?:^|\/)(?:program\.cs|startup\.cs|server\.(?:ts|js)|app\.(?:ts|js))$/i.test(lower)
  ) {
    return "API/Controllers";
  }

  if (
    /\.(?:tsx|jsx|css|scss|sass|less|html|vue|svelte)$/i.test(lower) ||
    /(?:^|\/)(?:frontend|ui|web|client|pages|views|components?|layouts?|hooks?|styles?|public|assets|studio)(?:\/|$)/i.test(
      lower
    )
  ) {
    return "Frontend/UI";
  }

  if (
    /(?:^|\/)(?:core|domain|services?|usecases?|application|entities|models?|dtos?|contracts?|validators?|mappers?|helpers?|utils?|lib|shared)(?:\/|$)/i.test(
      lower
    ) ||
    /\.(?:cs|ts|js|mjs|cjs|py|go|java)$/i.test(lower)
  ) {
    return "Core/Domain";
  }

  return "Infra/Config/Tests";
}

function analyzeFileDiff(
  fileDiff: ParsedFileDiff,
  emit: (finding: Omit<PrFinding, "id">) => void
): void {
  const fileKind = classifyFileKind(fileDiff.file);
  if (fileKind === "lockfile") {
    return;
  }

  const isTestFile =
    /(?:^|\/)(?:tests?|__tests__|specs?)(?:\/|$)/i.test(fileDiff.file) ||
    /\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(fileDiff.file) ||
    /(?:tests?|spec)\.cs$/i.test(fileDiff.file);

  const isCodeFile =
    fileKind === "csharp" || fileKind === "typescript" || fileKind === "other";
  const allowCsharpRules = fileKind === "csharp" || fileKind === "other";
  const allowSqlRules = isCodeFile || fileKind === "sql";

  for (const hunk of fileDiff.hunks) {
    analyzeHunk(
      fileDiff.file,
      fileKind,
      isTestFile,
      isCodeFile,
      allowCsharpRules,
      allowSqlRules,
      hunk,
      emit
    );
  }
}

function analyzeHunk(
  file: string,
  fileKind: FileKind,
  isTestFile: boolean,
  isCodeFile: boolean,
  allowCsharpRules: boolean,
  allowSqlRules: boolean,
  hunk: ParsedHunk,
  emit: (finding: Omit<PrFinding, "id">) => void
): void {
  const lexerState: LexerState = {
    inBlockComment: false,
    multiLineString: null,
  };

  let braceDepth = 0;
  const loopStack: LoopEntry[] = [];
  const catchStack: CatchEntry[] = [];
  const typeBlockDepths: number[] = [];
  let pendingHeader: PendingHeader | null = null;
  let justClosedDoDepth: number | null = null;

  let statementBuffer = "";
  let statementRawCode = "";
  let statementIsAdded = false;
  let statementHasAwait = false;
  let emittedSelectStarInStmt = false;
  let emittedConcatSqlInStmt = false;

  let pendingAsyncMethod: PendingAsyncMethod | null = null;
  let pendingDapperCall: PendingCallCheck | null = null;
  const commandDefVars = new Set<string>();
  const taskVars = new Set<string>();
  const recentLines: Array<{ text: string; skeleton: string }> = [];

  for (let idx = 0; idx < hunk.lines.length; idx++) {
    const pLine = hunk.lines[idx];
    const lexed = lexLine(
      pLine.text,
      fileKind,
      pLine.lineNumber,
      pLine.isAdded,
      lexerState,
      (completedStr) => {
        if (allowSqlRules && completedStr.hasAddedLine) {
          const targetLine =
            completedStr.firstAddedInterpLine ??
            completedStr.firstAddedLine ??
            pLine.lineNumber;
          const targetSnippet =
            completedStr.firstAddedInterpText ??
            findLineText(hunk.lines, targetLine) ??
            pLine.text.trim();
          if (isInterpolatedSql(completedStr.buffer, completedStr.kind, completedStr.taggedSafe)) {
            emit({
              category: "RAW_SQL_INTERPOLATION",
              severity: "CRITICAL",
              title: "Dynamic SQL interpolation exposes query to SQL injection",
              file,
              line: targetLine,
              snippet: targetSnippet,
              explanation:
                "A multi-line interpolated SQL string embeds dynamic expressions directly into SQL text instead of using parameterized queries.",
              remediation:
                "Replace string interpolation with parameterized SQL (Dapper `@param` / `DynamicParameters` or `$1, $2` / Prisma tagged `$queryRaw`).",
            });
          }
          if (
            /\bSELECT\s+(?:DISTINCT\s+|TOP\s*\(?\s*\d+\s*\)?\s+)?(?:[A-Za-z_]\w*\.)?\*(?!\s*\))/i.test(
              completedStr.buffer,
            )
          ) {
            emit({
              category: "UNBOUNDED_SELECT_OR_MISSING_DISPOSE",
              severity: "MEDIUM",
              title: "Unbounded SELECT * query detected",
              file,
              line: completedStr.firstAddedLine ?? targetLine,
              snippet: findLineText(hunk.lines, completedStr.firstAddedLine ?? targetLine) || targetSnippet,
              explanation:
                "SELECT * fetches all columns, breaks covering index eligibility, increases network/I/O overhead, and causes fragile DTO/Dapper mapping on schema changes.",
              remediation:
                "Explicitly list only the required columns in the SELECT projection.",
            });
          }
        }
      }
    );

    const trimmedRaw = pLine.text.trim();
    const skeleton = lexed.codeSkeleton;
    const code = lexed.codeWithoutComments;

    if (code.trim().length > 0) {
      statementRawCode += (statementRawCode ? " " : "") + code.trim();
      if (statementRawCode.length > 4096) {
        statementRawCode = statementRawCode.slice(-4096);
      }
    }

    // 1. Hardcoded secrets
    if (fileKind !== "doc" || SECRET_TOKEN_PATTERNS.some((p) => p.regex.test(pLine.text))) {
      if (pLine.isAdded) {
        detectHardcodedSecrets(file, pLine.lineNumber, pLine.text, code, fileKind, emit);
      }
    }

    // 2. Unbounded SELECT * in added SQL (single-line or multi-line statement)
    if (allowSqlRules && pLine.isAdded && !emittedSelectStarInStmt) {
      const selectStarRe =
        /\bSELECT\s+(?:DISTINCT\s+|TOP\s*\(?\s*\d+\s*\)?\s+)?(?:[A-Za-z_]\w*\.)?\*(?!\s*\))/i;
      if (selectStarRe.test(code) || (code.includes("*") && selectStarRe.test(statementRawCode))) {
        emittedSelectStarInStmt = true;
        emit({
          category: "UNBOUNDED_SELECT_OR_MISSING_DISPOSE",
          severity: "MEDIUM",
          title: "Unbounded SELECT * query detected",
          file,
          line: pLine.lineNumber,
          snippet: trimmedRaw,
          explanation:
            "SELECT * fetches all columns, breaks covering index eligibility, increases network/I/O overhead, and causes fragile DTO/Dapper mapping on schema changes.",
          remediation:
            "Explicitly list only the required columns in the SELECT projection.",
        });
      }
    }

    // 3. Single-line and multi-line concatenated Raw SQL Interpolation
    if (allowSqlRules && pLine.isAdded) {
      const emittedSingle = detectSingleLineRawSql(file, pLine.lineNumber, pLine.text, code, fileKind, emit);
      if (emittedSingle) {
        emittedConcatSqlInStmt = true;
      } else if (!emittedConcatSqlInStmt && detectMultiLineConcatSql(statementRawCode, fileKind)) {
        emittedConcatSqlInStmt = true;
        emit({
          category: "RAW_SQL_INTERPOLATION",
          severity: "CRITICAL",
          title: "Dynamic multi-line SQL string concatenation vulnerable to SQL injection",
          file,
          line: pLine.lineNumber,
          snippet: trimmedRaw,
          explanation:
            "Concatenating variables across multiple lines into a SQL command string lets attackers alter query structure via crafted input.",
          remediation:
            "Replace string concatenation with bind parameters (`@param`, `$1`, or ORM query builders).",
        });
      }
    }

    if (!isCodeFile) {
      recentLines.push({ text: pLine.text, skeleton });
      if (recentLines.length > 4) recentLines.shift();
      continue;
    }

    const cmdDefAssign =
      /\b(?:var|const|let|CommandDefinition)\s+([A-Za-z_]\w*)\s*=\s*new\s+CommandDefinition\b/.exec(
        code
      );
    if (cmdDefAssign) {
      commandDefVars.add(cmdDefAssign[1]);
    }

    const taskVarDecl =
      /\b(?:Task|ValueTask)(?:<[^>]+>)?\s+([A-Za-z_]\w*)\s*=/.exec(skeleton) ??
      /\bvar\s+([A-Za-z_]\w*)\s*=\s*(?!await\b)[^;\n]*\b[A-Za-z_]\w*Async\s*(?:<[^>]+>)?\s*\(/.exec(
        skeleton
      );
    if (taskVarDecl) {
      taskVars.add(taskVarDecl[1]);
    }

    if (pLine.hadRemovedBefore && catchStack.length > 0) {
      catchStack[catchStack.length - 1].touched = true;
    }

    if (statementBuffer.length === 0 && skeleton.trim().length > 0) {
      statementIsAdded = pLine.isAdded;
      statementHasAwait = /\bawait\b/.test(skeleton);
    } else if (skeleton.trim().length > 0) {
      if (pLine.isAdded) statementIsAdded = true;
      if (/\bawait\b/.test(skeleton)) statementHasAwait = true;
    }
    if (skeleton.trim().length > 0) {
      statementBuffer += (statementBuffer ? " " : "") + skeleton.trim();
      if (statementBuffer.length > 4096) {
        statementBuffer = statementBuffer.slice(-4096);
      }
    }

    // 4. Character-position-accurate structural tracking for loops & catch blocks
    let lineEnteredLoop = loopStack.length > 0;
    let enclosingLoopIsAdded = loopStack.some((l) => l.isAdded);

    let c = 0;
    while (c < skeleton.length) {
      const ch = skeleton[c];

      // Handle closing braces FIRST at their exact character offset
      if (ch === "}") {
        if (catchStack.length > 0 && braceDepth === catchStack[catchStack.length - 1].depth) {
          const closedCatch = catchStack.pop()!;
          if (closedCatch.touched && closedCatch.bodyCode.replace(/[\s;]/g, "").length === 0) {
            emit({
              category: "SWALLOWED_EXCEPTIONS",
              severity: "HIGH",
              title: "Empty or comment-only catch block swallows exceptions",
              file,
              line: closedCatch.startLine,
              snippet: findLineText(hunk.lines, closedCatch.startLine) || trimmedRaw,
              explanation:
                "Catching exceptions without logging, handling, or rethrowing suppresses failure signals and hides bugs in production.",
              remediation:
                "Log the exception with structured telemetry and either rethrow (`throw;`) or return an explicit failure result.",
            });
          }
        }

        braceDepth = Math.max(0, braceDepth - 1);

        while (
          typeBlockDepths.length > 0 &&
          braceDepth < typeBlockDepths[typeBlockDepths.length - 1]
        ) {
          typeBlockDepths.pop();
        }

        while (loopStack.length > 0) {
          const topLoop = loopStack[loopStack.length - 1];
          if (topLoop.kind === "braced" && braceDepth < topLoop.depth) {
            loopStack.pop();
            if (/^\s*while\s*\(/.test(skeleton.slice(c + 1))) {
              justClosedDoDepth = braceDepth;
            }
            continue;
          }
          if (
            topLoop.kind === "single" &&
            topLoop.enteredBodyBrace &&
            braceDepth <= topLoop.depth &&
            !/^\s*else\b/.test(skeleton.slice(c + 1))
          ) {
            loopStack.pop();
            continue;
          }
          break;
        }

        c++;
        continue;
      }

      if (pendingHeader) {
        if (pLine.isAdded) pendingHeader.touched = true;
        if (!pendingHeader.waitingForBody) {
          if (ch === "(") pendingHeader.parenDepth++;
          else if (ch === ")") {
            pendingHeader.parenDepth--;
            if (pendingHeader.parenDepth <= 0) {
              pendingHeader.parenDepth = 0;
              pendingHeader.waitingForBody = true;
            }
          }
          c++;
          continue;
        }

        // waitingForBody is true
        if (/\s/.test(ch)) {
          c++;
          continue;
        }
        if (pendingHeader.kind === "catch" && /^when\s*\(/.test(skeleton.slice(c))) {
          const openIdx = skeleton.indexOf("(", c);
          pendingHeader.parenDepth = 1;
          pendingHeader.waitingForBody = false;
          c = openIdx + 1;
          continue;
        }
        if (ch === "{") {
          braceDepth++;
          if (pendingHeader.kind === "catch") {
            catchStack.push({
              depth: braceDepth,
              startLine: pendingHeader.startLine,
              touched: pendingHeader.touched || pLine.isAdded,
              bodyCode: "",
            });
          } else {
            loopStack.push({
              kind: "braced",
              depth: braceDepth,
              line: pendingHeader.startLine,
              isAdded: pendingHeader.isAdded,
            });
            lineEnteredLoop = true;
            if (pendingHeader.isAdded) enclosingLoopIsAdded = true;
          }
          pendingHeader = null;
          c++;
          continue;
        }
        if (pendingHeader.kind === "loop" || pendingHeader.kind === "do") {
          loopStack.push({
            kind: "single",
            depth: braceDepth,
            line: pendingHeader.startLine,
            isAdded: pendingHeader.isAdded,
          });
          lineEnteredLoop = true;
          if (pendingHeader.isAdded) enclosingLoopIsAdded = true;
        }
        pendingHeader = null;
        // Fall through to process current character `ch` as part of body
      }

      // Handle `.catch((err) => { ... })` / `.catch(function(...) { ... })` across single or multiple lines
      const prevChar = c > 0 ? skeleton[c - 1] : " ";
      if (prevChar === "." && ch === "c") {
        const restAfterDot = skeleton.slice(c);
        const promiseCatchMatch =
          /^catch\s*\(\s*(?:(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>|function\s*\([^)]*\))\s*\{/.exec(
            restAfterDot
          );
        if (promiseCatchMatch) {
          braceDepth++;
          catchStack.push({
            depth: braceDepth,
            startLine: pLine.lineNumber,
            touched: pLine.isAdded || pLine.hadRemovedBefore,
            bodyCode: "",
          });
          c += promiseCatchMatch[0].length;
          continue;
        }
      }

      // Check for new `catch` or loop keyword starting at word boundary `c`
      if (isWordBoundaryStart(prevChar, ch)) {
        const rest = skeleton.slice(c);

        const catchKw = /^catch\b/.exec(rest);
        if (catchKw) {
          const afterKw = rest.slice(catchKw[0].length);
          const trimmedAfter = afterKw.trimStart();
          if (trimmedAfter.startsWith("(")) {
            const openIdx = rest.indexOf("(", catchKw[0].length);
            pendingHeader = {
              kind: "catch",
              parenDepth: 1,
              waitingForBody: false,
              startLine: pLine.lineNumber,
              isAdded: pLine.isAdded,
              touched: pLine.isAdded || pLine.hadRemovedBefore,
            };
            c += openIdx + 1;
            continue;
          }
          if (trimmedAfter.startsWith("{") || trimmedAfter.length === 0) {
            pendingHeader = {
              kind: "catch",
              parenDepth: 0,
              waitingForBody: true,
              startLine: pLine.lineNumber,
              isAdded: pLine.isAdded,
              touched: pLine.isAdded || pLine.hadRemovedBefore,
            };
            c += catchKw[0].length;
            continue;
          }
        }

        const loopKw = /^(?:for(?:\s+await)?|foreach|while|do)\b/.exec(rest);
        if (loopKw) {
          const rawKw = loopKw[0];
          const isDo = rawKw === "do";
          const isWhile = rawKw === "while";
          const afterKw = rest.slice(rawKw.length);

          if (isWhile && justClosedDoDepth !== null && braceDepth <= justClosedDoDepth) {
            justClosedDoDepth = null;
          } else if (isDo && /^(?:\s*\{|\s*$)/.test(afterKw)) {
            pendingHeader = {
              kind: "do",
              parenDepth: 0,
              waitingForBody: true,
              startLine: pLine.lineNumber,
              isAdded: pLine.isAdded,
              touched: pLine.isAdded,
            };
            c += rawKw.length;
            continue;
          } else if (!isDo && /^\s*\(/.test(afterKw)) {
            const openIdx = rest.indexOf("(", rawKw.length);
            pendingHeader = {
              kind: "loop",
              parenDepth: 1,
              waitingForBody: false,
              startLine: pLine.lineNumber,
              isAdded: pLine.isAdded,
              touched: pLine.isAdded,
            };
            c += openIdx + 1;
            continue;
          }
        }
      }

      if (ch === "{") {
        braceDepth++;
        for (let li = loopStack.length - 1; li >= 0; li--) {
          const entry = loopStack[li];
          if (entry.kind === "single" && braceDepth > entry.depth) {
            entry.enteredBodyBrace = true;
          } else {
            break;
          }
        }
        if (
          /(?:^|[\s;])(?:export\s+|declare\s+)*(?:interface\s+[A-Za-z_]\w*(?:<[^>]+>)?(?:\s+extends\s+[^{]+)?|type\s+[A-Za-z_]\w*(?:<[^>]+>)?\s*=)\s*\{?$/.test(
            statementBuffer
          )
        ) {
          typeBlockDepths.push(braceDepth);
        }
        if (catchStack.length > 0 && braceDepth > catchStack[catchStack.length - 1].depth) {
          catchStack[catchStack.length - 1].bodyCode += ch;
          if (pLine.isAdded) catchStack[catchStack.length - 1].touched = true;
        }
      } else {
        if (catchStack.length > 0 && braceDepth >= catchStack[catchStack.length - 1].depth) {
          catchStack[catchStack.length - 1].bodyCode += ch;
          if (pLine.isAdded) catchStack[catchStack.length - 1].touched = true;
        }
        if (ch === ";") {
          while (
            loopStack.length > 0 &&
            loopStack[loopStack.length - 1].kind === "single" &&
            braceDepth <= loopStack[loopStack.length - 1].depth
          ) {
            loopStack.pop();
          }
        }
      }

      c++;
    }

    justClosedDoDepth = null;

    // 5. Promise .catch(() => {}) single-line swallow
    if (
      pLine.isAdded &&
      /\.catch\s*\(\s*(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{\s*\}\s*\)/.test(skeleton)
    ) {
      emit({
        category: "SWALLOWED_EXCEPTIONS",
        severity: "HIGH",
        title: "Swallowed Promise rejection in empty .catch() handler",
        file,
        line: pLine.lineNumber,
        snippet: trimmedRaw,
        explanation:
          "An empty .catch() callback silently discards asynchronous errors, masking operational failures and making production debugging impossible.",
        remediation:
          "Log the error with context, handle the failure explicitly, or rethrow/propagate the rejection.",
      });
    }

    // 6. N+1 in Loop detection
    if (lineEnteredLoop && (pLine.isAdded || enclosingLoopIsAdded)) {
      const hasCall = DB_HTTP_CALL_IN_LOOP_RE.test(skeleton);
      if (hasCall && (statementHasAwait || /\bawait\b/.test(skeleton))) {
        emit({
          category: "N_PLUS_ONE_IN_LOOP",
          severity: "CRITICAL",
          title: "N+1 DB/HTTP async call inside loop",
          file,
          line: pLine.lineNumber,
          snippet: trimmedRaw,
          explanation:
            "Awaiting a database query or external HTTP request inside an iterative loop causes sequential round-trips proportional to collection size, severely degrading latency and exhausting connection pools.",
          remediation:
            "Batch identifiers and execute a single bulk query (`WHERE Id = ANY(@Ids)` / `IN (...)`), preload lookup maps before the loop, or bound concurrency with `Task.WhenAll`/`Promise.all`.",
        });
      }
    }

    // 7. Sync-over-async & unawaited DB/HTTP calls
    if (pLine.isAdded || statementIsAdded) {
      if (allowCsharpRules && pLine.isAdded) {
        const hasBlockingTaskResult = (() => {
          if (
            /(?:Async\s*\([^)]*\)|GetAwaiter\s*\(\s*\)|Task\.(?:Run|FromResult|WhenAll|WhenAny|Delay)\s*\([^)]*\))\s*\.Result(?![\w(])/.test(
              skeleton
            )
          ) {
            return true;
          }
          const resRe = /\b([A-Za-z_]\w*)\.Result(?![\w(])/g;
          let rm: RegExpExecArray | null;
          while ((rm = resRe.exec(skeleton)) !== null) {
            const ident = rm[1];
            if (ident.endsWith("Task") || taskVars.has(ident)) {
              return true;
            }
          }
          return false;
        })();

        if (
          /\.GetAwaiter\s*\(\s*\)\s*\.\s*GetResult\s*\(/.test(skeleton) ||
          /\.Wait\s*\(/.test(skeleton) ||
          /\bTask\.Wait(?:All|Any)\s*\(/.test(skeleton) ||
          hasBlockingTaskResult
        ) {
          emit({
            category: "SYNC_OVER_ASYNC_OR_UNAWAITED",
            severity: "HIGH",
            title: "Blocking sync-over-async call (.Result / .Wait / GetResult)",
            file,
            line: pLine.lineNumber,
            snippet: trimmedRaw,
            explanation:
              "Synchronously blocking on an asynchronous Task risks thread-pool starvation and deadlocks under ASP.NET Core or SynchronizationContext load.",
            remediation:
              "Propagate `async`/`await` up the call stack and replace `.Result`, `.Wait()`, or `.GetAwaiter().GetResult()` with `await`.",
          });
        }
      }

      if (pLine.isAdded && UNAWAITED_ASYNC_CALL_RE.test(skeleton)) {
        const isAwaited = statementHasAwait || /\bawait\b/.test(skeleton);
        const isReturned =
          /(?:^|[;{}])\s*return\b/.test(statementBuffer) ||
          /=>\s*(?!\{)/.test(statementBuffer);
        const isBatchedOrTaskVar =
          /\b(?:Task\.WhenAll|Task\.WhenAny|Promise\.all|Promise\.allSettled|Promise\.race)\s*\(/.test(
            statementBuffer
          ) ||
          /\.(?:Add|push)\s*\(/.test(statementBuffer) ||
          /\b(?:Task|ValueTask|Promise)(?:<[^>]+>)?\s+[A-Za-z_]\w*\s*=/.test(
            statementBuffer
          ) ||
          /\b(?:var|const|let)\s+[A-Za-z_]\w*(?:Task|Promise)\b/.test(
            statementBuffer
          ) ||
          /:\s*(?:Task|ValueTask|Promise)<[^>]+>\s*=/.test(statementBuffer);

        if (!isAwaited && !isReturned && !isBatchedOrTaskVar) {
          emit({
            category: "SYNC_OVER_ASYNC_OR_UNAWAITED",
            severity: "HIGH",
            title: "Unawaited asynchronous DB/HTTP call",
            file,
            line: pLine.lineNumber,
            snippet: trimmedRaw,
            explanation:
              "Invoking an async database or HTTP operation without awaiting or capturing its Task/Promise drops exceptions, risks premature connection disposal, or yields a Promise object instead of resolved data.",
            remediation:
              "Add `await` before the call (or explicitly collect the Task/Promise into `Task.WhenAll`/`Promise.all`).",
          });
        }
      }
    }

    // 8. Missing CancellationToken on C# async Task methods and Dapper calls
    if (allowCsharpRules) {
      if (pendingAsyncMethod) {
        if (pLine.isAdded) pendingAsyncMethod.isAdded = true;
        pendingAsyncMethod.text += " " + skeleton;
        const pRes = advanceParens(skeleton, pendingAsyncMethod.parenDepth);
        pendingAsyncMethod.parenDepth = pRes.parenDepth;
        if (pRes.parenDepth === 0) {
          if (pendingAsyncMethod.isAdded && !pendingAsyncMethod.hasTestAttribute) {
            if (
              !/\bCancellationToken\b/.test(pendingAsyncMethod.text) &&
              !/\basync\s+Task\s+Main\b/.test(pendingAsyncMethod.text)
            ) {
              emit({
                category: "MISSING_CANCELLATION_TOKEN",
                severity: "MEDIUM",
                title: "async Task method lacks CancellationToken parameter",
                file,
                line: pendingAsyncMethod.startLine,
                snippet: findLineText(hunk.lines, pendingAsyncMethod.startLine) || trimmedRaw,
                explanation:
                  "Async Task methods without a CancellationToken cannot cooperate with client disconnects or shutdown timeouts, wasting DB and thread-pool resources.",
                remediation:
                  "Add an optional `CancellationToken cancellationToken = default` parameter and forward it to downstream I/O calls.",
              });
            }
          }
          pendingAsyncMethod = null;
        }
      } else {
        const asyncTaskMatch = /\basync\s+(?:Value)?Task(?:<[^>]+>)?\s+[A-Za-z_]\w*(?:<[^>]+>)?\s*\(/.exec(
          skeleton
        );
        if (asyncTaskMatch) {
          const openIdx = skeleton.indexOf("(", asyncTaskMatch.index);
          const pRes = advanceParens(skeleton.slice(openIdx), 0);
          const hasTestAttr =
            isTestFile ||
            recentLines.some((r) => /^\s*\[\s*(?:Fact|Theory|Test|TestMethod)\b/.test(r.skeleton));
          if (pRes.parenDepth === 0) {
            const sigSlice = skeleton.slice(
              asyncTaskMatch.index,
              skeleton.length - pRes.remainder.length
            );
            if (
              pLine.isAdded &&
              !hasTestAttr &&
              !/\bCancellationToken\b/.test(sigSlice) &&
              !/\basync\s+Task\s+Main\b/.test(sigSlice)
            ) {
              emit({
                category: "MISSING_CANCELLATION_TOKEN",
                severity: "MEDIUM",
                title: "async Task method lacks CancellationToken parameter",
                file,
                line: pLine.lineNumber,
                snippet: trimmedRaw,
                explanation:
                  "Async Task methods without a CancellationToken cannot cooperate with client disconnects or shutdown timeouts, wasting DB and thread-pool resources.",
                remediation:
                  "Add an optional `CancellationToken cancellationToken = default` parameter and forward it to downstream I/O calls.",
              });
            }
          } else {
            pendingAsyncMethod = {
              startLine: pLine.lineNumber,
              isAdded: pLine.isAdded,
              text: skeleton.slice(asyncTaskMatch.index),
              parenDepth: pRes.parenDepth,
              hasTestAttribute: hasTestAttr,
            };
          }
        }
      }

      if (pendingDapperCall) {
        if (pLine.isAdded) pendingDapperCall.isAdded = true;
        pendingDapperCall.argText += " " + skeleton;
        const pRes = advanceParens(skeleton, pendingDapperCall.parenDepth);
        pendingDapperCall.parenDepth = pRes.parenDepth;
        if (pRes.parenDepth === 0) {
          if (
            pendingDapperCall.isAdded &&
            !hasCancellationSupport(pendingDapperCall.argText, commandDefVars)
          ) {
            emit({
              category: "MISSING_CANCELLATION_TOKEN",
              severity: "MEDIUM",
              title: `Dapper ${pendingDapperCall.methodName} called without CommandDefinition / CancellationToken`,
              file,
              line: pendingDapperCall.startLine,
              snippet: findLineText(hunk.lines, pendingDapperCall.startLine) || trimmedRaw,
              explanation:
                "Calling Dapper async methods with raw SQL strings omits cancellation propagation, allowing abandoned database queries to keep running after HTTP request aborts.",
              remediation:
                "Pass `new CommandDefinition(sql, param, cancellationToken: cancellationToken)` instead of bare `(sql, param)` arguments.",
            });
          }
          pendingDapperCall = null;
        }
      } else {
        const dapperMatch = DAPPER_METHODS_RE.exec(skeleton);
        if (dapperMatch) {
          const openIdx = skeleton.indexOf("(", dapperMatch.index + dapperMatch[1].length);
          const pRes = advanceParens(skeleton.slice(openIdx), 0);
          const callBody = skeleton.slice(openIdx);
          if (pRes.parenDepth === 0) {
            const argsOnly = callBody.slice(0, callBody.length - pRes.remainder.length);
            if (pLine.isAdded && !hasCancellationSupport(argsOnly, commandDefVars)) {
              emit({
                category: "MISSING_CANCELLATION_TOKEN",
                severity: "MEDIUM",
                title: `Dapper ${dapperMatch[1]} called without CommandDefinition / CancellationToken`,
                file,
                line: pLine.lineNumber,
                snippet: trimmedRaw,
                explanation:
                  "Calling Dapper async methods with raw SQL strings omits cancellation propagation, allowing abandoned database queries to keep running after HTTP request aborts.",
                remediation:
                  "Pass `new CommandDefinition(sql, param, cancellationToken: cancellationToken)` instead of bare `(sql, param)` arguments.",
              });
            }
          } else {
            pendingDapperCall = {
              methodName: dapperMatch[1],
              startLine: pLine.lineNumber,
              isAdded: pLine.isAdded,
              parenDepth: pRes.parenDepth,
              argText: callBody,
            };
          }
        }
      }
    }

    // 9. ERP String Overflow Risk
    if (pLine.isAdded) {
      detectErpOverflowRisk(
        file,
        pLine.lineNumber,
        pLine.text,
        skeleton,
        recentLines,
        typeBlockDepths.length > 0,
        emit
      );
    }

    // 10. Unmanaged SqlConnection / NpgsqlConnection without using / await using
    if (allowCsharpRules && pLine.isAdded) {
      if (/\bnew\s+(?:[A-Za-z_]\w*\.)?(?:SqlConnection|NpgsqlConnection)\s*\(/.test(skeleton)) {
        const hasUsing = /\b(?:await\s+)?using\s+(?:var\b|\(|[A-Za-z_][\w<>.?]*\s+\w+\s*=)/.test(
          statementBuffer
        );
        const isReturnedFactory =
          /(?:^|[;{}])\s*return\b/.test(statementBuffer) ||
          /=>\s*new\s+(?:[A-Za-z_]\w*\.)?(?:SqlConnection|NpgsqlConnection)\b/.test(
            statementBuffer
          );
        if (!hasUsing && !isReturnedFactory) {
          emit({
            category: "UNBOUNDED_SELECT_OR_MISSING_DISPOSE",
            severity: "MEDIUM",
            title: "Unmanaged SqlConnection/NpgsqlConnection without using or await using",
            file,
            line: pLine.lineNumber,
            snippet: trimmedRaw,
            explanation:
              "Instantiating a database connection without `using` or `await using` leaks pooled connections when exceptions occur, leading to connection-pool exhaustion.",
            remediation:
              "Wrap the connection lifetime with `await using var conn = new ...Connection(...)` or `using var conn = ...`.",
          });
        }
      }
    }

    // Reset statement buffer at statement terminators / block boundaries
    if (skeleton.includes(";")) {
      statementBuffer = "";
      statementRawCode = "";
      statementIsAdded = false;
      statementHasAwait = false;
      emittedSelectStarInStmt = false;
      emittedConcatSqlInStmt = false;
    } else if (/[{}]/.test(skeleton) && statementBuffer.endsWith("{")) {
      statementBuffer = "";
      statementRawCode = "";
      statementIsAdded = false;
      statementHasAwait = false;
      emittedSelectStarInStmt = false;
      emittedConcatSqlInStmt = false;
    }

    recentLines.push({ text: pLine.text, skeleton });
    if (recentLines.length > 4) recentLines.shift();
  }
}

function isWordBoundaryStart(prevChar: string, currChar: string): boolean {
  if (!/[A-Za-z_$]/.test(currChar)) return false;
  if (prevChar === "." || /[A-Za-z0-9_$]/.test(prevChar)) return false;
  return true;
}

function detectHardcodedSecrets(
  file: string,
  lineNumber: number,
  rawLine: string,
  codeWithoutComments: string,
  fileKind: FileKind,
  emit: (finding: Omit<PrFinding, "id">) => void
): void {
  const target = fileKind === "doc" ? rawLine : codeWithoutComments;

  for (const pat of SECRET_TOKEN_PATTERNS) {
    if (pat.regex.test(target)) {
      emit({
        category: "HARDCODED_SECRETS",
        severity: "CRITICAL",
        title: `Hardcoded secret detected (${pat.label})`,
        file,
        line: lineNumber,
        snippet: rawLine.trim(),
        explanation:
          "Committing API keys, private keys, or JWT credentials into source control exposes production accounts and infrastructure to unauthorized access.",
        remediation:
          "Revoke and rotate the credential immediately, remove it from git history, and load it from environment variables or a secret manager.",
      });
      return;
    }
  }

  const hasPasswordKey = /(?:Password|Pwd)\s*=/i.test(target);
  const adoConnRe =
    /(?:Server|Data Source|Host)\s*=[^;"'\n]{1,128};[^"'\n]{0,512}?(?:Password|Pwd)\s*=\s*([^;"'\s{}\$<>]+)/i;
  const uriConnRe =
    /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|mssql|sqlserver|redis):\/\/[^:\s\/"']{1,128}:([^@\s\/"'{}$<>]{3,})@[^\s"']+/i;

  const adoMatch = hasPasswordKey ? adoConnRe.exec(target) : null;
  const uriMatch = target.includes("://") ? uriConnRe.exec(target) : null;
  const connPass = adoMatch?.[1] ?? uriMatch?.[1];
  if (connPass && !isPlaceholderSecret(connPass)) {
    emit({
      category: "HARDCODED_SECRETS",
      severity: "CRITICAL",
      title: "Hardcoded database credentials in ConnectionString",
      file,
      line: lineNumber,
      snippet: rawLine.trim(),
      explanation:
        "Embedding plaintext database passwords inside connection strings risks credential leakage across repositories, logs, and build artifacts.",
      remediation:
        "Use Managed Identity / Integrated Security or inject credentials at runtime from secure configuration (Vault / Key Vault / env vars).",
    });
    return;
  }

  const quotedSecretRe =
    /\b(password|passwd|pwd|secret|api_?key|apikey|access_?key|auth_?token|client_?secret|private_?key|jwt_?secret|signing_?key|bearer_?token)\b\s*[:=]\s*["'`]([^"'`\r\n]{4,})["'`]/i;
  const quotedMatch = quotedSecretRe.exec(target);
  if (quotedMatch) {
    const val = quotedMatch[2].trim();
    if (!isPlaceholderSecret(val) && !val.startsWith("@") && !val.startsWith("$")) {
      emit({
        category: "HARDCODED_SECRETS",
        severity: "CRITICAL",
        title: `Hardcoded credential assigned to '${quotedMatch[1]}'`,
        file,
        line: lineNumber,
        snippet: rawLine.trim(),
        explanation:
          "Storing passwords, signing keys, or secrets as hardcoded string literals breaks secret rotation and exposes sensitive credentials in source code.",
        remediation:
          "Replace the literal with an environment variable (`process.env.*` / `IConfiguration`) or secret store reference.",
      });
      return;
    }
  }

  if (fileKind === "config") {
    const envMatch =
      /^(?:export\s+)?([A-Z0-9_]*(?:PASSWORD|SECRET|API_KEY|ACCESS_KEY|AUTH_TOKEN|PRIVATE_KEY|JWT_SECRET|SIGNING_KEY)[A-Z0-9_]*)\s*=\s*([^\s#"'`]{4,})/.exec(
        target.trim()
      );
    if (envMatch && !isPlaceholderSecret(envMatch[2])) {
      emit({
        category: "HARDCODED_SECRETS",
        severity: "CRITICAL",
        title: `Plaintext secret committed for '${envMatch[1]}'`,
        file,
        line: lineNumber,
        snippet: rawLine.trim(),
        explanation:
          "Committing real secret values in configuration or .env files exposes credentials to anyone with repository access.",
        remediation:
          "Replace with empty placeholders in `.env.example`, ignore `.env` via `.gitignore`, and inject real values in deployment secrets.",
      });
    }
  }
}

function isPlaceholderSecret(val: string): boolean {
  const lower = val.toLowerCase();
  if (lower.length < 4) return true;
  if (/^[*x.\-_?]+$/.test(lower)) return true;
  if (
    /^(?:your[-_]|replace[-_]?me|changeme|placeholder|example|sample|dummy|todo|required|null|undefined|none|empty)/i.test(
      lower
    )
  ) {
    return true;
  }
  if (/^<[^>]+>$/.test(val) || /^\$\{[^}]+\}$/.test(val) || /^\{[^}]+\}$/.test(val)) {
    return true;
  }
  return false;
}

function detectSingleLineRawSql(
  file: string,
  lineNumber: number,
  rawLine: string,
  codeWithoutComments: string,
  fileKind: FileKind,
  emit: (finding: Omit<PrFinding, "id">) => void
): boolean {
  const csharpInterpMatches = extractCSharpInterpolatedStrings(codeWithoutComments);
  for (const interp of csharpInterpMatches) {
    if (hasRealCSharpInterpolation(interp.body, interp.dollarCount) && isLikelySqlText(interp.body)) {
      emit({
        category: "RAW_SQL_INTERPOLATION",
        severity: "CRITICAL",
        title: "C# interpolated SQL string vulnerable to SQL injection",
        file,
        line: lineNumber,
        snippet: rawLine.trim(),
        explanation:
          "Interpolating variables directly into SQL strings (`$\"...{var}...\"`) bypasses query parameterization and opens SQL injection vulnerabilities.",
        remediation:
          "Use parameterized queries (`@param` with Dapper `new { param }` or `SqlParameter`) instead of string interpolation.",
      });
      return true;
    }
  }

  const strFormatMatch = /string\.Format\s*\(\s*@?"([^"]+)"\s*,/.exec(codeWithoutComments);
  if (
    strFormatMatch &&
    /\{\d+[^}]*\}/.test(strFormatMatch[1]) &&
    isLikelySqlText(strFormatMatch[1])
  ) {
    emit({
      category: "RAW_SQL_INTERPOLATION",
      severity: "CRITICAL",
      title: "SQL built via string.Format vulnerable to SQL injection",
      file,
      line: lineNumber,
      snippet: rawLine.trim(),
      explanation:
        "Formatting values into a SQL template via `string.Format` injects untrusted data directly into SQL syntax.",
      remediation: "Use parameterized queries (`@param`) instead of `string.Format`.",
    });
    return true;
  }

  const tsTemplates = extractBacktickTemplatesOnLine(codeWithoutComments);
  for (const tpl of tsTemplates) {
    if (!tpl.taggedSafe && /\$\{[^}]+\}/.test(tpl.body) && isLikelySqlText(tpl.body)) {
      emit({
        category: "RAW_SQL_INTERPOLATION",
        severity: "CRITICAL",
        title: "Template literal SQL interpolation vulnerable to SQL injection",
        file,
        line: lineNumber,
        snippet: rawLine.trim(),
        explanation:
          "Interpolating expressions inside a SQL template literal (`...${expr}...`) concatenates unescaped input into SQL commands.",
        remediation:
          "Pass bind parameters (`$1, $2` with `pool.query(sql, [val])` or Prisma tagged `$queryRaw`) rather than template interpolation.",
      });
      return true;
    }
  }

  const concatOp = fileKind === "sql" ? "(?:\\+|\\|\\|)" : "\\+";
  const leftConcatRe = new RegExp(
    `(["'])([^"'\\r\\n]+)\\1\\s*${concatOp}\\s*(?!["'\`])([A-Za-z_@$][\\w$.\\[\\]()?]*)`
  );
  const rightConcatRe = new RegExp(
    `([A-Za-z_@$][\\w$.\\[\\]()?]*)\\s*${concatOp}\\s*(["'])([^"'\\r\\n]+)\\2`
  );

  const leftMatch = leftConcatRe.exec(codeWithoutComments);
  if (leftMatch && isLikelySqlText(leftMatch[2])) {
    emit({
      category: "RAW_SQL_INTERPOLATION",
      severity: "CRITICAL",
      title: "Dynamic SQL string concatenation vulnerable to SQL injection",
      file,
      line: lineNumber,
      snippet: rawLine.trim(),
      explanation:
        "Concatenating variables directly onto a SQL string lets attackers alter query structure via crafted input.",
      remediation:
        "Replace string concatenation with bind parameters (`@param`, `$1`, or ORM query builders).",
    });
    return true;
  }

  const rightMatch = rightConcatRe.exec(codeWithoutComments);
  if (rightMatch && isLikelySqlText(rightMatch[3])) {
    emit({
      category: "RAW_SQL_INTERPOLATION",
      severity: "CRITICAL",
      title: "Dynamic SQL string concatenation vulnerable to SQL injection",
      file,
      line: lineNumber,
      snippet: rawLine.trim(),
      explanation:
        "Concatenating variables directly onto a SQL string lets attackers alter query structure via crafted input.",
      remediation:
        "Replace string concatenation with bind parameters (`@param`, `$1`, or ORM query builders).",
    });
    return true;
  }

  return false;
}

function detectMultiLineConcatSql(statementRawCode: string, fileKind: FileKind): boolean {
  if (!statementRawCode) return false;
  const hasPlusConcat =
    /["']\s*\+\s*(?!["'`])[A-Za-z_@$]/.test(statementRawCode) ||
    /[A-Za-z_@$)\]]\s*\+\s*["']/.test(statementRawCode) ||
    (fileKind === "sql" &&
      (/['"]\s*\|\|\s*(?!['"])[A-Za-z_@$]/.test(statementRawCode) ||
        /[A-Za-z_@$)\]]\s*\|\|\s*['"]/.test(statementRawCode)));
  if (!hasPlusConcat) return false;

  const stringChunks: string[] = [];
  const litRe = /"([^"\\]*(?:\\.[^"\\]*)*)"|'([^'\\]*(?:\\.[^'\\]*)*)'/g;
  let m: RegExpExecArray | null;
  while ((m = litRe.exec(statementRawCode)) !== null) {
    stringChunks.push(m[1] ?? m[2] ?? "");
  }
  if (stringChunks.length === 0) return false;
  return isLikelySqlText(stringChunks.join(" "));
}

function extractBalancedRhs(skeleton: string, startIdx: number): { rhs: string; endIdx: number } {
  let parenDepth = 0;
  let i = startIdx;
  while (i < skeleton.length) {
    const ch = skeleton[i];
    if (ch === "(" || ch === "[") {
      parenDepth++;
    } else if (ch === ")" || ch === "]") {
      if (parenDepth > 0) parenDepth--;
    } else if (parenDepth === 0 && (ch === "," || ch === ";" || ch === "}" || ch === "{")) {
      break;
    }
    i++;
  }
  return { rhs: skeleton.slice(startIdx, i).trim(), endIdx: i };
}

const TS_TYPE_OR_SCHEMA_RHS_RE =
  /^(?:readonly\s+)?(?:string|number|boolean|bigint|symbol|unknown|any|never|void|object|null|undefined|Date|RegExp|Buffer|Record|Array|ReadonlyArray|Promise|Partial|Required|Pick|Omit|Readonly|Extract|Exclude|ReturnType|Parameters|InstanceType)(?:\s*<|\s*\[\s*\]|\s*[|&=]|\s*$)|\|(?![|])|&(?![&])|\[\s*\]\s*$|^(?:z|zod)\.[A-Za-z_]/;

function isInsideParenNotObjectLiteral(prefix: string): boolean {
  const openers: string[] = [];
  for (let i = 0; i < prefix.length; i++) {
    const ch = prefix[i];
    if (ch === "(" || ch === "{") {
      openers.push(ch);
    } else if (ch === ")" && openers.length > 0) {
      if (openers[openers.length - 1] === "(") openers.pop();
    } else if (ch === "}" && openers.length > 0) {
      if (openers[openers.length - 1] === "{") openers.pop();
    }
  }
  return openers.length > 0 && openers[openers.length - 1] === "(";
}

function detectErpOverflowRisk(
  file: string,
  lineNumber: number,
  rawLine: string,
  skeleton: string,
  recentLines: Array<{ text: string; skeleton: string }>,
  inTypeBlock: boolean,
  emit: (finding: Omit<PrFinding, "id">) => void
): void {
  if (inTypeBlock) {
    return;
  }

  const lhsAssignRe =
    /(?:(?:\.|->|\?\.)\s*([A-Za-z_]\w*)|\[\s*["']([A-Za-z_]\w*)["']\s*\]|(?:^|[{,\s])\s*([A-Za-z_]\w*))\s*(?<![!<>=?])([:=])(?!=|>)\s*/g;

  let match: RegExpExecArray | null;
  while ((match = lhsAssignRe.exec(skeleton)) !== null) {
    const targetField = match[1] ?? match[2] ?? match[3];
    const op = match[4];
    const rhsStart = match.index + match[0].length;
    const { rhs, endIdx } = extractBalancedRhs(skeleton, rhsStart);
    lhsAssignRe.lastIndex = Math.max(lhsAssignRe.lastIndex, endIdx);

    if (!targetField || !rhs) continue;

    const prefix = skeleton.slice(0, match.index);
    if (match[3]) {
      if (
        /\b(?:var|const|let|string|int|long|decimal|double|bool|readonly|private|public|protected|internal)\s+$/.test(
          prefix
        )
      ) {
        continue;
      }
    }

    if (op === ":") {
      if (/\bcase\s+$/.test(prefix) || /\?[^?:{},;]*$/.test(prefix)) {
        continue;
      }
      if (TS_TYPE_OR_SCHEMA_RHS_RE.test(rhs)) {
        continue;
      }
      if (skeleton[endIdx] === ";" && !prefix.includes("{")) {
        continue;
      }
      if (match[3] && isInsideParenNotObjectLiteral(prefix)) {
        continue;
      }
    }

    const isProtheusField = ERP_PROTHEUS_FIELD_RE.test(targetField);
    const isErpCommonField = ERP_COMMON_FIELDS_RE.test(targetField);
    if (!isProtheusField && !isErpCommonField) continue;

    if (
      /^["'`]{2}$/.test(rhs) ||
      /^(?:null|undefined|true|false|\d+(?:\.\d+)?|string\.Empty)$/i.test(rhs) ||
      /^(?:this\.)?(?:id|Id|guid|Guid|index|count|total)\b(?:\.ToString\s*\([^)]*\))?$/.test(rhs) ||
      /\b(?:Guid\.NewGuid|DateTime(?:Offset)?\.(?:Utc)?Now|nameof)\b/.test(rhs)
    ) {
      continue;
    }

    const hasUntrustedSource = ERP_UNTRUSTED_SOURCE_RE.test(rhs);
    const isStrictErpName = isProtheusField || ERP_STRICT_PORTUGUESE_FIELDS_RE.test(targetField);
    const hasNonLiteralExternalInput =
      hasUntrustedSource ||
      (isProtheusField && !/^["'`]/.test(rhs)) ||
      (isStrictErpName && /[A-Za-z_]\w*\s*(?:\.|\[|\()/.test(rhs) && !/\.(?:ToString|Trim)\s*\(\s*\)$/.test(rhs));
    if (!hasNonLiteralExternalInput) continue;

    if (ERP_GUARD_RE.test(rhs)) continue;

    const rhsIdentMatch = /^[A-Za-z_]\w*$/.exec(rhs);
    const hasPrecedingLengthGuard = recentLines.some((r) => {
      if (/(?:\bif\s*\([^)]*(?:\.Length|\.length)\s*[><=]|\[\s*(?:MaxLength|StringLength)\s*\()/.test(r.skeleton)) {
        return true;
      }
      if (rhsIdentMatch) {
        const varGuardRe = new RegExp(`\\b${rhsIdentMatch[0]}\\s*=`);
        if (varGuardRe.test(r.skeleton) && ERP_GUARD_RE.test(r.skeleton)) {
          return true;
        }
      }
      return false;
    });
    if (hasPrecedingLengthGuard) continue;

    emit({
      category: "ERP_STRING_OVERFLOW_RISK",
      severity: "HIGH",
      title: `Unbounded string assigned to ERP/integration field '${targetField}'`,
      file,
      line: lineNumber,
      snippet: rawLine.trim(),
      explanation: `Direct assignment to fixed-length ERP/integration field '${targetField}' without truncation or length sanitization risks database truncation errors, ERP API rejections, or corrupted records.`,
      remediation:
        "Apply a strict length-safe helper (e.g. `.Truncate(maxLen)`, `.Substring(0, Math.Min(...))`, `.slice(0, maxLen)`, or `SanitizeErpString(...)`) matching the target column schema.",
    });
    return;
  }
}

function lexLine(
  raw: string,
  fileKind: FileKind,
  lineNumber: number,
  isAdded: boolean,
  state: LexerState,
  onMultiLineStringClose: (info: MultiLineStringState) => void
): LexedLine {
  let codeWithoutComments = "";
  let codeSkeleton = "";
  let i = 0;
  const len = raw.length;
  const hashCommentLang = fileKind === "config";
  const sqlCommentLang = fileKind === "sql";

  while (i < len) {
    if (state.inBlockComment) {
      const endIdx = raw.indexOf("*/", i);
      if (endIdx === -1) {
        i = len;
      } else {
        state.inBlockComment = false;
        i = endIdx + 2;
      }
      continue;
    }

    if (state.multiLineString) {
      const mls = state.multiLineString;
      if (isAdded) {
        mls.hasAddedLine = true;
        if (mls.firstAddedLine === null) {
          mls.firstAddedLine = lineNumber;
        }
      }

      const lineChunkStart = mls.buffer.length;
      let closed = false;

      if (mls.kind === "template") {
        while (i < len) {
          const ch = raw[i];
          if (ch === "\\") {
            mls.buffer += raw.slice(i, i + 2);
            i += 2;
            continue;
          }
          if (ch === "`") {
            closed = true;
            i++;
            break;
          }
          mls.buffer += ch;
          i++;
        }
      } else if (mls.kind === "csharp_raw" || mls.kind === "csharp_raw_interp") {
        const reqQuotes = mls.rawQuoteCount ?? 3;
        while (i < len) {
          if (raw[i] === '"') {
            let run = 0;
            while (i < len && raw[i] === '"') {
              run++;
              i++;
            }
            if (run >= reqQuotes) {
              closed = true;
              break;
            }
            mls.buffer += '"'.repeat(run);
            continue;
          }
          mls.buffer += raw[i];
          i++;
        }
      } else {
        while (i < len) {
          const ch = raw[i];
          if (ch === '"') {
            if (i + 1 < len && raw[i + 1] === '"') {
              mls.buffer += '""';
              i += 2;
              continue;
            }
            closed = true;
            i++;
            break;
          }
          mls.buffer += ch;
          i++;
        }
      }

      const linePortion = mls.buffer.slice(lineChunkStart);
      if (linePortion.length > 0) {
        codeWithoutComments += linePortion;
      }
      if (isAdded && mls.firstAddedInterpLine === null) {
        const hasLineInterp =
          mls.kind === "template"
            ? /\$\{[^}]+\}/.test(linePortion)
            : (mls.kind === "csharp_verbatim_interp" || mls.kind === "csharp_raw_interp") &&
              hasRealCSharpInterpolation(linePortion, mls.rawDollarCount ?? 1);
        if (hasLineInterp) {
          mls.firstAddedInterpLine = lineNumber;
          mls.firstAddedInterpText = raw.trim();
        }
      }

      if (closed) {
        onMultiLineStringClose(mls);
        state.multiLineString = null;
        codeSkeleton += '""';
      } else {
        mls.buffer += "\n";
      }
      continue;
    }

    const ch = raw[i];
    const next = i + 1 < len ? raw[i + 1] : "";

    if (!sqlCommentLang && ch === "/" && next === "/") {
      break;
    }
    if (sqlCommentLang && ch === "-" && next === "-") {
      break;
    }
    if (hashCommentLang && ch === "#") {
      break;
    }
    if (ch === "/" && next === "*") {
      state.inBlockComment = true;
      i += 2;
      continue;
    }

    // C# 11+ raw string literals: `"""..."""` or `$"""..."""` / `$$"""..."""`
    if (fileKind === "csharp" || fileKind === "other") {
      let dScan = i;
      while (dScan < len && raw[dScan] === "$") dScan++;
      const dollarCount = dScan - i;
      if (
        dScan + 2 < len &&
        raw[dScan] === '"' &&
        raw[dScan + 1] === '"' &&
        raw[dScan + 2] === '"'
      ) {
        let qScan = dScan;
        while (qScan < len && raw[qScan] === '"') qScan++;
        const quoteCount = qScan - dScan;
        const startPrefix = raw.slice(i, qScan);
        i = qScan;
        let content = "";
        let closed = false;
        while (i < len) {
          if (raw[i] === '"') {
            let run = 0;
            while (i < len && raw[i] === '"') {
              run++;
              i++;
            }
            if (run >= quoteCount) {
              closed = true;
              break;
            }
            content += '"'.repeat(run);
            continue;
          }
          content += raw[i++];
        }
        if (closed) {
          codeWithoutComments += startPrefix + content + '"'.repeat(quoteCount);
          codeSkeleton += '""';
        } else {
          const isInterp = dollarCount > 0;
          state.multiLineString = {
            kind: isInterp ? "csharp_raw_interp" : "csharp_raw",
            startLine: lineNumber,
            firstAddedLine: isAdded ? lineNumber : null,
            firstAddedInterpLine:
              isAdded && isInterp && hasRealCSharpInterpolation(content, dollarCount)
                ? lineNumber
                : null,
            firstAddedInterpText:
              isAdded && isInterp && hasRealCSharpInterpolation(content, dollarCount)
                ? raw.trim()
                : null,
            hasAddedLine: isAdded,
            buffer: content + "\n",
            taggedSafe: false,
            rawQuoteCount: quoteCount,
            rawDollarCount: dollarCount,
          };
          codeWithoutComments += startPrefix + content;
        }
        continue;
      }
    }

    if (
      (fileKind === "csharp" || fileKind === "other") &&
      ((ch === "$" && next === "@" && raw[i + 2] === '"') ||
        (ch === "@" && next === "$" && raw[i + 2] === '"') ||
        (ch === "@" && next === '"'))
    ) {
      const isInterp = ch === "$" || next === "$";
      const prefixLen = isInterp ? 3 : 2;
      const startPrefix = raw.slice(i, i + prefixLen);
      i += prefixLen;
      let content = "";
      let closed = false;
      while (i < len) {
        if (raw[i] === '"') {
          if (i + 1 < len && raw[i + 1] === '"') {
            content += '""';
            i += 2;
            continue;
          }
          closed = true;
          i++;
          break;
        }
        content += raw[i];
        i++;
      }
      if (closed) {
        codeWithoutComments += startPrefix + content + '"';
        codeSkeleton += '""';
      } else {
        state.multiLineString = {
          kind: isInterp ? "csharp_verbatim_interp" : "csharp_verbatim",
          startLine: lineNumber,
          firstAddedLine: isAdded ? lineNumber : null,
          firstAddedInterpLine:
            isAdded && isInterp && hasRealCSharpInterpolation(content) ? lineNumber : null,
          firstAddedInterpText:
            isAdded && isInterp && hasRealCSharpInterpolation(content) ? raw.trim() : null,
          hasAddedLine: isAdded,
          buffer: content + "\n",
          taggedSafe: false,
        };
        codeWithoutComments += startPrefix + content;
      }
      continue;
    }

    if ((fileKind === "csharp" || fileKind === "other") && ch === "$" && next === '"') {
      i += 2;
      let content = "";
      let braceDepthInStr = 0;
      while (i < len) {
        const c = raw[i];
        if (c === "\\" && braceDepthInStr === 0) {
          content += raw.slice(i, i + 2);
          i += 2;
          continue;
        }
        if (c === '"' && braceDepthInStr > 0) {
          content += c;
          i++;
          while (i < len) {
            if (raw[i] === "\\") {
              content += raw.slice(i, i + 2);
              i += 2;
              continue;
            }
            content += raw[i];
            if (raw[i] === '"') {
              i++;
              break;
            }
            i++;
          }
          continue;
        }
        if (c === "{") {
          braceDepthInStr++;
          content += c;
          i++;
          continue;
        }
        if (c === "}") {
          if (braceDepthInStr > 0) braceDepthInStr--;
          content += c;
          i++;
          continue;
        }
        if (c === '"' && braceDepthInStr === 0) {
          i++;
          break;
        }
        content += c;
        i++;
      }
      codeWithoutComments += '$"' + content + '"';
      codeSkeleton += '""';
      continue;
    }

    if (ch === "`") {
      const taggedSafe = /(?:Prisma\.sql|\$queryRaw|\$executeRaw)\s*$/.test(codeWithoutComments);
      i++;
      let content = "";
      let closed = false;
      while (i < len) {
        const c = raw[i];
        if (c === "\\") {
          content += raw.slice(i, i + 2);
          i += 2;
          continue;
        }
        if (c === "`") {
          closed = true;
          i++;
          break;
        }
        content += c;
        i++;
      }
      if (closed) {
        codeWithoutComments += "`" + content + "`";
        codeSkeleton += '""';
      } else {
        state.multiLineString = {
          kind: "template",
          startLine: lineNumber,
          firstAddedLine: isAdded ? lineNumber : null,
          firstAddedInterpLine:
            isAdded && /\$\{[^}]+\}/.test(content) ? lineNumber : null,
          firstAddedInterpText:
            isAdded && /\$\{[^}]+\}/.test(content) ? raw.trim() : null,
          hasAddedLine: isAdded,
          buffer: content + "\n",
          taggedSafe,
        };
        codeWithoutComments += "`" + content;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++;
      let content = "";
      while (i < len) {
        const c = raw[i];
        if (c === "\\" && !sqlCommentLang) {
          content += raw.slice(i, i + 2);
          i += 2;
          continue;
        }
        if (c === quote) {
          if (sqlCommentLang && i + 1 < len && raw[i + 1] === quote) {
            content += quote + quote;
            i += 2;
            continue;
          }
          i++;
          break;
        }
        content += c;
        i++;
      }
      codeWithoutComments += quote + content + quote;
      codeSkeleton += quote + quote;
      continue;
    }

    codeWithoutComments += ch;
    codeSkeleton += ch;
    i++;
  }

  return {
    raw,
    codeWithoutComments,
    codeSkeleton,
  };
}

function isInterpolatedSql(
  content: string,
  kind: "template" | "csharp_verbatim" | "csharp_verbatim_interp" | "csharp_raw" | "csharp_raw_interp",
  taggedSafe: boolean
): boolean {
  if (kind === "csharp_verbatim" || kind === "csharp_raw" || taggedSafe) {
    return false;
  }
  const hasInterpolation =
    kind === "template" ? /\$\{[^}]+\}/.test(content) : hasRealCSharpInterpolation(content);
  return hasInterpolation && isLikelySqlText(content);
}

function hasRealCSharpInterpolation(strContent: string, dollarCount = 1): boolean {
  if (dollarCount >= 2) {
    const open = "{".repeat(dollarCount);
    const close = "}".repeat(dollarCount);
    return strContent.includes(open) && strContent.includes(close);
  }
  const unescaped = strContent.replace(/\{\{/g, "").replace(/\}\}/g, "");
  return /\{[^}]+\}/.test(unescaped);
}

function extractCSharpInterpolatedStrings(
  code: string
): Array<{ body: string; dollarCount: number }> {
  const results: Array<{ body: string; dollarCount: number }> = [];
  let i = 0;
  while (i < code.length) {
    const ch = code[i];
    const next = code[i + 1];

    // C# 11+ raw interpolated string: `$"""..."""`, `$$"""..."""`
    if (ch === "$") {
      let dScan = i;
      while (dScan < code.length && code[dScan] === "$") dScan++;
      const dollarCount = dScan - i;
      if (
        dScan + 2 < code.length &&
        code[dScan] === '"' &&
        code[dScan + 1] === '"' &&
        code[dScan + 2] === '"'
      ) {
        let qScan = dScan;
        while (qScan < code.length && code[qScan] === '"') qScan++;
        const quoteCount = qScan - dScan;
        i = qScan;
        let buf = "";
        while (i < code.length) {
          if (code[i] === '"') {
            let run = 0;
            while (i < code.length && code[i] === '"') {
              run++;
              i++;
            }
            if (run >= quoteCount) {
              break;
            }
            buf += '"'.repeat(run);
            continue;
          }
          buf += code[i++];
        }
        results.push({ body: buf, dollarCount });
        continue;
      }
    }

    if (
      (ch === "$" && next === "@" && code[i + 2] === '"') ||
      (ch === "@" && next === "$" && code[i + 2] === '"')
    ) {
      i += 3;
      let buf = "";
      while (i < code.length) {
        if (code[i] === '"') {
          if (code[i + 1] === '"') {
            buf += '""';
            i += 2;
            continue;
          }
          i++;
          break;
        }
        buf += code[i++];
      }
      results.push({ body: buf, dollarCount: 1 });
      continue;
    }
    if (ch === "$" && next === '"') {
      i += 2;
      let buf = "";
      let brace = 0;
      while (i < code.length) {
        const c = code[i];
        if (c === "\\" && brace === 0) {
          buf += code.slice(i, i + 2);
          i += 2;
          continue;
        }
        if (c === '"' && brace > 0) {
          buf += c;
          i++;
          while (i < code.length) {
            if (code[i] === "\\") {
              buf += code.slice(i, i + 2);
              i += 2;
              continue;
            }
            buf += code[i];
            if (code[i] === '"') {
              i++;
              break;
            }
            i++;
          }
          continue;
        }
        if (c === "{") brace++;
        else if (c === "}" && brace > 0) brace--;
        else if (c === '"' && brace === 0) {
          i++;
          break;
        }
        buf += c;
        i++;
      }
      results.push({ body: buf, dollarCount: 1 });
      continue;
    }
    i++;
  }
  return results;
}

function extractBacktickTemplatesOnLine(
  code: string
): Array<{ body: string; taggedSafe: boolean }> {
  const results: Array<{ body: string; taggedSafe: boolean }> = [];
  let i = 0;
  while (i < code.length) {
    if (code[i] === "`") {
      const prefix = code.slice(0, i);
      const taggedSafe = /(?:Prisma\.sql|\$queryRaw|\$executeRaw)\s*$/.test(prefix);
      i++;
      let buf = "";
      let closed = false;
      while (i < code.length) {
        if (code[i] === "\\") {
          buf += code.slice(i, i + 2);
          i += 2;
          continue;
        }
        if (code[i] === "`") {
          closed = true;
          i++;
          break;
        }
        buf += code[i++];
      }
      if (closed) {
        results.push({ body: buf, taggedSafe });
      }
      continue;
    }
    i++;
  }
  return results;
}

function advanceParens(
  text: string,
  initialDepth: number
): { parenDepth: number; remainder: string } {
  let depth = initialDepth;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "(") depth++;
    else if (text[i] === ")") {
      depth--;
      if (depth <= 0) {
        return { parenDepth: 0, remainder: text.slice(i + 1) };
      }
    }
  }
  return { parenDepth: depth, remainder: "" };
}

function hasCancellationSupport(argText: string, commandDefVars: Set<string>): boolean {
  if (/\b(?:CommandDefinition|CancellationToken|cancellationToken)\b/.test(argText)) {
    return true;
  }
  if (/[,\(]\s*(?:ct|token|cancelToken|stoppingToken|cancellation)\s*(?:[,)\s]|$)/i.test(argText)) {
    return true;
  }
  const singleVarMatch = /^\(\s*([A-Za-z_]\w*)\s*\)/.exec(argText.trim());
  if (singleVarMatch && commandDefVars.has(singleVarMatch[1])) {
    return true;
  }
  return false;
}

function findLineText(lines: ParsedLine[], lineNumber: number): string {
  const match = lines.find((l) => l.lineNumber === lineNumber);
  return match ? match.text.trim() : "";
}

function buildLayerSummaries(parsedFiles: ParsedFileDiff[]): LayerSummary[] {
  const layerMap = new Map<string, LayerSummary>();

  for (const fileDiff of parsedFiles) {
    const layerName = classifyLayer(fileDiff.file);
    let summary = layerMap.get(layerName);
    if (!summary) {
      summary = {
        layer: layerName,
        files: [],
        addedLines: 0,
        removedLines: 0,
      };
      layerMap.set(layerName, summary);
    }
    summary.files.push(fileDiff.file);
    summary.addedLines += fileDiff.addedLines;
    summary.removedLines += fileDiff.removedLines;
  }

  const ordered: LayerSummary[] = [];
  for (const layerName of LAYER_ORDER) {
    const entry = layerMap.get(layerName);
    if (entry) {
      ordered.push(entry);
    }
  }
  return ordered;
}

function generatePrMarkdown(data: {
  score: number;
  status: "READY" | "NEEDS_WORK" | "BLOCKED";
  summary: PrGatekeeperResult["summary"];
  layers: LayerSummary[];
  findings: PrFinding[];
}): string {
  const lines: string[] = [];

  lines.push("# Pre-PR Audit & Executive Summary");
  lines.push("");
  lines.push(
    `**Gate Status:** \`${data.status}\` | **Quality Score:** \`${data.score}/100\` | **Files Changed:** ${data.summary.filesChanged} (\`+${data.summary.addedLines}\` / \`-${data.summary.removedLines}\`)`
  );
  lines.push("");
  lines.push(
    `- **CRITICAL:** ${data.summary.criticalCount} | **HIGH:** ${data.summary.highCount} | **MEDIUM:** ${data.summary.mediumCount}`
  );
  lines.push("");

  lines.push("## Summary by Architectural Layer");
  lines.push("");
  if (data.layers.length === 0) {
    lines.push("_No modified files detected in diff._");
  } else {
    lines.push("| Layer | Files | +Added | -Removed | Impacted Paths |");
    lines.push("| --- | ---: | ---: | ---: | --- |");
    for (const layer of data.layers) {
      const previewFiles = layer.files.slice(0, 4).map((f) => `\`${f}\``).join(", ");
      const extraCount = layer.files.length > 4 ? ` (+${layer.files.length - 4} more)` : "";
      lines.push(
        `| ${layer.layer} | ${layer.files.length} | +${layer.addedLines} | -${layer.removedLines} | ${previewFiles}${extraCount} |`
      );
    }
  }
  lines.push("");

  lines.push("## Risk Findings");
  lines.push("");
  if (data.findings.length === 0) {
    lines.push("No high-risk defect patterns detected in the reviewed diff.");
  } else {
    for (const f of data.findings) {
      lines.push(`### [${f.id}] ${f.severity} — ${f.category}: ${f.title}`);
      lines.push(`- **Location:** \`${f.file}:${f.line}\``);
      lines.push(`- **Snippet:** \`${f.snippet.replace(/`/g, "\\`")}\``);
      lines.push(`- **Risk:** ${f.explanation}`);
      lines.push(`- **Remediation:** ${f.remediation}`);
      lines.push("");
    }
  }

  const hasDataChanges =
    data.layers.some((l) => l.layer === "Data/Repositories/SQL") ||
    data.findings.some(
      (f) =>
        f.category === "RAW_SQL_INTERPOLATION" ||
        f.category === "N_PLUS_ONE_IN_LOOP" ||
        f.category === "UNBOUNDED_SELECT_OR_MISSING_DISPOSE"
    );
  const hasApiChanges = data.layers.some((l) => l.layer === "API/Controllers");
  const hasSecretFinding = data.findings.some((f) => f.category === "HARDCODED_SECRETS");
  const hasErpFinding = data.findings.some((f) => f.category === "ERP_STRING_OVERFLOW_RISK");

  lines.push("## Deploy & Database Checklist");
  lines.push("");
  if (data.status === "BLOCKED") {
    lines.push(
      "- [ ] **Blocker Gate:** Resolve all `CRITICAL` findings and raise quality score >= 60 before merging."
    );
  }
  if (hasSecretFinding) {
    lines.push(
      "- [ ] **Credential Rotation:** Revoke any exposed secrets/keys immediately, rewrite history if needed, and move credentials to Vault/environment variables."
    );
  }
  if (hasDataChanges) {
    lines.push(
      "- [ ] **Database & Query Safety:** Verify parameterized queries, covering indexes (`EXPLAIN ANALYZE` / Execution Plan), and backward-compatible schema migrations."
    );
    lines.push(
      "- [ ] **Connection & Timeout Guard:** Confirm `using`/`await using` disposal and `CancellationToken`/`CommandDefinition` propagation on DB commands."
    );
  }
  if (hasErpFinding) {
    lines.push(
      "- [ ] **ERP Field Limits:** Validate string truncation/sanitization against target ERP column lengths (e.g., Protheus SX3 / SAP field limits)."
    );
  }
  if (hasApiChanges) {
    lines.push(
      "- [ ] **API Contract & Auth:** Verify DTO backward compatibility, authentication/authorization policies, and HTTP smoke tests."
    );
  }
  lines.push(
    "- [ ] **Build & Automated Tests:** Confirm clean build (`tsc --noEmit` / `dotnet build`) and passing unit/integration test suite."
  );
  lines.push("");

  lines.push("## Rollback Plan");
  lines.push("");
  lines.push(
    "1. **Application Revert:** Revert the merge commit (`git revert -m 1 <merge_sha>`) and redeploy the previous known-good release artifact/image."
  );
  if (hasDataChanges) {
    lines.push(
      "2. **Database Rollback:** Execute the verified down-migration (or restore pre-deploy snapshot if non-additive DDL was applied) before routing traffic back."
    );
  } else {
    lines.push(
      "2. **Configuration Rollback:** Restore previous environment variables/feature flags if runtime behavior changed."
    );
  }
  if (hasSecretFinding) {
    lines.push(
      "3. **Secret Containment:** Keep rotated credentials invalidated on all environments post-rollback."
    );
  }
  lines.push(
    `${hasSecretFinding ? "4" : "3"}. **Post-Rollback Verification:** Monitor p95 latency, HTTP 5xx rates, and DB connection pool utilization for 15 minutes after rollback.`
  );

  return lines.join("\n");
}
