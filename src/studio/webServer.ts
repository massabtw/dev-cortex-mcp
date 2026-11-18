import * as fs from "node:fs";
import http from "node:http";
import * as path from "node:path";
import { auditPrDiff, type PrGatekeeperInput } from "../core/prGatekeeper.js";
import {
  forgePolyglotArtifacts,
  type PolyglotForgeInput,
} from "../core/polyglotForge.js";
import {
  analyzeSqlQuery,
  type SqlSurgeonInput,
} from "../core/sqlSurgeon.js";
import {
  compareContracts,
  type ContractGuardInput,
} from "../core/contractGuard.js";
import {
  performErrorAutopsy,
  type ErrorAutopsyInput,
} from "../core/errorAutopsy.js";

export interface WebStudioOptions {
  port?: number;
  host?: string;
}

export interface WebStudioHandle {
  server: http.Server;
  url: string;
  port: number;
  close: () => Promise<void>;
}

const DEFAULT_PORT = 4321;
const DEFAULT_HOST = "127.0.0.1";
const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2MB
const MAX_EXCESS_DRAIN_BYTES = 4 * 1024 * 1024; // Bounded drain cap after 413
const EXCESS_DRAIN_TIMEOUT_MS = 500;
const BODY_READ_TIMEOUT_MS = 15_000;
const STUDIO_CSP =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

class HttpError extends Error {
  public readonly statusCode: number;

  constructor(statusCode: number, message: string) {
    super(message);
    this.name = "HttpError";
    this.statusCode = statusCode;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireNonEmptyString(
  obj: Record<string, unknown>,
  field: string
): string {
  const value = obj[field];
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new HttpError(400, `Field '${field}' must be a non-empty string.`);
  }
  return value;
}

function optionalString(
  obj: Record<string, unknown>,
  field: string
): string | undefined {
  const value = obj[field];
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== "string") {
    throw new HttpError(400, `Field '${field}' must be a string.`);
  }
  return value;
}

function optionalBoolean(
  obj: Record<string, unknown>,
  field: string
): boolean | undefined {
  const value = obj[field];
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== "boolean") {
    throw new HttpError(400, `Field '${field}' must be a boolean.`);
  }
  return value;
}

function optionalPositiveInt(
  obj: Record<string, unknown>,
  field: string,
  min: number,
  max: number
): number | undefined {
  const value = obj[field];
  if (value === undefined || value === null) {
    return undefined;
  }
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    !Number.isInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new HttpError(
      400,
      `Field '${field}' must be an integer between ${min} and ${max}.`
    );
  }
  return value;
}

function optionalEnum<T extends string>(
  obj: Record<string, unknown>,
  field: string,
  allowed: readonly T[]
): T | undefined {
  const value = obj[field];
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== "string" || !allowed.includes(value as T)) {
    throw new HttpError(
      400,
      `Field '${field}' must be one of: ${allowed.join(", ")}.`
    );
  }
  return value as T;
}

function isUserInputError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  return /^(?:Invalid JSON|Unable to detect input format|Could not find a valid CREATE TABLE|Unbalanced parentheses|Failed to parse JSON|JSON .*inputSource must|PolyglotForgeInput|inputSource cannot be empty|Target directory|baseBranch|Invalid base branch|diffText must|Failed to diff|Failed to read staged git diff|Failed to execute git diff)/i.test(
    err.message
  );
}

function isLocalHostname(hostname: string, boundHost: string): boolean {
  const lower = hostname.toLowerCase();
  if (
    lower === "127.0.0.1" ||
    lower === "localhost" ||
    lower === "::1" ||
    lower === "[::1]"
  ) {
    return true;
  }
  const boundLower = boundHost.toLowerCase();
  if (boundLower !== "0.0.0.0" && boundLower !== "::") {
    return lower === boundLower || lower === `[${boundLower}]`;
  }
  return false;
}

function validateHostHeader(
  hostHeader: string | undefined,
  boundHost: string,
  boundPort: number
): boolean {
  if (typeof hostHeader !== "string" || hostHeader.trim().length === 0) {
    return false;
  }
  const match = /^(\[[^\]]+\]|[^:\s]+)(?::(\d+))?$/.exec(hostHeader.trim());
  if (!match) {
    return false;
  }
  const hostname = match[1];
  const portPart = match[2];
  if (!isLocalHostname(hostname, boundHost)) {
    return false;
  }
  if (portPart !== undefined && Number(portPart) !== boundPort) {
    return false;
  }
  return true;
}

function resolveAllowedOrigin(
  req: http.IncomingMessage,
  boundHost: string,
  boundPort: number
): { ok: true; allowedOrigin?: string } | { ok: false } {
  const secFetchSite = req.headers["sec-fetch-site"];
  if (typeof secFetchSite === "string" && secFetchSite.trim().toLowerCase() === "cross-site") {
    return { ok: false };
  }

  const originHeader = req.headers.origin;
  if (originHeader === undefined) {
    return { ok: true, allowedOrigin: undefined };
  }
  if (typeof originHeader !== "string" || originHeader.trim().length === 0) {
    return { ok: false };
  }

  try {
    const parsedOrigin = new URL(originHeader);
    if (parsedOrigin.protocol !== "http:") {
      return { ok: false };
    }
    if (
      parsedOrigin.username !== "" ||
      parsedOrigin.password !== "" ||
      parsedOrigin.pathname !== "/" ||
      parsedOrigin.search !== "" ||
      parsedOrigin.hash !== ""
    ) {
      return { ok: false };
    }
    if (!isLocalHostname(parsedOrigin.hostname, boundHost)) {
      return { ok: false };
    }
    const originPort = parsedOrigin.port ? Number(parsedOrigin.port) : 80;
    if (originPort !== boundPort) {
      return { ok: false };
    }
    return { ok: true, allowedOrigin: parsedOrigin.origin };
  } catch {
    return { ok: false };
  }
}

function setCommonHeaders(
  res: http.ServerResponse,
  allowedOrigin?: string
): void {
  res.setHeader("Vary", "Origin");
  if (allowedOrigin) {
    res.setHeader("Access-Control-Allow-Origin", allowedOrigin);
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Accept");
  }
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
}

function setHtmlHeaders(
  res: http.ServerResponse,
  allowedOrigin?: string
): void {
  setCommonHeaders(res, allowedOrigin);
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Content-Security-Policy", STUDIO_CSP);
}

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  payload: unknown,
  allowedOrigin?: string,
  closeConnection = false
): void {
  if (res.writableEnded) return;
  const body = JSON.stringify(payload);
  setCommonHeaders(res, allowedOrigin);
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  if (closeConnection) {
    res.setHeader("Connection", "close");
  }
  res.end(body);
}

function sendHtml(
  res: http.ServerResponse,
  html: string,
  allowedOrigin?: string
): void {
  if (res.writableEnded) return;
  setHtmlHeaders(res, allowedOrigin);
  res.statusCode = 200;
  res.end(html);
}

function drainExcessRequestBody(
  req: http.IncomingMessage,
  res: http.ServerResponse
): void {
  let excessBytes = 0;
  let finished = false;

  const stopDraining = (): void => {
    if (finished) return;
    finished = true;
    clearTimeout(drainTimer);
    req.off("data", onExcessData);
    req.off("end", stopDraining);
    req.off("close", stopDraining);
    req.off("error", stopDraining);

    const closeSocket = (): void => {
      if (!req.destroyed) {
        req.destroy();
      }
    };
    if (res.writableFinished) {
      closeSocket();
    } else {
      res.once("finish", closeSocket);
    }
  };

  const onExcessData = (chunk: Buffer | string): void => {
    excessBytes += typeof chunk === "string" ? Buffer.byteLength(chunk, "utf8") : chunk.length;
    if (excessBytes > MAX_EXCESS_DRAIN_BYTES) {
      stopDraining();
    }
  };

  const drainTimer = setTimeout(stopDraining, EXCESS_DRAIN_TIMEOUT_MS);
  drainTimer.unref();

  req.on("data", onExcessData);
  req.once("end", stopDraining);
  req.once("close", stopDraining);
  req.once("error", stopDraining);
  req.resume();
}

function readJsonBody(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  maxBytes = MAX_BODY_BYTES
): Promise<Record<string, unknown>> {
  const contentLengthHeader = req.headers["content-length"];
  if (typeof contentLengthHeader === "string") {
    const declaredLength = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      drainExcessRequestBody(req, res);
      return Promise.reject(
        new HttpError(413, "Request payload exceeds 2MB limit.")
      );
    }
  }

  return new Promise<Record<string, unknown>>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = (): void => {
      clearTimeout(timeoutId);
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
      req.off("aborted", onAborted);
    };

    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const timeoutId = setTimeout(() => {
      req.destroy();
      fail(new HttpError(408, "Request body read timed out."));
    }, BODY_READ_TIMEOUT_MS);

    const onData = (chunk: Buffer | string): void => {
      if (settled) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        chunks.length = 0;
        settled = true;
        cleanup();
        drainExcessRequestBody(req, res);
        reject(new HttpError(413, "Request payload exceeds 2MB limit."));
        return;
      }
      chunks.push(buf);
    };

    const onEnd = (): void => {
      if (settled) return;
      settled = true;
      cleanup();
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (raw.length === 0) {
        reject(new HttpError(400, "Request body must be a valid JSON object."));
        return;
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(raw);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        reject(new HttpError(400, `Invalid JSON body: ${msg}`));
        return;
      }
      if (!isPlainObject(parsed)) {
        reject(new HttpError(400, "Request body must be a JSON object."));
        return;
      }
      resolve(parsed);
    };

    const onError = (err: Error): void => {
      fail(new HttpError(400, `Failed to read request body: ${err.message}`));
    };

    const onAborted = (): void => {
      fail(new HttpError(400, "Request was aborted by the client."));
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
  });
}

async function handleApiRoute(
  method: string,
  pathname: string,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  allowedOrigin?: string
): Promise<void> {
  if (pathname === "/api/health") {
    if (method !== "GET") {
      sendJson(res, 405, { error: "Method not allowed. Use GET." }, allowedOrigin);
      return;
    }
    sendJson(res, 200, { ok: true, service: "dev-cortex-studio" }, allowedOrigin);
    return;
  }

  const postRoutes = new Set([
    "/api/pr-audit",
    "/api/forge",
    "/api/sql-surgeon",
    "/api/contract-guard",
    "/api/autopsy",
  ]);

  if (!postRoutes.has(pathname)) {
    sendJson(res, 404, { error: `Unknown endpoint: ${pathname}` }, allowedOrigin);
    return;
  }

  if (method !== "POST") {
    sendJson(res, 405, { error: "Method not allowed. Use POST." }, allowedOrigin);
    return;
  }

  const rawContentType = req.headers["content-type"];
  const mediaType =
    typeof rawContentType === "string"
      ? rawContentType.split(";")[0].trim().toLowerCase()
      : "";
  if (mediaType !== "application/json") {
    sendJson(
      res,
      415,
      { error: "Unsupported Media Type. Expected Content-Type: application/json." },
      allowedOrigin
    );
    return;
  }

  let body: Record<string, unknown>;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    if (err instanceof HttpError) {
      sendJson(res, err.statusCode, { error: err.message }, allowedOrigin);
      return;
    }
    sendJson(res, 400, { error: "Invalid request payload." }, allowedOrigin);
    return;
  }

  try {
    switch (pathname) {
      case "/api/pr-audit": {
        const rawDiff = optionalString(body, "diffText");
        if (rawDiff !== undefined && rawDiff.trim().length === 0) {
          throw new HttpError(400, "Field 'diffText' must be a non-empty string when provided.");
        }
        const diffText = rawDiff && rawDiff.trim().length > 0 ? rawDiff : undefined;
        const rawTargetDir = optionalString(body, "targetDir");
        const targetDir = rawTargetDir && rawTargetDir.trim().length > 0 ? rawTargetDir.trim() : undefined;
        if (!diffText && !targetDir) {
          throw new HttpError(400, "Provide either 'diffText' or 'targetDir'.");
        }

        const rawBaseBranch = optionalString(body, "baseBranch");
        let baseBranch: string | undefined;
        if (rawBaseBranch !== undefined) {
          const trimmedBase = rawBaseBranch.trim();
          if (trimmedBase.length === 0) {
            throw new HttpError(400, "Field 'baseBranch' must not be empty when provided.");
          }
          if (trimmedBase.startsWith("-")) {
            throw new HttpError(400, "Field 'baseBranch' must not start with '-'.");
          }
          baseBranch = trimmedBase;
        }

        let resolvedDir: string | undefined;
        if (!diffText && targetDir) {
          resolvedDir = path.resolve(targetDir);
          if (!fs.existsSync(resolvedDir) || !fs.statSync(resolvedDir).isDirectory()) {
            throw new HttpError(400, "Field 'targetDir' must point to an existing directory.");
          }
        } else if (targetDir) {
          resolvedDir = path.resolve(targetDir);
        }

        const input: PrGatekeeperInput = {
          targetDir: resolvedDir,
          diffText,
          stagedOnly: optionalBoolean(body, "stagedOnly"),
          baseBranch,
        };
        const result = auditPrDiff(input);
        sendJson(res, 200, result, allowedOrigin);
        return;
      }

      case "/api/forge": {
        const inputSource = requireNonEmptyString(body, "inputSource");
        const dialect = optionalEnum(body, "dialect", [
          "postgres",
          "sqlserver",
          "both",
        ] as const);
        const maxStringLengthDefault = optionalPositiveInt(
          body,
          "maxStringLengthDefault",
          1,
          65535
        );
        const input: PolyglotForgeInput = {
          inputSource,
          entityName: optionalString(body, "entityName")?.trim() || undefined,
          maxStringLengthDefault,
          namespace: optionalString(body, "namespace")?.trim() || undefined,
          dialect,
        };
        const result = forgePolyglotArtifacts(input);
        sendJson(res, 200, result, allowedOrigin);
        return;
      }

      case "/api/sql-surgeon": {
        const query = requireNonEmptyString(body, "query");
        const dialect = optionalEnum(body, "dialect", [
          "postgres",
          "sqlserver",
          "auto",
        ] as const);
        const input: SqlSurgeonInput = { query, dialect };
        const result = analyzeSqlQuery(input);
        sendJson(res, 200, result, allowedOrigin);
        return;
      }

      case "/api/contract-guard": {
        const backendSource = requireNonEmptyString(body, "backendSource");
        const frontendSource = requireNonEmptyString(body, "frontendSource");
        const formats = ["auto", "csharp", "typescript", "json"] as const;
        const backendFormat = optionalEnum(body, "backendFormat", formats);
        const frontendFormat = optionalEnum(body, "frontendFormat", formats);
        const input: ContractGuardInput = {
          backendSource,
          frontendSource,
          backendFormat,
          frontendFormat,
        };
        const result = compareContracts(input);
        sendJson(res, 200, result, allowedOrigin);
        return;
      }

      case "/api/autopsy": {
        const stackTrace = requireNonEmptyString(body, "stackTrace");
        const rawProjectRoot = optionalString(body, "projectRoot");
        let resolvedRoot: string | undefined;
        if (rawProjectRoot !== undefined && rawProjectRoot.trim().length > 0) {
          resolvedRoot = path.resolve(rawProjectRoot.trim());
          if (!fs.existsSync(resolvedRoot) || !fs.statSync(resolvedRoot).isDirectory()) {
            throw new HttpError(400, "Field 'projectRoot' must point to an existing directory.");
          }
          const realRoot = fs.realpathSync(resolvedRoot);
          if (path.parse(realRoot).root === realRoot) {
            throw new HttpError(400, "Field 'projectRoot' cannot be a filesystem root directory.");
          }
          resolvedRoot = realRoot;
        }
        const contextRadius = optionalPositiveInt(body, "contextRadius", 0, 50);
        const input: ErrorAutopsyInput = {
          stackTrace,
          projectRoot: resolvedRoot,
          contextRadius,
          allowArbitraryFileReads: false,
        };
        const result = performErrorAutopsy(input);
        sendJson(res, 200, result, allowedOrigin);
        return;
      }
    }
  } catch (err) {
    if (err instanceof HttpError) {
      sendJson(res, err.statusCode, { error: err.message }, allowedOrigin);
      return;
    }
    if (isUserInputError(err)) {
      const message = err instanceof Error ? err.message : String(err);
      sendJson(res, 400, { error: message }, allowedOrigin);
      return;
    }
    const detail = err instanceof Error ? (err.stack ?? err.message) : String(err);
    process.stderr.write(`[dev-cortex-studio] Internal error on ${pathname}: ${detail}\n`);
    sendJson(res, 500, { error: "Internal server error." }, allowedOrigin);
  }
}

async function handleRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  cachedHtml: string,
  boundHost: string,
  boundPort: number
): Promise<void> {
  const rawUrl = req.url ?? "/";
  if (rawUrl.startsWith("//")) {
    sendJson(res, 400, { error: "Malformed request URL." });
    return;
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawUrl, "http://127.0.0.1");
  } catch {
    sendJson(res, 400, { error: "Malformed request URL." });
    return;
  }

  if (!validateHostHeader(req.headers.host, boundHost, boundPort)) {
    sendJson(res, 403, { error: "Forbidden: invalid Host header." });
    return;
  }

  const originCheck = resolveAllowedOrigin(req, boundHost, boundPort);
  if (!originCheck.ok) {
    sendJson(res, 403, { error: "Forbidden: cross-origin request rejected." });
    return;
  }
  const allowedOrigin = originCheck.allowedOrigin;

  const method = (req.method ?? "GET").toUpperCase();
  const pathname = parsedUrl.pathname;

  if (method === "OPTIONS") {
    setCommonHeaders(res, allowedOrigin);
    res.statusCode = 204;
    res.end();
    return;
  }

  if (pathname === "/" || pathname === "/index.html") {
    if (method !== "GET" && method !== "HEAD") {
      sendJson(res, 405, { error: "Method not allowed. Use GET." }, allowedOrigin);
      return;
    }
    if (method === "HEAD") {
      setHtmlHeaders(res, allowedOrigin);
      res.statusCode = 200;
      res.end();
      return;
    }
    sendHtml(res, cachedHtml, allowedOrigin);
    return;
  }

  if (pathname.startsWith("/api/")) {
    await handleApiRoute(method, pathname, req, res, allowedOrigin);
    return;
  }

  sendJson(res, 404, { error: `Not found: ${pathname}` }, allowedOrigin);
}

function buildStudioHtml(): string {
  const styles = String.raw`
    :root {
      color-scheme: dark;
      --bg-obsidian: #050811;
      --bg-panel: #0b1120;
      --bg-card: #0f172a;
      --border-slate: #1e293b;
      --cyan-neon: #22d3ee;
      --emerald-neon: #34d399;
      --amber-neon: #fbbf24;
      --rose-neon: #fb7185;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      background-color: var(--bg-obsidian);
      background-image:
        radial-gradient(ellipse 80% 50% at 50% -15%, rgba(34, 211, 238, 0.12), transparent),
        radial-gradient(ellipse 60% 40% at 90% 10%, rgba(16, 185, 129, 0.08), transparent),
        linear-gradient(rgba(30, 41, 59, 0.25) 1px, transparent 1px),
        linear-gradient(90deg, rgba(30, 41, 59, 0.25) 1px, transparent 1px);
      background-size: 100% 100%, 100% 100%, 32px 32px, 32px 32px;
      color: #e2e8f0;
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    .font-mono-code {
      font-family: "JetBrains Mono", "Fira Code", "Cascadia Code", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    .cyber-panel {
      background: rgba(11, 17, 32, 0.88);
      border: 1px solid #1e293b;
      box-shadow: 0 20px 45px rgba(2, 6, 23, 0.65), inset 0 1px 0 rgba(148, 163, 184, 0.06);
      backdrop-filter: blur(12px);
    }
    .cyber-input {
      background: #060b16;
      border: 1px solid #1e293b;
      color: #e2e8f0;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }
    .cyber-input:focus {
      outline: none;
      border-color: #22d3ee;
      box-shadow: 0 0 0 3px rgba(34, 211, 238, 0.14);
    }
    .tab-btn {
      transition: all 0.18s ease;
      border: 1px solid transparent;
    }
    .tab-btn[aria-selected="true"] {
      background: linear-gradient(135deg, rgba(34, 211, 238, 0.16), rgba(16, 185, 129, 0.12));
      border-color: rgba(34, 211, 238, 0.45);
      color: #ecfeff;
      box-shadow: 0 0 20px rgba(34, 211, 238, 0.14);
    }
    .tab-btn[aria-selected="false"] {
      color: #94a3b8;
    }
    .tab-btn[aria-selected="false"]:hover {
      color: #e2e8f0;
      background: rgba(30, 41, 59, 0.55);
      border-color: rgba(51, 65, 85, 0.8);
    }
    .btn-primary {
      background: linear-gradient(135deg, #06b6d4, #10b981);
      color: #031117;
      font-weight: 700;
      transition: transform 0.12s ease, box-shadow 0.15s ease, filter 0.15s ease;
      box-shadow: 0 6px 20px rgba(6, 182, 212, 0.25);
    }
    .btn-primary:hover:not(:disabled) {
      filter: brightness(1.08);
      box-shadow: 0 8px 24px rgba(16, 185, 129, 0.3);
      transform: translateY(-1px);
    }
    .btn-primary:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }
    .btn-preset {
      background: rgba(245, 158, 11, 0.1);
      border: 1px solid rgba(245, 158, 11, 0.42);
      color: #fcd34d;
      transition: all 0.15s ease;
    }
    .btn-preset:hover {
      background: rgba(245, 158, 11, 0.2);
      border-color: #fbbf24;
      box-shadow: 0 0 16px rgba(251, 191, 36, 0.18);
    }
    .copy-btn {
      background: rgba(15, 23, 42, 0.9);
      border: 1px solid #334155;
      color: #cbd5e1;
      transition: all 0.15s ease;
    }
    .copy-btn:hover {
      border-color: #22d3ee;
      color: #22d3ee;
    }
    .copy-btn.copied {
      border-color: #10b981;
      background: rgba(16, 185, 129, 0.16);
      color: #6ee7b7;
    }
    pre.code-scroll::-webkit-scrollbar,
    textarea::-webkit-scrollbar {
      width: 8px;
      height: 8px;
    }
    pre.code-scroll::-webkit-scrollbar-track,
    textarea::-webkit-scrollbar-track {
      background: #060b16;
    }
    pre.code-scroll::-webkit-scrollbar-thumb,
    textarea::-webkit-scrollbar-thumb {
      background: #1e293b;
      border-radius: 9999px;
    }
    pre.code-scroll::-webkit-scrollbar-thumb:hover,
    textarea::-webkit-scrollbar-thumb:hover {
      background: #334155;
    }
    .hidden-panel { display: none; }
    .hidden { display: none !important; }
    /* Self-contained offline layout & utility classes (zero external CDN dependency) */
    .antialiased { -webkit-font-smoothing: antialiased; -moz-osx-font-smoothing: grayscale; }
    .sticky { position: sticky; }
    .relative { position: relative; }
    .absolute { position: absolute; }
    .top-0 { top: 0; }
    .inset-0 { inset: 0; }
    .z-30 { z-index: 30; }
    .block { display: block; }
    .inline { display: inline; }
    .flex { display: flex; }
    .inline-flex { display: inline-flex; }
    .grid { display: grid; }
    .flex-col { flex-direction: column; }
    .flex-wrap { flex-wrap: wrap; }
    .items-start { align-items: flex-start; }
    .items-center { align-items: center; }
    .items-end { align-items: flex-end; }
    .justify-center { justify-content: center; }
    .justify-between { justify-content: space-between; }
    .shrink-0 { flex-shrink: 0; }
    .min-w-0 { min-width: 0; }
    .self-start { align-self: flex-start; }
    .grid-cols-1 { grid-template-columns: repeat(1, minmax(0, 1fr)); }
    .gap-1\.5 { gap: 0.375rem; }
    .gap-2 { gap: 0.5rem; }
    .gap-2\.5 { gap: 0.625rem; }
    .gap-3 { gap: 0.75rem; }
    .gap-4 { gap: 1rem; }
    .space-y-1\.5 > * + * { margin-top: 0.375rem; }
    .space-y-2 > * + * { margin-top: 0.5rem; }
    .space-y-2\.5 > * + * { margin-top: 0.625rem; }
    .space-y-3 > * + * { margin-top: 0.75rem; }
    .space-y-4 > * + * { margin-top: 1rem; }
    .space-y-5 > * + * { margin-top: 1.25rem; }
    .space-y-6 > * + * { margin-top: 1.5rem; }
    .m-0 { margin: 0; }
    .mx-auto { margin-left: auto; margin-right: auto; }
    .mr-1 { margin-right: 0.25rem; }
    .mr-2 { margin-right: 0.5rem; }
    .mb-1 { margin-bottom: 0.25rem; }
    .mb-1\.5 { margin-bottom: 0.375rem; }
    .p-\[1px\] { padding: 1px; }
    .p-2\.5 { padding: 0.625rem; }
    .p-3 { padding: 0.75rem; }
    .p-3\.5 { padding: 0.875rem; }
    .p-4 { padding: 1rem; }
    .p-5 { padding: 1.25rem; }
    .p-6 { padding: 1.5rem; }
    .px-1\.5 { padding-left: 0.375rem; padding-right: 0.375rem; }
    .px-2 { padding-left: 0.5rem; padding-right: 0.5rem; }
    .px-2\.5 { padding-left: 0.625rem; padding-right: 0.625rem; }
    .px-3 { padding-left: 0.75rem; padding-right: 0.75rem; }
    .px-3\.5 { padding-left: 0.875rem; padding-right: 0.875rem; }
    .px-4 { padding-left: 1rem; padding-right: 1rem; }
    .py-0\.5 { padding-top: 0.125rem; padding-bottom: 0.125rem; }
    .py-1 { padding-top: 0.25rem; padding-bottom: 0.25rem; }
    .py-1\.5 { padding-top: 0.375rem; padding-bottom: 0.375rem; }
    .py-2 { padding-top: 0.5rem; padding-bottom: 0.5rem; }
    .py-2\.5 { padding-top: 0.625rem; padding-bottom: 0.625rem; }
    .py-3\.5 { padding-top: 0.875rem; padding-bottom: 0.875rem; }
    .py-6 { padding-top: 1.5rem; padding-bottom: 1.5rem; }
    .pb-2 { padding-bottom: 0.5rem; }
    .pb-3 { padding-bottom: 0.75rem; }
    .w-2 { width: 0.5rem; }
    .w-10 { width: 2.5rem; }
    .w-24 { width: 6rem; }
    .w-full { width: 100%; }
    .h-2 { height: 0.5rem; }
    .h-10 { height: 2.5rem; }
    .h-24 { height: 6rem; }
    .h-full { height: 100%; }
    .max-w-xs { max-width: 20rem; }
    .max-w-7xl { max-width: 80rem; }
    .max-h-96 { max-height: 24rem; }
    .rounded { border-radius: 0.25rem; }
    .rounded-md { border-radius: 0.375rem; }
    .rounded-lg { border-radius: 0.5rem; }
    .rounded-xl { border-radius: 0.75rem; }
    .rounded-2xl { border-radius: 1rem; }
    .rounded-\[11px\] { border-radius: 11px; }
    .rounded-full { border-radius: 9999px; }
    .border { border-width: 1px; border-style: solid; }
    .border-b { border-bottom-width: 1px; border-bottom-style: solid; }
    .border-t { border-top-width: 1px; border-top-style: solid; }
    .border-slate-700 { border-color: #334155; }
    .border-slate-800 { border-color: #1e293b; }
    .border-slate-800\/80 { border-color: rgba(30, 41, 59, 0.8); }
    .border-cyan-500\/30 { border-color: rgba(6, 182, 212, 0.3); }
    .border-cyan-500\/40 { border-color: rgba(6, 182, 212, 0.4); }
    .border-emerald-500\/25 { border-color: rgba(16, 185, 129, 0.25); }
    .border-emerald-500\/30 { border-color: rgba(16, 185, 129, 0.3); }
    .border-emerald-500\/40 { border-color: rgba(16, 185, 129, 0.4); }
    .border-amber-500\/25 { border-color: rgba(245, 158, 11, 0.25); }
    .border-amber-500\/30 { border-color: rgba(245, 158, 11, 0.3); }
    .border-amber-500\/40 { border-color: rgba(245, 158, 11, 0.4); }
    .border-amber-500\/50 { border-color: rgba(245, 158, 11, 0.5); }
    .border-rose-500\/25 { border-color: rgba(244, 63, 94, 0.25); }
    .border-rose-500\/30 { border-color: rgba(244, 63, 94, 0.3); }
    .border-rose-500\/40 { border-color: rgba(244, 63, 94, 0.4); }
    .border-rose-500\/50 { border-color: rgba(244, 63, 94, 0.5); }
    .bg-\[\#050811\]\/90 { background-color: rgba(5, 8, 17, 0.9); }
    .bg-\[\#060b16\] { background-color: #060b16; }
    .bg-\[\#070d1b\] { background-color: #070d1b; }
    .bg-slate-800 { background-color: #1e293b; }
    .bg-slate-900 { background-color: #0f172a; }
    .bg-slate-900\/90 { background-color: rgba(15, 23, 42, 0.9); }
    .bg-cyan-500\/10 { background-color: rgba(6, 182, 212, 0.1); }
    .bg-cyan-500\/15 { background-color: rgba(6, 182, 212, 0.15); }
    .bg-cyan-500\/20 { background-color: rgba(6, 182, 212, 0.2); }
    .bg-emerald-400 { background-color: #34d399; }
    .bg-emerald-500\/10 { background-color: rgba(16, 185, 129, 0.1); }
    .bg-emerald-500\/15 { background-color: rgba(16, 185, 129, 0.15); }
    .bg-emerald-500\/20 { background-color: rgba(16, 185, 129, 0.2); }
    .bg-amber-500\/10 { background-color: rgba(245, 158, 11, 0.1); }
    .bg-amber-500\/15 { background-color: rgba(245, 158, 11, 0.15); }
    .bg-amber-500\/20 { background-color: rgba(245, 158, 11, 0.2); }
    .bg-rose-400 { background-color: #fb7185; }
    .bg-rose-500\/10 { background-color: rgba(244, 63, 94, 0.1); }
    .bg-rose-500\/15 { background-color: rgba(244, 63, 94, 0.15); }
    .bg-rose-500\/20 { background-color: rgba(244, 63, 94, 0.2); }
    .bg-rose-950\/50 { background-color: rgba(76, 5, 25, 0.5); }
    .bg-gradient-to-br { background-image: linear-gradient(to bottom right, #22d3ee, #2dd4bf, #10b981); }
    .backdrop-blur-md { backdrop-filter: blur(12px); }
    .text-left { text-align: left; }
    .text-center { text-align: center; }
    .text-\[10px\] { font-size: 0.625rem; line-height: 0.875rem; }
    .text-\[11px\] { font-size: 0.6875rem; line-height: 1rem; }
    .text-xs { font-size: 0.75rem; line-height: 1rem; }
    .text-sm { font-size: 0.875rem; line-height: 1.25rem; }
    .text-base { font-size: 1rem; line-height: 1.5rem; }
    .text-lg { font-size: 1.125rem; line-height: 1.75rem; }
    .text-2xl { font-size: 1.5rem; line-height: 2rem; }
    .font-semibold { font-weight: 600; }
    .font-bold { font-weight: 700; }
    .font-extrabold { font-weight: 800; }
    .font-black { font-weight: 900; }
    .uppercase { text-transform: uppercase; }
    .leading-relaxed { line-height: 1.625; }
    .tracking-tight { letter-spacing: -0.025em; }
    .tracking-tighter { letter-spacing: -0.05em; }
    .tracking-wider { letter-spacing: 0.05em; }
    .tracking-widest { letter-spacing: 0.1em; }
    .text-white { color: #ffffff; }
    .text-slate-100 { color: #f1f5f9; }
    .text-slate-200 { color: #e2e8f0; }
    .text-slate-300 { color: #cbd5e1; }
    .text-slate-400 { color: #94a3b8; }
    .text-slate-500 { color: #64748b; }
    .text-cyan-300 { color: #67e8f9; }
    .text-cyan-400 { color: #22d3ee; }
    .text-emerald-300 { color: #6ee7b7; }
    .text-emerald-400 { color: #34d399; }
    .text-amber-200 { color: #fde68a; }
    .text-amber-300 { color: #fcd34d; }
    .text-amber-400 { color: #fbbf24; }
    .text-rose-200 { color: #fecdd3; }
    .text-rose-300 { color: #fda4af; }
    .text-rose-400 { color: #fb7185; }
    .overflow-hidden { overflow: hidden; }
    .overflow-x-auto { overflow-x: auto; }
    .truncate { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .whitespace-nowrap { white-space: nowrap; }
    .break-words { overflow-wrap: break-word; }
    .cursor-pointer { cursor: pointer; }
    .select-none { user-select: none; }
    .-rotate-90 { transform: rotate(-90deg); }
    @keyframes pulse { 50% { opacity: 0.5; } }
    .animate-pulse { animation: pulse 2s cubic-bezier(0.4, 0, 0.6, 1) infinite; }
    table { border-collapse: collapse; }
    button { cursor: pointer; }
    @media (min-width: 640px) {
      .sm\:inline { display: inline; }
      .sm\:flex-row { flex-direction: row; }
      .sm\:items-center { align-items: center; }
      .sm\:grid-cols-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .sm\:px-6 { padding-left: 1.5rem; padding-right: 1.5rem; }
      .sm\:p-5 { padding: 1.25rem; }
      .sm\:text-sm { font-size: 0.875rem; line-height: 1.25rem; }
      .sm\:text-xl { font-size: 1.25rem; line-height: 1.75rem; }
    }
    @media (min-width: 768px) {
      .md\:flex-row { flex-direction: row; }
      .md\:items-center { align-items: center; }
      .md\:justify-between { justify-content: space-between; }
      .md\:self-auto { align-self: auto; }
      .md\:grid-cols-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
      .md\:grid-cols-4 { grid-template-columns: repeat(4, minmax(0, 1fr)); }
      .md\:col-span-2 { grid-column: span 2 / span 2; }
    }
    @media (min-width: 1024px) {
      .lg\:grid-cols-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .lg\:grid-cols-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
      .lg\:grid-cols-4 { grid-template-columns: repeat(4, minmax(0, 1fr)); }
    }
    @media (min-width: 1280px) {
      .xl\:grid-cols-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
  `;

  const clientScript = String.raw`
(function () {
  "use strict";

  var artifactStore = new Map();
  var activeTab = "pr";

  var PRESETS = {
    pr: {
      targetDir: "",
      baseBranch: "",
      stagedOnly: false,
      diffText: [
        "diff --git a/src/Data/OrderRepository.cs b/src/Data/OrderRepository.cs",
        "index 1a2b3c4..5d6e7f8 100644",
        "--- a/src/Data/OrderRepository.cs",
        "+++ b/src/Data/OrderRepository.cs",
        "@@ -18,6 +18,24 @@ namespace Acme.Erp.Data",
        "     public class OrderRepository",
        "     {",
        "+        private const string ApiKey = \"sk-test-0000000000000000\";",
        "+",
        "+        public async Task<List<OrderDto>> SyncOrdersAsync(List<Guid> customerIds, OrderRequest request)",
        "+        {",
        "+            var results = new List<OrderDto>();",
        "+            foreach (var customerId in customerIds)",
        "+            {",
        "+                var rows = await _connection.QueryAsync<OrderDto>($\"SELECT * FROM Orders WHERE CustomerId = {customerId}\");",
        "+                results.AddRange(rows);",
        "+            }",
        "+",
        "+            try",
        "+            {",
        "+                order.B1_DESC = request.Description;",
        "+            }",
        "+            catch (Exception) { }",
        "+",
        "+            return results;",
        "+        }",
        "     }",
        " }"
      ].join("\n")
    },
    forge: {
      entityName: "ErpProduct",
      maxStringLengthDefault: 60,
      namespace: "Acme.Erp.Catalog",
      dialect: "both",
      inputSource: JSON.stringify(
        {
          id: "8a9f2d10-4c3e-4b7a-9e12-001122334455",
          sku: "VALVE-HYD-400",
          b1Desc: "INDUSTRIAL HYDRAULIC VALVE MK-IV",
          unitPrice: 149.95,
          taxRate: 0.18,
          stockQty: 250,
          isActive: true,
          createdAt: "2026-11-18T02:00:00Z",
          supplier: {
            supplierId: "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
            companyName: "Acme Industrial Supply Ltda",
            taxCode: "12.345.678/0001-99"
          },
          tags: ["erp", "hydraulics", "warehouse"],
          priceTiers: [
            {
              minQty: 10,
              unitPrice: 139.5,
              discountPct: 7.0
            }
          ]
        },
        null,
        2
      )
    },
    sql: {
      dialect: "auto",
      query: [
        "SELECT *",
        "FROM orders o",
        "INNER JOIN customers c ON o.customer_id = c.id",
        "WHERE UPPER(o.status) = 'PAID'",
        "  AND YEAR(o.created_at) = 2026",
        "  AND c.email LIKE '%@enterprise.com'",
        "ORDER BY o.total_amount DESC"
      ].join("\n")
    },
    contract: {
      backendFormat: "csharp",
      frontendFormat: "typescript",
      backendSource: [
        "public record OrderDto(",
        "    Guid Id,",
        "    string OrderNumber,",
        "    decimal TotalAmount,",
        "    string? Notes,",
        "    DateTime CreatedAt,",
        "    List<OrderItemDto> Items",
        ");",
        "",
        "public record OrderItemDto(",
        "    Guid ProductId,",
        "    string Sku,",
        "    int Quantity,",
        "    decimal UnitPrice",
        ");"
      ].join("\n"),
      frontendSource: [
        "export interface OrderItemDto {",
        "  productId: string;",
        "  sku: string;",
        "  quantity: string;",
        "  unitPrice: number;",
        "}",
        "",
        "export interface OrderDto {",
        "  id: string;",
        "  orderNumber: string;",
        "  totalAmount: string;",
        "  createdAt: string;",
        "  items: OrderItemDto[];",
        "  legacyFlag?: boolean;",
        "}"
      ].join("\n")
    },
    autopsySql8152: {
      projectRoot: "",
      contextRadius: 7,
      stackTrace: [
        "System.Data.SqlClient.SqlException (0x80131904): String or binary data would be truncated in table 'ERP.dbo.Orders', column 'B1_DESC'. Truncated value: 'INDUSTRIAL HYDRAULIC VALVE ASSEMBLY MK-IV EXTRA HEAVY DUTY'.",
        "The statement has been terminated.",
        "   at System.Data.SqlClient.SqlConnection.OnError(SqlException exception, Boolean breakConnection, Action\u00601 wrapCloseInAction)",
        "   at Acme.Erp.Data.OrderRepository.UpsertOrderAsync(OrderDto dto, CancellationToken ct) in C:\\src\\Acme.Erp\\Data\\OrderRepository.cs:line 84",
        "   at Acme.Erp.Api.OrdersController.CreateOrder(CreateOrderRequest request, CancellationToken ct) in C:\\src\\Acme.Erp\\Api\\OrdersController.cs:line 42"
      ].join("\n")
    },
    autopsyNullRef: {
      projectRoot: "",
      contextRadius: 7,
      stackTrace: [
        "System.NullReferenceException: Object reference not set to an instance of an object.",
        "   at Acme.Erp.Services.PricingEngine.ComputeDiscount(OrderDto order, CustomerTier tier) in C:\\src\\Acme.Erp\\Services\\PricingEngine.cs:line 57",
        "   at Acme.Erp.Api.OrdersController.CalculateQuote(QuoteRequest req, CancellationToken ct) in C:\\src\\Acme.Erp\\Api\\OrdersController.cs:line 119"
      ].join("\n")
    }
  };

  function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function el(id) {
    return document.getElementById(id);
  }

  function registerArtifact(id, text) {
    artifactStore.set(id, typeof text === "string" ? text : "");
  }

  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
    } finally {
      document.body.removeChild(ta);
    }
  }

  function handleCopyClick(btn) {
    var copyId = btn.getAttribute("data-copy-id");
    if (!copyId || !artifactStore.has(copyId)) return;
    var text = artifactStore.get(copyId) || "";
    var markCopied = function () {
      var prev = btn.textContent;
      btn.classList.add("copied");
      btn.textContent = "Copied!";
      setTimeout(function () {
        btn.classList.remove("copied");
        btn.textContent = prev || "Copy";
      }, 1500);
    };

    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(markCopied).catch(function () {
        fallbackCopy(text);
        markCopied();
      });
    } else {
      fallbackCopy(text);
      markCopied();
    }
  }

  function scoreTheme(score) {
    if (score >= 85) {
      return {
        stroke: "#10b981",
        text: "text-emerald-400",
        bg: "bg-emerald-500/15",
        border: "border-emerald-500/40",
        label: "HEALTHY"
      };
    }
    if (score >= 60) {
      return {
        stroke: "#f59e0b",
        text: "text-amber-400",
        bg: "bg-amber-500/15",
        border: "border-amber-500/40",
        label: "ATTENTION"
      };
    }
    return {
      stroke: "#f43f5e",
      text: "text-rose-400",
      bg: "bg-rose-500/15",
      border: "border-rose-500/40",
      label: "CRITICAL"
    };
  }

  function renderScoreGauge(score, title, badgeText, badgeTone, metaHtml) {
    var clamped = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
    var theme = scoreTheme(clamped);
    var radius = 38;
    var circumference = 2 * Math.PI * radius;
    var offset = circumference - (clamped / 100) * circumference;

    var toneClasses = {
      green: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
      amber: "bg-amber-500/15 text-amber-300 border-amber-500/40",
      red: "bg-rose-500/15 text-rose-300 border-rose-500/40",
      cyan: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40"
    };
    var pillClass = toneClasses[badgeTone] || (theme.bg + " " + theme.text + " " + theme.border);

    return [
      '<div class="cyber-panel rounded-xl p-4 sm:p-5 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">',
      '  <div class="flex items-center gap-4">',
      '    <div class="relative w-24 h-24 shrink-0 flex items-center justify-center">',
      '      <svg class="w-24 h-24 -rotate-90" viewBox="0 0 96 96" aria-hidden="true">',
      '        <circle cx="48" cy="48" r="' + radius + '" fill="none" stroke="#1e293b" stroke-width="8"></circle>',
      '        <circle cx="48" cy="48" r="' + radius + '" fill="none" stroke="' + theme.stroke + '" stroke-width="8" stroke-linecap="round"',
      '          stroke-dasharray="' + circumference.toFixed(2) + '" stroke-dashoffset="' + offset.toFixed(2) + '"></circle>',
      '      </svg>',
      '      <div class="absolute inset-0 flex flex-col items-center justify-center">',
      '        <span class="text-2xl font-extrabold font-mono-code ' + theme.text + '">' + clamped + '</span>',
      '        <span class="text-[10px] uppercase tracking-wider text-slate-400">/ 100</span>',
      '      </div>',
      '    </div>',
      '    <div>',
      '      <div class="flex flex-wrap items-center gap-2 mb-1.5">',
      '        <h3 class="text-base font-bold text-slate-100">' + escapeHtml(title) + '</h3>',
      '        <span class="px-2.5 py-0.5 text-xs font-bold uppercase tracking-wider rounded-full border ' + pillClass + '">' + escapeHtml(badgeText) + '</span>',
      '      </div>',
      '      <div class="flex flex-wrap items-center gap-2 text-xs text-slate-300">' + (metaHtml || "") + '</div>',
      '    </div>',
      '  </div>',
      '</div>'
    ].join("\n");
  }

  function severityBadge(severity) {
    var sev = String(severity || "MEDIUM").toUpperCase();
    if (sev === "CRITICAL") {
      return '<span class="px-2 py-0.5 text-[11px] font-bold uppercase tracking-wider rounded bg-rose-500/20 text-rose-300 border border-rose-500/50">CRITICAL</span>';
    }
    if (sev === "HIGH") {
      return '<span class="px-2 py-0.5 text-[11px] font-bold uppercase tracking-wider rounded bg-amber-500/20 text-amber-300 border border-amber-500/50">HIGH</span>';
    }
    return '<span class="px-2 py-0.5 text-[11px] font-bold uppercase tracking-wider rounded bg-cyan-500/20 text-cyan-300 border border-cyan-500/40">MEDIUM</span>';
  }

  function renderArtifactCard(id, title, langBadge, content) {
    var text = typeof content === "string" ? content : "";
    registerArtifact(id, text);
    var lineCount = text ? text.split(/\r?\n/).length : 0;
    return [
      '<div class="cyber-panel rounded-xl overflow-hidden flex flex-col">',
      '  <div class="px-4 py-2.5 bg-slate-900/90 border-b border-slate-800 flex items-center justify-between gap-3">',
      '    <div class="flex items-center gap-2 min-w-0">',
      '      <span class="px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">' + escapeHtml(langBadge) + '</span>',
      '      <h4 class="text-sm font-semibold text-slate-100 truncate">' + escapeHtml(title) + '</h4>',
      '      <span class="text-[11px] text-slate-500 font-mono-code hidden sm:inline">' + lineCount + ' lines</span>',
      '    </div>',
      '    <button type="button" data-copy-id="' + escapeHtml(id) + '" class="copy-btn px-3 py-1 rounded-md text-xs font-semibold shrink-0">Copy</button>',
      '  </div>',
      '  <pre class="code-scroll p-4 m-0 text-xs leading-relaxed font-mono-code text-slate-200 bg-[#060b16] overflow-x-auto max-h-96"><code>' + escapeHtml(text || "// No output generated") + '</code></pre>',
      '</div>'
    ].join("\n");
  }

  function showError(panelKey, message) {
    var box = el(panelKey + "-error");
    if (!box) return;
    if (!message) {
      box.classList.add("hidden");
      box.textContent = "";
      return;
    }
    box.classList.remove("hidden");
    box.innerHTML = '<div class="flex items-start gap-2.5"><span class="px-2 py-0.5 text-[11px] font-bold rounded bg-rose-500/20 text-rose-300 border border-rose-500/40 shrink-0">ERROR</span><span class="text-sm text-rose-200 font-mono-code break-words">' + escapeHtml(message) + '</span></div>';
  }

  function setLoading(panelKey, loading) {
    var btn = el(panelKey + "-run");
    if (!btn) return;
    btn.disabled = loading;
    if (!btn.dataset.defaultLabel) {
      btn.dataset.defaultLabel = btn.textContent || "Run";
    }
    btn.textContent = loading ? "Analyzing..." : btn.dataset.defaultLabel;
  }

  function postJson(endpoint, payload) {
    return fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      body: JSON.stringify(payload)
    }).then(function (resp) {
      return resp.json().catch(function () {
        return { error: "Unexpected non-JSON response (HTTP " + resp.status + ")" };
      }).then(function (data) {
        if (!resp.ok) {
          throw new Error(data && data.error ? data.error : "HTTP " + resp.status);
        }
        return data;
      });
    });
  }

  function switchTab(tabKey) {
    activeTab = tabKey;
    var tabButtons = document.querySelectorAll("[data-tab-target]");
    tabButtons.forEach(function (btn) {
      var target = btn.getAttribute("data-tab-target");
      var isSelected = target === tabKey;
      btn.setAttribute("aria-selected", isSelected ? "true" : "false");
    });
    var panels = document.querySelectorAll("[data-tab-panel]");
    panels.forEach(function (panel) {
      var key = panel.getAttribute("data-tab-panel");
      if (key === tabKey) {
        panel.classList.remove("hidden-panel");
      } else {
        panel.classList.add("hidden-panel");
      }
    });
  }

  // ---- Tab 1: PR Gatekeeper ----
  function loadPrPreset() {
    el("pr-diff").value = PRESETS.pr.diffText;
    el("pr-target-dir").value = PRESETS.pr.targetDir;
    el("pr-base-branch").value = PRESETS.pr.baseBranch;
    el("pr-staged-only").checked = PRESETS.pr.stagedOnly;
    showError("pr", "");
  }

  function renderPrResult(data) {
    var statusTone = data.status === "READY" ? "green" : (data.status === "NEEDS_WORK" ? "amber" : "red");
    var summary = data.summary || {};
    var metaHtml = [
      '<span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700">Files: <strong>' + escapeHtml(summary.filesChanged) + '</strong></span>',
      '<span class="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">+' + escapeHtml(summary.addedLines) + '</span>',
      '<span class="px-2 py-0.5 rounded bg-rose-500/10 text-rose-300 border border-rose-500/30">-' + escapeHtml(summary.removedLines) + '</span>',
      '<span class="px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">Critical: ' + escapeHtml(summary.criticalCount) + '</span>',
      '<span class="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">High: ' + escapeHtml(summary.highCount) + '</span>',
      '<span class="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">Medium: ' + escapeHtml(summary.mediumCount) + '</span>'
    ].join(" ");

    var layersHtml = "";
    if (Array.isArray(data.layers) && data.layers.length > 0) {
      layersHtml = '<div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">' + data.layers.map(function (layer) {
        return [
          '<div class="cyber-panel rounded-lg p-3">',
          '  <div class="flex items-center justify-between mb-1">',
          '    <span class="text-xs font-bold text-cyan-300">' + escapeHtml(layer.layer) + '</span>',
          '    <span class="text-[11px] font-mono-code text-slate-400">+' + escapeHtml(layer.addedLines) + ' / -' + escapeHtml(layer.removedLines) + '</span>',
          '  </div>',
          '  <div class="text-xs text-slate-400 font-mono-code truncate" title="' + escapeHtml((layer.files || []).join(", ")) + '">' + escapeHtml((layer.files || []).join(", ")) + '</div>',
          '</div>'
        ].join("\n");
      }).join("\n") + '</div>';
    }

    var findingsHtml = "";
    if (Array.isArray(data.findings) && data.findings.length > 0) {
      findingsHtml = '<div class="space-y-3">' + data.findings.map(function (f) {
        return [
          '<div class="cyber-panel rounded-xl p-4 space-y-2.5">',
          '  <div class="flex flex-wrap items-center justify-between gap-2">',
          '    <div class="flex flex-wrap items-center gap-2">',
          '      ' + severityBadge(f.severity),
          '      <span class="px-2 py-0.5 text-[11px] font-mono-code rounded bg-slate-800 text-cyan-300 border border-slate-700">' + escapeHtml(f.category) + '</span>',
          '      <span class="text-sm font-bold text-slate-100">' + escapeHtml(f.title) + '</span>',
          '    </div>',
          '    <span class="text-xs font-mono-code text-slate-400">' + escapeHtml(f.id) + ' · ' + escapeHtml(f.file) + ':' + escapeHtml(f.line) + '</span>',
          '  </div>',
          '  <pre class="code-scroll p-3 rounded-lg bg-[#060b16] border border-slate-800 text-xs font-mono-code text-amber-200 overflow-x-auto m-0"><code>' + escapeHtml(f.snippet) + '</code></pre>',
          '  <p class="text-xs text-slate-300 m-0">' + escapeHtml(f.explanation) + '</p>',
          '  <div class="text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/25 rounded-lg p-2.5"><strong>Remediation:</strong> ' + escapeHtml(f.remediation) + '</div>',
          '</div>'
        ].join("\n");
      }).join("\n") + '</div>';
    } else {
      findingsHtml = '<div class="cyber-panel rounded-xl p-4 text-sm text-emerald-300">No risk findings detected across added diff lines.</div>';
    }

    el("pr-results").innerHTML = [
      renderScoreGauge(data.score, "PR Readiness Score", data.status || "READY", statusTone, metaHtml),
      layersHtml,
      '<div class="space-y-2"><h4 class="text-xs font-bold uppercase tracking-wider text-slate-400">Audit Findings (' + (data.findings ? data.findings.length : 0) + ')</h4>' + findingsHtml + '</div>',
      renderArtifactCard("pr-markdown", "Executive PR Description (Markdown)", "MARKDOWN", data.prMarkdown || "")
    ].join("\n");
  }

  function runPrAudit() {
    showError("pr", "");
    var diffText = el("pr-diff").value;
    var targetDir = el("pr-target-dir").value.trim();
    var baseBranch = el("pr-base-branch").value.trim();
    var stagedOnly = el("pr-staged-only").checked;
    if (!diffText.trim() && !targetDir) {
      showError("pr", "Paste a unified git diff or specify a local Target Repository Directory (or click Load Enterprise Preset).");
      return;
    }
    setLoading("pr", true);
    postJson("/api/pr-audit", {
      diffText: diffText || undefined,
      targetDir: targetDir || undefined,
      baseBranch: baseBranch || undefined,
      stagedOnly: stagedOnly
    }).then(renderPrResult).catch(function (err) {
      showError("pr", err.message);
    }).finally(function () {
      setLoading("pr", false);
    });
  }

  // ---- Tab 2: Polyglot Forge ----
  function loadForgePreset() {
    el("forge-input").value = PRESETS.forge.inputSource;
    el("forge-entity").value = PRESETS.forge.entityName;
    el("forge-maxlen").value = String(PRESETS.forge.maxStringLengthDefault);
    el("forge-namespace").value = PRESETS.forge.namespace;
    el("forge-dialect").value = PRESETS.forge.dialect;
    showError("forge", "");
  }

  function renderForgeResult(data) {
    var fields = Array.isArray(data.fields) ? data.fields : [];
    var unknownFields = fields.filter(function (f) {
      return f.tsType === "unknown" || f.tsType === "unknown[]";
    }).length;
    var forgeScore = fields.length === 0 ? 50 : Math.max(60, 100 - unknownFields * 10);
    var scoreTone = forgeScore >= 85 ? "green" : "amber";
    var metaHtml = [
      '<span class="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">Source: ' + escapeHtml(data.sourceKind) + '</span>',
      '<span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700">Entity: <strong>' + escapeHtml(data.entityName) + '</strong></span>',
      '<span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700">Table: <code class="font-mono-code">' + escapeHtml(data.tableName) + '</code></span>',
      '<span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700">Fields: ' + escapeHtml(fields.length) + '</span>',
      '<span class="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">Nested Entities: ' + escapeHtml(data.nestedEntitiesCount) + '</span>',
      '<span class="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">MaxLen Default: ' + escapeHtml(data.maxStringLengthDefault) + '</span>'
    ].join(" ");

    var tableRows = fields.map(function (f) {
      return [
        '<tr class="border-t border-slate-800/80 hover:bg-slate-800/30">',
        '  <td class="px-3 py-2 font-mono-code text-slate-200">' + escapeHtml(f.originalName) + '</td>',
        '  <td class="px-3 py-2"><span class="px-2 py-0.5 rounded text-[11px] bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-mono-code">' + escapeHtml(f.inferredKind) + '</span></td>',
        '  <td class="px-3 py-2 font-mono-code text-emerald-300">' + escapeHtml(f.csharpType) + '</td>',
        '  <td class="px-3 py-2 font-mono-code text-amber-300">' + escapeHtml(f.tsType) + '</td>',
        '  <td class="px-3 py-2 font-mono-code text-slate-300">' + escapeHtml(f.postgresType) + '</td>',
        '  <td class="px-3 py-2 font-mono-code text-slate-300">' + escapeHtml(f.sqlServerType) + '</td>',
        '  <td class="px-3 py-2 text-xs text-slate-400">' + (f.nullable ? "YES" : "NO") + '</td>',
        '</tr>'
      ].join("\n");
    }).join("\n");

    var schemaTableHtml = [
      '<div class="cyber-panel rounded-xl overflow-hidden">',
      '  <div class="px-4 py-2.5 bg-slate-900/90 border-b border-slate-800 flex items-center justify-between">',
      '    <h4 class="text-sm font-semibold text-slate-100">Inferred Polyglot Field Matrix</h4>',
      '    <span class="text-xs text-slate-400 font-mono-code">5 Artifacts Generated</span>',
      '  </div>',
      '  <div class="overflow-x-auto">',
      '    <table class="w-full text-left text-xs">',
      '      <thead class="bg-[#060b16] text-slate-400 uppercase tracking-wider text-[11px]">',
      '        <tr><th class="px-3 py-2">Field</th><th class="px-3 py-2">Kind</th><th class="px-3 py-2">C#</th><th class="px-3 py-2">TypeScript</th><th class="px-3 py-2">PostgreSQL</th><th class="px-3 py-2">SQL Server</th><th class="px-3 py-2">Nullable</th></tr>',
      '      </thead>',
      '      <tbody>' + tableRows + '</tbody>',
      '    </table>',
      '  </div>',
      '</div>'
    ].join("\n");

    var artifacts = data.artifacts || {};
    var artifactsGrid = [
      '<div class="grid grid-cols-1 xl:grid-cols-2 gap-4">',
      renderArtifactCard("forge-csharp", "C# 8+ Immutable Records", "C#", artifacts.csharpRecords || ""),
      renderArtifactCard("forge-dapper", "Dapper Repository (Parameterized)", "C# DAPPER", artifacts.dapperRepository || ""),
      renderArtifactCard("forge-sanitizer", "ERP String Sanitizer & Truncator", "C# SANITIZER", artifacts.erpSanitizer || ""),
      renderArtifactCard("forge-tszod", "TypeScript Interfaces & Zod Schema", "TS + ZOD", artifacts.typescriptZod || ""),
      '</div>',
      renderArtifactCard("forge-sqlddl", "Production SQL DDL & Indexes", "SQL DDL", artifacts.sqlDdl || "")
    ].join("\n");

    el("forge-results").innerHTML = [
      renderScoreGauge(forgeScore, "Schema Synthesis Coverage", "FORGED", scoreTone, metaHtml),
      schemaTableHtml,
      artifactsGrid
    ].join("\n");
  }

  function runForge() {
    showError("forge", "");
    var inputSource = el("forge-input").value;
    if (!inputSource.trim()) {
      showError("forge", "Provide a JSON payload or SQL CREATE TABLE DDL statement.");
      return;
    }
    var maxLenRaw = el("forge-maxlen").value.trim();
    var maxLen;
    if (maxLenRaw) {
      if (!/^\d+$/.test(maxLenRaw)) {
        showError("forge", "Default Max String Len must be an integer between 1 and 65535.");
        return;
      }
      maxLen = Number.parseInt(maxLenRaw, 10);
      if (maxLen < 1 || maxLen > 65535) {
        showError("forge", "Default Max String Len must be an integer between 1 and 65535.");
        return;
      }
    }
    setLoading("forge", true);
    postJson("/api/forge", {
      inputSource: inputSource,
      entityName: el("forge-entity").value.trim() || undefined,
      maxStringLengthDefault: Number.isFinite(maxLen) ? maxLen : undefined,
      namespace: el("forge-namespace").value.trim() || undefined,
      dialect: el("forge-dialect").value
    }).then(renderForgeResult).catch(function (err) {
      showError("forge", err.message);
    }).finally(function () {
      setLoading("forge", false);
    });
  }

  // ---- Tab 3: SQL Surgeon ----
  function loadSqlPreset() {
    el("sql-query").value = PRESETS.sql.query;
    el("sql-dialect").value = PRESETS.sql.dialect;
    showError("sql", "");
  }

  function renderSqlResult(data) {
    var tone = data.healthScore >= 85 ? "green" : (data.healthScore >= 60 ? "amber" : "red");
    var badge = data.healthScore >= 85 ? "OPTIMAL" : (data.healthScore >= 60 ? "SUBOPTIMAL" : "SLOW / AT RISK");
    var tablesText = Array.isArray(data.tablesDetected) && data.tablesDetected.length > 0
      ? data.tablesDetected.map(function (t) { return t.alias && t.alias !== t.table ? t.table + " (" + t.alias + ")" : t.table; }).join(", ")
      : "None";

    var metaHtml = [
      '<span class="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">Dialect: <strong>' + escapeHtml(data.detectedDialect) + '</strong></span>',
      '<span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700">Tables: <code class="font-mono-code">' + escapeHtml(tablesText) + '</code></span>',
      '<span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700">Issues: ' + escapeHtml((data.issues || []).length) + '</span>',
      '<span class="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">Indexes: ' + escapeHtml((data.recommendedIndexes || []).length) + '</span>'
    ].join(" ");

    var issuesHtml = "";
    if (Array.isArray(data.issues) && data.issues.length > 0) {
      issuesHtml = '<div class="space-y-3">' + data.issues.map(function (issue) {
        return [
          '<div class="cyber-panel rounded-xl p-4 space-y-2">',
          '  <div class="flex flex-wrap items-center justify-between gap-2">',
          '    <div class="flex flex-wrap items-center gap-2">',
          '      ' + severityBadge(issue.severity),
          '      <span class="px-2 py-0.5 text-[11px] font-mono-code rounded bg-slate-800 text-cyan-300 border border-slate-700">' + escapeHtml(issue.category) + '</span>',
          '      <span class="text-sm font-bold text-slate-100">' + escapeHtml(issue.title) + '</span>',
          '    </div>',
          '    <span class="text-xs font-mono-code text-slate-400">' + escapeHtml(issue.id) + '</span>',
          '  </div>',
          '  <pre class="code-scroll p-2.5 rounded-lg bg-[#060b16] border border-slate-800 text-xs font-mono-code text-amber-200 overflow-x-auto m-0"><code>' + escapeHtml(issue.fragment) + '</code></pre>',
          '  <p class="text-xs text-slate-300 m-0"><strong>Impact:</strong> ' + escapeHtml(issue.impact) + '</p>',
          '  <div class="text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/25 rounded-lg p-2.5"><strong>Fix:</strong> ' + escapeHtml(issue.fixExplanation) + '</div>',
          '</div>'
        ].join("\n");
      }).join("\n") + '</div>';
    } else {
      issuesHtml = '<div class="cyber-panel rounded-xl p-4 text-sm text-emerald-300">No SARGability or indexing anti-patterns detected.</div>';
    }

    var indexesHtml = "";
    if (Array.isArray(data.recommendedIndexes) && data.recommendedIndexes.length > 0) {
      indexesHtml = '<div class="grid grid-cols-1 lg:grid-cols-2 gap-3">' + data.recommendedIndexes.map(function (idx) {
        var colsHtml = (idx.columns || []).map(function (c) {
          var dir = c.direction ? " " + c.direction : "";
          return '<span class="px-2 py-0.5 rounded text-[11px] font-mono-code bg-slate-800 border border-slate-700 text-slate-200">' + escapeHtml(c.column + dir) + ' <span class="text-cyan-400">[' + escapeHtml(c.role) + ']</span></span>';
        }).join(" ");
        return [
          '<div class="cyber-panel rounded-xl p-4 space-y-2">',
          '  <div class="flex items-center justify-between gap-2">',
          '    <span class="text-sm font-bold text-emerald-300 font-mono-code">' + escapeHtml(idx.indexName) + '</span>',
          '    <span class="text-xs text-slate-400 font-mono-code">' + escapeHtml(idx.table) + '</span>',
          '  </div>',
          '  <div class="flex flex-wrap gap-1.5">' + colsHtml + '</div>',
          '  <p class="text-xs text-slate-300 m-0">' + escapeHtml(idx.rationale) + '</p>',
          '</div>'
        ].join("\n");
      }).join("\n") + '</div>';
    }

    el("sql-results").innerHTML = [
      renderScoreGauge(data.healthScore, "SQL Query Health Score", badge, tone, metaHtml),
      '<div class="grid grid-cols-1 xl:grid-cols-2 gap-4">',
      renderArtifactCard("sql-rewritten", "SARGable Rewritten Query", "SQL", data.rewrittenQuery || ""),
      renderArtifactCard("sql-index-ddl", "Recommended Composite Index DDL", "INDEX DDL", data.indexScript || "-- No new indexes recommended"),
      '</div>',
      indexesHtml ? '<div class="space-y-2"><h4 class="text-xs font-bold uppercase tracking-wider text-slate-400">Composite Index Selectivity Plan</h4>' + indexesHtml + '</div>' : '',
      '<div class="space-y-2"><h4 class="text-xs font-bold uppercase tracking-wider text-slate-400">Detected Performance Issues (' + (data.issues ? data.issues.length : 0) + ')</h4>' + issuesHtml + '</div>'
    ].join("\n");
  }

  function runSqlSurgeon() {
    showError("sql", "");
    var query = el("sql-query").value;
    if (!query.trim()) {
      showError("sql", "Provide a SQL query to analyze.");
      return;
    }
    setLoading("sql", true);
    postJson("/api/sql-surgeon", {
      query: query,
      dialect: el("sql-dialect").value
    }).then(renderSqlResult).catch(function (err) {
      showError("sql", err.message);
    }).finally(function () {
      setLoading("sql", false);
    });
  }

  // ---- Tab 4: Contract Guard ----
  function loadContractPreset() {
    el("contract-backend").value = PRESETS.contract.backendSource;
    el("contract-frontend").value = PRESETS.contract.frontendSource;
    el("contract-backend-fmt").value = PRESETS.contract.backendFormat;
    el("contract-frontend-fmt").value = PRESETS.contract.frontendFormat;
    showError("contract", "");
  }

  function renderContractResult(data) {
    var compatible = Boolean(data.compatible);
    var tone = compatible ? "green" : (data.compatibilityScore >= 60 ? "amber" : "red");
    var badge = compatible ? "COMPATIBLE" : "DRIFT DETECTED";
    var metaHtml = [
      '<span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 font-mono-code">' + escapeHtml(data.backendName) + ' &harr; ' + escapeHtml(data.frontendName) + '</span>',
      '<span class="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">Matched Fields: ' + escapeHtml(data.matchedFieldsCount) + '</span>',
      '<span class="px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">Mismatches: ' + escapeHtml((data.mismatches || []).length) + '</span>'
    ].join(" ");

    var mismatchesHtml = "";
    if (Array.isArray(data.mismatches) && data.mismatches.length > 0) {
      mismatchesHtml = '<div class="space-y-3">' + data.mismatches.map(function (m) {
        return [
          '<div class="cyber-panel rounded-xl p-4 space-y-2">',
          '  <div class="flex flex-wrap items-center justify-between gap-2">',
          '    <div class="flex flex-wrap items-center gap-2">',
          '      ' + severityBadge(m.severity),
          '      <span class="px-2 py-0.5 text-[11px] font-mono-code rounded bg-slate-800 text-amber-300 border border-slate-700">' + escapeHtml(m.kind) + '</span>',
          '      <span class="text-sm font-bold font-mono-code text-slate-100">' + escapeHtml(m.fieldName) + '</span>',
          '    </div>',
          '    <span class="text-xs font-mono-code text-slate-400">' + escapeHtml(m.id) + '</span>',
          '  </div>',
          '  <div class="flex flex-wrap gap-2 text-xs font-mono-code">',
          (m.backendType ? '    <span class="px-2 py-1 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/30">Backend: ' + escapeHtml(m.backendType) + '</span>' : ''),
          (m.frontendType ? '    <span class="px-2 py-1 rounded bg-rose-500/10 text-rose-300 border border-rose-500/30">Frontend: ' + escapeHtml(m.frontendType) + '</span>' : ''),
          '  </div>',
          '  <p class="text-xs text-slate-300 m-0">' + escapeHtml(m.message) + '</p>',
          '  <div class="text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/25 rounded-lg p-2.5"><strong>Suggested Fix:</strong> ' + escapeHtml(m.suggestedFix) + '</div>',
          '</div>'
        ].join("\n");
      }).join("\n") + '</div>';
    } else {
      mismatchesHtml = '<div class="cyber-panel rounded-xl p-4 text-sm text-emerald-300">Zero contract drift detected. Backend and frontend schemas align cleanly.</div>';
    }

    var patches = data.patches || {};
    el("contract-results").innerHTML = [
      renderScoreGauge(data.compatibilityScore, "Contract Compatibility Score", badge, tone, metaHtml),
      '<div class="space-y-2"><h4 class="text-xs font-bold uppercase tracking-wider text-slate-400">Contract Mismatches (' + (data.mismatches ? data.mismatches.length : 0) + ')</h4>' + mismatchesHtml + '</div>',
      '<div class="grid grid-cols-1 xl:grid-cols-2 gap-4">',
      renderArtifactCard("contract-ts-patch", "Synchronized TypeScript Patch", "TS PATCH", patches.typescriptInterface || ""),
      renderArtifactCard("contract-cs-patch", "Synchronized C# Record Patch", "C# PATCH", patches.csharpRecord || ""),
      '</div>',
      renderArtifactCard("contract-diff-patch", "Unified Drift Summary", "DIFF SUMMARY", patches.unifiedDiffSummary || "")
    ].join("\n");
  }

  function runContractGuard() {
    showError("contract", "");
    var backendSource = el("contract-backend").value;
    var frontendSource = el("contract-frontend").value;
    if (!backendSource.trim() || !frontendSource.trim()) {
      showError("contract", "Provide both Backend Contract and Frontend Contract sources.");
      return;
    }
    setLoading("contract", true);
    postJson("/api/contract-guard", {
      backendSource: backendSource,
      frontendSource: frontendSource,
      backendFormat: el("contract-backend-fmt").value,
      frontendFormat: el("contract-frontend-fmt").value
    }).then(renderContractResult).catch(function (err) {
      showError("contract", err.message);
    }).finally(function () {
      setLoading("contract", false);
    });
  }

  // ---- Tab 5: Error Autopsy ----
  function loadAutopsyPreset(kind) {
    var preset = kind === "nullref" ? PRESETS.autopsyNullRef : PRESETS.autopsySql8152;
    el("autopsy-trace").value = preset.stackTrace;
    el("autopsy-root").value = preset.projectRoot;
    el("autopsy-radius").value = String(preset.contextRadius);
    showError("autopsy", "");
  }

  function renderAutopsyResult(data) {
    var frames = Array.isArray(data.frames) ? data.frames : [];
    var hasLocalContext = Boolean(data.codeContext && data.codeContext.rendered);
    var hasSql = Boolean(data.sqlErrorCode);
    var score = 45;
    if (frames.length > 0) score += 25;
    if (hasSql || (data.suspiciousExpressions && data.suspiciousExpressions.length > 0)) score += 15;
    if (hasLocalContext) score += 15;
    score = Math.min(100, score);
    var tone = score >= 85 ? "green" : (score >= 60 ? "amber" : "red");
    var badge = hasLocalContext ? "CORRELATED" : (hasSql ? "SQL " + data.sqlErrorCode : "TRACE PARSED");

    var metaHtml = [
      '<span class="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 uppercase">Runtime: ' + escapeHtml(data.runtime) + '</span>',
      '<span class="px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30 font-mono-code">' + escapeHtml(data.exceptionType) + '</span>',
      (data.sqlErrorCode ? '<span class="px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/40 font-mono-code">SQL Code: ' + escapeHtml(data.sqlErrorCode) + '</span>' : ''),
      '<span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700">Frames: ' + escapeHtml(frames.length) + '</span>'
    ].join(" ");

    var diagnosisCard = [
      '<div class="cyber-panel rounded-xl p-4 space-y-3">',
      '  <div class="flex flex-wrap items-center gap-2">',
      '    ' + severityBadge(hasSql || /NullReference|TypeError|SqlException/i.test(data.exceptionType || "") ? "CRITICAL" : "HIGH"),
      '    <span class="text-sm font-bold text-slate-100 font-mono-code">' + escapeHtml(data.exceptionType) + '</span>',
      '  </div>',
      '  <div class="text-xs font-mono-code text-rose-200 bg-rose-500/10 border border-rose-500/25 rounded-lg p-3 break-words">' + escapeHtml(data.errorMessage) + '</div>',
      (data.sqlDiagnosis ? '<div class="text-xs text-amber-200 bg-amber-500/10 border border-amber-500/25 rounded-lg p-3"><strong>SQL Diagnosis (' + escapeHtml(data.sqlErrorCode) + '):</strong> ' + escapeHtml(data.sqlDiagnosis) + '</div>' : ''),
      '  <div class="text-xs text-slate-200 bg-slate-900/90 border border-slate-800 rounded-lg p-3"><strong>Root Cause:</strong> ' + escapeHtml(data.rootCause) + '</div>',
      (Array.isArray(data.suspiciousExpressions) && data.suspiciousExpressions.length > 0
        ? '<div class="flex flex-wrap items-center gap-1.5 text-xs"><span class="text-slate-400 font-semibold mr-1">Suspicious Expressions:</span>' + data.suspiciousExpressions.map(function (expr) {
            return '<code class="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 font-mono-code">' + escapeHtml(expr) + '</code>';
          }).join(" ") + '</div>'
        : ''),
      '</div>'
    ].join("\n");

    var framesHtml = "";
    if (frames.length > 0) {
      framesHtml = '<div class="cyber-panel rounded-xl p-4 space-y-2"><h4 class="text-xs font-bold uppercase tracking-wider text-slate-400">Parsed Stack Frames (' + frames.length + ')</h4><div class="space-y-1.5">' + frames.map(function (fr, idx) {
        var loc = fr.filePath ? fr.filePath + (fr.line ? ":" + fr.line : "") : "frameless";
        return [
          '<div class="flex flex-col sm:flex-row sm:items-center justify-between gap-1.5 px-3 py-2 rounded-lg bg-[#060b16] border border-slate-800 text-xs font-mono-code">',
          '  <div class="min-w-0 truncate"><span class="text-slate-500 mr-2">#' + (idx + 1) + '</span><span class="text-cyan-300">' + escapeHtml(fr.method) + '</span></div>',
          '  <div class="flex items-center gap-2 shrink-0">',
          '    <span class="text-slate-400 truncate max-w-xs" title="' + escapeHtml(loc) + '">' + escapeHtml(loc) + '</span>',
          (fr.existsLocally
            ? '<span class="px-1.5 py-0.5 rounded text-[10px] bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">LOCAL</span>'
            : '<span class="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-slate-400 border border-slate-700">' + escapeHtml(fr.runtime) + '</span>'),
          '  </div>',
          '</div>'
        ].join("\n");
      }).join("\n") + '</div></div>';
    }

    var contextCard = hasLocalContext
      ? renderArtifactCard("autopsy-context", "Correlated Source Context (" + data.codeContext.filePath + ":" + data.codeContext.crashLine + ")", "SOURCE", data.codeContext.rendered)
      : "";

    var testSug = data.unitTestSuggestion || { framework: "xUnit", code: "" };
    el("autopsy-results").innerHTML = [
      renderScoreGauge(score, "Autopsy Diagnostic Confidence", badge, tone, metaHtml),
      diagnosisCard,
      contextCard,
      framesHtml,
      '<div class="grid grid-cols-1 xl:grid-cols-2 gap-4">',
      renderArtifactCard("autopsy-fix", "Defensive Fix Suggestion", "DEFENSIVE FIX", data.defensiveFix || ""),
      renderArtifactCard("autopsy-test", "Regression Unit Test (" + (testSug.framework || "Test") + ")", String(testSug.framework || "TEST").toUpperCase(), testSug.code || ""),
      '</div>'
    ].join("\n");
  }

  function runAutopsy() {
    showError("autopsy", "");
    var stackTrace = el("autopsy-trace").value;
    if (!stackTrace.trim()) {
      showError("autopsy", "Paste a .NET, Node/TypeScript, or SQL stack trace.");
      return;
    }
    var radiusRaw = el("autopsy-radius").value.trim();
    var radius;
    if (radiusRaw) {
      if (!/^\d+$/.test(radiusRaw)) {
        showError("autopsy", "Context Radius must be an integer between 0 and 50.");
        return;
      }
      radius = Number.parseInt(radiusRaw, 10);
      if (radius < 0 || radius > 50) {
        showError("autopsy", "Context Radius must be an integer between 0 and 50.");
        return;
      }
    }
    setLoading("autopsy", true);
    postJson("/api/autopsy", {
      stackTrace: stackTrace,
      projectRoot: el("autopsy-root").value.trim() || undefined,
      contextRadius: Number.isFinite(radius) ? radius : undefined
    }).then(renderAutopsyResult).catch(function (err) {
      showError("autopsy", err.message);
    }).finally(function () {
      setLoading("autopsy", false);
    });
  }

  function checkHealth() {
    fetch("/api/health").then(function (r) {
      return r.json();
    }).then(function (data) {
      var pill = el("health-pill");
      if (!pill) return;
      if (data && data.ok) {
        pill.innerHTML = '<span class="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span><span>ONLINE &middot; ' + escapeHtml(data.service || "dev-cortex-studio") + '</span>';
      }
    }).catch(function () {
      var pill = el("health-pill");
      if (pill) {
        pill.innerHTML = '<span class="w-2 h-2 rounded-full bg-rose-400"></span><span>OFFLINE</span>';
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.addEventListener("click", function (ev) {
      var target = ev.target;
      if (!(target instanceof Element)) return;
      var copyBtn = target.closest("[data-copy-id]");
      if (copyBtn) {
        handleCopyClick(copyBtn);
        return;
      }
      var tabBtn = target.closest("[data-tab-target]");
      if (tabBtn) {
        var tabKey = tabBtn.getAttribute("data-tab-target");
        if (tabKey) switchTab(tabKey);
      }
    });

    el("pr-preset").addEventListener("click", loadPrPreset);
    el("pr-run").addEventListener("click", runPrAudit);

    el("forge-preset").addEventListener("click", loadForgePreset);
    el("forge-run").addEventListener("click", runForge);

    el("sql-preset").addEventListener("click", loadSqlPreset);
    el("sql-run").addEventListener("click", runSqlSurgeon);

    el("contract-preset").addEventListener("click", loadContractPreset);
    el("contract-run").addEventListener("click", runContractGuard);

    el("autopsy-preset").addEventListener("click", function () { loadAutopsyPreset("sql8152"); });
    el("autopsy-preset-nullref").addEventListener("click", function () { loadAutopsyPreset("nullref"); });
    el("autopsy-run").addEventListener("click", runAutopsy);

    checkHealth();
  });
})();
`;

  return `<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>DEV-CORTEX STUDIO | Cyber-Engineering Workbench</title>
  <style>${styles}</style>
</head>
<body class="antialiased selection:bg-cyan-500/30 selection:text-cyan-100">
  <header class="sticky top-0 z-30 border-b border-slate-800/80 bg-[#050811]/90 backdrop-blur-md">
    <div class="max-w-7xl mx-auto px-4 sm:px-6 py-3.5 flex flex-col md:flex-row md:items-center md:justify-between gap-3">
      <div class="flex items-center gap-3">
        <div class="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-400 via-teal-400 to-emerald-500 p-[1px] shadow-lg shadow-cyan-500/20">
          <div class="w-full h-full rounded-[11px] bg-[#070d1b] flex items-center justify-center font-mono-code font-black text-cyan-300 text-sm tracking-tighter">&lt;/&gt;</div>
        </div>
        <div>
          <div class="flex items-center gap-2.5">
            <h1 class="text-lg sm:text-xl font-extrabold tracking-tight text-white">DEV-CORTEX <span class="text-cyan-400">STUDIO</span></h1>
            <span class="px-2 py-0.5 text-[10px] font-mono-code font-bold uppercase tracking-widest rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/30">v1.0</span>
          </div>
          <p class="text-xs text-slate-400">Cyber-Engineering Workbench &middot; Pre-PR Audit &middot; Polyglot Codegen &middot; SQL SARGability &middot; Contract Guard &middot; Autopsy</p>
        </div>
      </div>
      <div id="health-pill" class="inline-flex items-center gap-2 self-start md:self-auto px-3 py-1.5 rounded-full bg-slate-900/90 border border-slate-800 text-xs font-mono-code text-emerald-300">
        <span class="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
        <span>CONNECTING...</span>
      </div>
    </div>
    <nav class="max-w-7xl mx-auto px-4 sm:px-6 pb-3 flex items-center gap-2 overflow-x-auto" role="tablist" aria-label="Dev-Cortex Tools">
      <button type="button" role="tab" aria-selected="true" data-tab-target="pr" class="tab-btn px-3.5 py-2 rounded-lg text-xs sm:text-sm font-semibold whitespace-nowrap">1. PR Gatekeeper</button>
      <button type="button" role="tab" aria-selected="false" data-tab-target="forge" class="tab-btn px-3.5 py-2 rounded-lg text-xs sm:text-sm font-semibold whitespace-nowrap">2. Polyglot Forge</button>
      <button type="button" role="tab" aria-selected="false" data-tab-target="sql" class="tab-btn px-3.5 py-2 rounded-lg text-xs sm:text-sm font-semibold whitespace-nowrap">3. SQL Surgeon</button>
      <button type="button" role="tab" aria-selected="false" data-tab-target="contract" class="tab-btn px-3.5 py-2 rounded-lg text-xs sm:text-sm font-semibold whitespace-nowrap">4. Contract Guard C#&harr;TS</button>
      <button type="button" role="tab" aria-selected="false" data-tab-target="autopsy" class="tab-btn px-3.5 py-2 rounded-lg text-xs sm:text-sm font-semibold whitespace-nowrap">5. Error Autopsy</button>
    </nav>
  </header>

  <main class="max-w-7xl mx-auto px-4 sm:px-6 py-6 space-y-6">
    <!-- Tab 1: PR Gatekeeper -->
    <section data-tab-panel="pr" class="space-y-5">
      <div class="cyber-panel rounded-2xl p-5 space-y-4">
        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 class="text-base font-bold text-white">Pre-PR Git Diff Auditor &amp; Executive Generator</h2>
            <p class="text-xs text-slate-400">Detects N+1 loops, raw SQL interpolation, swallowed catches, secrets, sync-over-async, missing CancellationToken, and ERP string overflows.</p>
          </div>
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" id="pr-preset" class="btn-preset px-3.5 py-2 rounded-lg text-xs font-bold">Load Enterprise Preset</button>
            <button type="button" id="pr-run" class="btn-primary px-4 py-2 rounded-lg text-xs">Audit PR Diff</button>
          </div>
        </div>
        <div id="pr-error" class="hidden rounded-xl p-3 bg-rose-950/50 border border-rose-500/40"></div>
        <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label for="pr-target-dir" class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Target Repo Dir (optional)</label>
            <input id="pr-target-dir" type="text" placeholder="C:\\path\\to\\repo (if diff left blank)" class="cyber-input w-full rounded-lg px-3 py-2 text-xs font-mono-code" />
          </div>
          <div>
            <label for="pr-base-branch" class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Base Branch (optional)</label>
            <input id="pr-base-branch" type="text" placeholder="main" class="cyber-input w-full rounded-lg px-3 py-2 text-xs font-mono-code" />
          </div>
          <div class="flex items-end pb-2">
            <label class="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none">
              <input id="pr-staged-only" type="checkbox" class="rounded border-slate-700 bg-slate-900 text-cyan-400 focus:ring-cyan-400" />
              <span>Audit staged changes only (<code class="font-mono-code text-cyan-300">--cached</code>)</span>
            </label>
          </div>
        </div>
        <div>
          <label for="pr-diff" class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Unified Git Diff</label>
          <textarea id="pr-diff" rows="11" placeholder="Paste unified git diff here or click 'Load Enterprise Preset'..." class="cyber-input w-full rounded-xl p-3.5 text-xs font-mono-code leading-relaxed"></textarea>
        </div>
      </div>
      <div id="pr-results" class="space-y-4">
        <div class="cyber-panel rounded-xl p-6 text-center text-xs text-slate-400">Click <strong class="text-amber-300">Load Enterprise Preset</strong> and <strong class="text-cyan-300">Audit PR Diff</strong> to inspect risk scores, layer summaries, findings, and PR Markdown.</div>
      </div>
    </section>

    <!-- Tab 2: Polyglot Forge -->
    <section data-tab-panel="forge" class="hidden-panel space-y-5">
      <div class="cyber-panel rounded-2xl p-5 space-y-4">
        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 class="text-base font-bold text-white">Polyglot Code Forge (JSON / SQL DDL &rarr; .NET 8 + Dapper + TS/Zod + SQL)</h2>
            <p class="text-xs text-slate-400">Generates immutable C# records, parameterized Dapper repositories, ERP string sanitizers, TypeScript + Zod v4 schemas, and production DDL.</p>
          </div>
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" id="forge-preset" class="btn-preset px-3.5 py-2 rounded-lg text-xs font-bold">Load Enterprise Preset</button>
            <button type="button" id="forge-run" class="btn-primary px-4 py-2 rounded-lg text-xs">Forge Artifacts</button>
          </div>
        </div>
        <div id="forge-error" class="hidden rounded-xl p-3 bg-rose-950/50 border border-rose-500/40"></div>
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div>
            <label for="forge-entity" class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Entity Name</label>
            <input id="forge-entity" type="text" placeholder="ErpProduct" class="cyber-input w-full rounded-lg px-3 py-2 text-xs font-mono-code" />
          </div>
          <div>
            <label for="forge-maxlen" class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Default Max String Len</label>
            <input id="forge-maxlen" type="number" min="1" max="65535" value="60" class="cyber-input w-full rounded-lg px-3 py-2 text-xs font-mono-code" />
          </div>
          <div>
            <label for="forge-namespace" class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">C# Namespace</label>
            <input id="forge-namespace" type="text" placeholder="Acme.Erp.Catalog" class="cyber-input w-full rounded-lg px-3 py-2 text-xs font-mono-code" />
          </div>
          <div>
            <label for="forge-dialect" class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">SQL Dialect</label>
            <select id="forge-dialect" class="cyber-input w-full rounded-lg px-3 py-2 text-xs font-mono-code">
              <option value="both">Both (PostgreSQL + SQL Server)</option>
              <option value="postgres">PostgreSQL</option>
              <option value="sqlserver">SQL Server</option>
            </select>
          </div>
        </div>
        <div>
          <label for="forge-input" class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Input JSON Payload or SQL CREATE TABLE DDL</label>
          <textarea id="forge-input" rows="12" placeholder="Paste sample JSON object/array or SQL CREATE TABLE statement..." class="cyber-input w-full rounded-xl p-3.5 text-xs font-mono-code leading-relaxed"></textarea>
        </div>
      </div>
      <div id="forge-results" class="space-y-4">
        <div class="cyber-panel rounded-xl p-6 text-center text-xs text-slate-400">Click <strong class="text-amber-300">Load Enterprise Preset</strong> and <strong class="text-cyan-300">Forge Artifacts</strong> to synthesize all 5 polyglot outputs.</div>
      </div>
    </section>

    <!-- Tab 3: SQL Surgeon -->
    <section data-tab-panel="sql" class="hidden-panel space-y-5">
      <div class="cyber-panel rounded-2xl p-5 space-y-4">
        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 class="text-base font-bold text-white">SQL Surgeon &amp; SARGability Rewriter</h2>
            <p class="text-xs text-slate-400">Detects non-SARGable predicates, SELECT *, leading wildcards, and builds selectivity-ordered composite CREATE INDEX scripts.</p>
          </div>
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" id="sql-preset" class="btn-preset px-3.5 py-2 rounded-lg text-xs font-bold">Load Enterprise Preset</button>
            <button type="button" id="sql-run" class="btn-primary px-4 py-2 rounded-lg text-xs">Analyze &amp; Rewrite SQL</button>
          </div>
        </div>
        <div id="sql-error" class="hidden rounded-xl p-3 bg-rose-950/50 border border-rose-500/40"></div>
        <div class="grid grid-cols-1 md:grid-cols-4 gap-3">
          <div>
            <label for="sql-dialect" class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Target Dialect</label>
            <select id="sql-dialect" class="cyber-input w-full rounded-lg px-3 py-2 text-xs font-mono-code">
              <option value="auto">Auto-detect</option>
              <option value="postgres">PostgreSQL</option>
              <option value="sqlserver">SQL Server</option>
            </select>
          </div>
        </div>
        <div>
          <label for="sql-query" class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">SQL Query</label>
          <textarea id="sql-query" rows="9" placeholder="Paste SELECT / UPDATE / DELETE SQL query..." class="cyber-input w-full rounded-xl p-3.5 text-xs font-mono-code leading-relaxed"></textarea>
        </div>
      </div>
      <div id="sql-results" class="space-y-4">
        <div class="cyber-panel rounded-xl p-6 text-center text-xs text-slate-400">Click <strong class="text-amber-300">Load Enterprise Preset</strong> and <strong class="text-cyan-300">Analyze &amp; Rewrite SQL</strong> to generate SARGable rewrites and composite index DDL.</div>
      </div>
    </section>

    <!-- Tab 4: Contract Guard -->
    <section data-tab-panel="contract" class="hidden-panel space-y-5">
      <div class="cyber-panel rounded-2xl p-5 space-y-4">
        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 class="text-base font-bold text-white">Contract Guard (Backend C# &harr; Frontend TS/JSON Drift Detector)</h2>
            <p class="text-xs text-slate-400">Cross-checks property names, JsonPropertyName attributes, types, nested DTOs, and nullability with auto-generated sync patches.</p>
          </div>
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" id="contract-preset" class="btn-preset px-3.5 py-2 rounded-lg text-xs font-bold">Load Enterprise Preset</button>
            <button type="button" id="contract-run" class="btn-primary px-4 py-2 rounded-lg text-xs">Compare Contracts</button>
          </div>
        </div>
        <div id="contract-error" class="hidden rounded-xl p-3 bg-rose-950/50 border border-rose-500/40"></div>
        <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div class="space-y-2">
            <div class="flex items-center justify-between gap-2">
              <label for="contract-backend" class="text-[11px] font-semibold uppercase tracking-wider text-cyan-300">Backend Contract (C# / JSON)</label>
              <select id="contract-backend-fmt" class="cyber-input rounded-md px-2 py-1 text-xs font-mono-code">
                <option value="auto">Auto</option>
                <option value="csharp">C#</option>
                <option value="typescript">TypeScript</option>
                <option value="json">JSON</option>
              </select>
            </div>
            <textarea id="contract-backend" rows="12" placeholder="Paste C# record/class or JSON contract..." class="cyber-input w-full rounded-xl p-3.5 text-xs font-mono-code leading-relaxed"></textarea>
          </div>
          <div class="space-y-2">
            <div class="flex items-center justify-between gap-2">
              <label for="contract-frontend" class="text-[11px] font-semibold uppercase tracking-wider text-emerald-300">Frontend Contract (TypeScript / JSON)</label>
              <select id="contract-frontend-fmt" class="cyber-input rounded-md px-2 py-1 text-xs font-mono-code">
                <option value="auto">Auto</option>
                <option value="typescript">TypeScript</option>
                <option value="csharp">C#</option>
                <option value="json">JSON</option>
              </select>
            </div>
            <textarea id="contract-frontend" rows="12" placeholder="Paste TypeScript interface/type or JSON payload..." class="cyber-input w-full rounded-xl p-3.5 text-xs font-mono-code leading-relaxed"></textarea>
          </div>
        </div>
      </div>
      <div id="contract-results" class="space-y-4">
        <div class="cyber-panel rounded-xl p-6 text-center text-xs text-slate-400">Click <strong class="text-amber-300">Load Enterprise Preset</strong> and <strong class="text-cyan-300">Compare Contracts</strong> to inspect drift mismatches and patches.</div>
      </div>
    </section>

    <!-- Tab 5: Error Autopsy -->
    <section data-tab-panel="autopsy" class="hidden-panel space-y-5">
      <div class="cyber-panel rounded-2xl p-5 space-y-4">
        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 class="text-base font-bold text-white">Error Autopsy &amp; StackTrace Correlator</h2>
            <p class="text-xs text-slate-400">Diagnoses .NET, Node/TS, SQL Server &amp; PostgreSQL errors, correlates local source frames, and generates defensive fixes &amp; unit tests.</p>
          </div>
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" id="autopsy-preset" class="btn-preset px-3.5 py-2 rounded-lg text-xs font-bold">Load Enterprise Preset</button>
            <button type="button" id="autopsy-preset-nullref" class="px-3 py-2 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700">NullRef Preset</button>
            <button type="button" id="autopsy-run" class="btn-primary px-4 py-2 rounded-lg text-xs">Perform Autopsy</button>
          </div>
        </div>
        <div id="autopsy-error" class="hidden rounded-xl p-3 bg-rose-950/50 border border-rose-500/40"></div>
        <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div class="md:col-span-2">
            <label for="autopsy-root" class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Project Root for Source Correlation (optional)</label>
            <input id="autopsy-root" type="text" placeholder="C:\\path\\to\\service-repo" class="cyber-input w-full rounded-lg px-3 py-2 text-xs font-mono-code" />
          </div>
          <div>
            <label for="autopsy-radius" class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Context Radius (lines)</label>
            <input id="autopsy-radius" type="number" min="0" max="50" value="7" class="cyber-input w-full rounded-lg px-3 py-2 text-xs font-mono-code" />
          </div>
        </div>
        <div>
          <label for="autopsy-trace" class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Exception &amp; Stack Trace</label>
          <textarea id="autopsy-trace" rows="9" placeholder="Paste .NET SqlException / NullReferenceException / Node / Postgres stack trace..." class="cyber-input w-full rounded-xl p-3.5 text-xs font-mono-code leading-relaxed"></textarea>
        </div>
      </div>
      <div id="autopsy-results" class="space-y-4">
        <div class="cyber-panel rounded-xl p-6 text-center text-xs text-slate-400">Click <strong class="text-amber-300">Load Enterprise Preset</strong> and <strong class="text-cyan-300">Perform Autopsy</strong> to extract SQL diagnostics, defensive fixes, and unit tests.</div>
      </div>
    </section>
  </main>

  <script>${clientScript}</script>
</body>
</html>`;
}

export async function startWebStudio(
  options?: WebStudioOptions
): Promise<WebStudioHandle> {
  const host = options?.host?.trim() || DEFAULT_HOST;
  const requestedPort = options?.port ?? DEFAULT_PORT;

  if (
    typeof requestedPort !== "number" ||
    !Number.isInteger(requestedPort) ||
    requestedPort < 0 ||
    requestedPort > 65535
  ) {
    throw new RangeError(
      `Invalid port number: ${String(requestedPort)}. Expected integer between 0 and 65535.`
    );
  }

  const cachedHtml = buildStudioHtml();
  let boundPort = requestedPort;

  const server = http.createServer((req, res) => {
    void handleRequest(req, res, cachedHtml, host, boundPort).catch((err) => {
      const detail = err instanceof Error ? (err.stack ?? err.message) : String(err);
      process.stderr.write(`[dev-cortex-studio] Unhandled server error: ${detail}\n`);
      sendJson(res, 500, { error: "Internal server error." });
    });
  });

  server.headersTimeout = 15_000;
  server.requestTimeout = 30_000;

  await new Promise<void>((resolve, reject) => {
    const onStartupError = (err: Error): void => {
      server.removeListener("listening", onListening);
      reject(err);
    };
    const onListening = (): void => {
      server.removeListener("error", onStartupError);
      const addr = server.address();
      if (addr && typeof addr === "object") {
        boundPort = addr.port;
      }
      resolve();
    };
    server.once("error", onStartupError);
    server.once("listening", onListening);
    server.listen(requestedPort, host);
  });

  const address = server.address();
  boundPort = address && typeof address === "object" ? address.port : boundPort;
  const displayHost =
    host === "0.0.0.0" || host === "::" ? "127.0.0.1" : host;
  const formattedHost = displayHost.includes(":")
    ? `[${displayHost}]`
    : displayHost;
  const url = `http://${formattedHost}:${boundPort}`;

  let closed = false;
  const close = (): Promise<void> => {
    if (closed || !server.listening) {
      closed = true;
      return Promise.resolve();
    }
    closed = true;
    return new Promise<void>((resolve, reject) => {
      server.close((err) => {
        if (err) {
          reject(err);
          return;
        }
        resolve();
      });
      if (typeof server.closeIdleConnections === "function") {
        server.closeIdleConnections();
      }
      if (typeof server.closeAllConnections === "function") {
        server.closeAllConnections();
      }
    });
  };

  return { server, url, port: boundPort, close };
}
