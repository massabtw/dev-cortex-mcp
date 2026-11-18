# dev-cortex-mcp

**Enterprise Developer Cortex — MCP Server, Global CLI (`dev-cortex`) & Local Web Studio Workbench**

> **Português / English** — Documentação bilíngue completa / Complete bilingual documentation.

---

## 1. Visão Geral / Overview

### 🇧🇷 Português
O **`dev-cortex-mcp`** é uma suíte de engenharia corporativa projetada para pipelines full-stack **.NET 8 (Dapper / SQL Server / PostgreSQL) + TypeScript / Zod / ERP**, composta por três interfaces integradas alimentadas pelos mesmos 5 motores determinísticos:

1. **Servidor MCP (Stdio)** (`dist/index.js`): expõe 5 ferramentas (`cortex_*`) para agentes de IA (Antigravity, Cursor, VS Code Copilot, Claude).
2. **CLI Global (`dev-cortex`)** (`dist/cli.js`): automação via terminal e CI/CD (`init`, `pr`, `forge`, `sql`, `contract`, `autopsy`, `studio`).
3. **Web Studio Local** (`http://127.0.0.1:4321` / `http://localhost:4321`): workbench visual dark-mode com presets corporativos em 1 clique, medidores de score (0–100) e botões de cópia rápida.

**Os 5 Motores Corporativos:**
- **PR Gatekeeper**: audita diffs Git unificados para 8 categorias de defeitos (`N_PLUS_ONE_IN_LOOP`, `RAW_SQL_INTERPOLATION`, `SWALLOWED_EXCEPTIONS`, `HARDCODED_SECRETS`, `SYNC_OVER_ASYNC_OR_UNAWAITED`, `MISSING_CANCELLATION_TOKEN`, `ERP_STRING_OVERFLOW_RISK`, `UNBOUNDED_SELECT_OR_MISSING_DISPOSE`) e gera Markdown executivo de PR.
- **Polyglot Forge**: converte JSON (objeto/array com aninhamento recursivo) ou SQL `CREATE TABLE` DDL em 5 artefatos sincronizados: C# `.NET 8` Records, Dapper Repository (`IDbConnection` + `DynamicParameters` + `CommandDefinition`), ERP Sanitizer (`RegexOptions.Compiled` + truncamento seguro), TypeScript + Zod v4 e DDL PostgreSQL/SQL Server.
- **SQL Surgeon**: detecta predicados Non-SARGable (`UPPER()`, `LOWER()`, `YEAR()`, `MONTH()`, `CAST()`, `CONVERT()`, `COALESCE()`, `ISNULL()`, aritmética em coluna), `SELECT *`, `LIKE '%...'` e subqueries `NOT IN`, reescreve consultas para forma SARGable e gera scripts `CREATE INDEX` compostos ordenados por seletividade (`EQUALITY -> JOIN -> RANGE -> SORT`).
- **Contract Guard**: detecta drift entre contratos C# (records posicionais, classes/propriedades, `[JsonPropertyName]`) ou JSON e interfaces/types TypeScript ou JSON, gerando score de compatibilidade e patches sincronizados.
- **Error Autopsy**: analisa stack traces .NET, Node.js/TypeScript, SQL Server (ex.: `8152`, `2627`, `2601`, `547`, `515`, `1205`) e PostgreSQL (ex.: `23505`, `22001`), correlaciona frames a arquivos locais no disco, extrai contexto de código, sugere correção defensiva e gera teste unitário (`xUnit` ou `Vitest`).

### 🇺🇸 English
**`dev-cortex-mcp`** is an enterprise developer engineering suite tailored for **.NET 8 (Dapper / SQL Server / PostgreSQL) + TypeScript / Zod / ERP** stacks, exposing three integrated interfaces over the same 5 deterministic engines:

1. **MCP Server (Stdio)** (`dist/index.js`): exposes 5 `cortex_*` tools for AI coding agents (Antigravity, Cursor, VS Code Copilot, Claude).
2. **Global CLI (`dev-cortex`)** (`dist/cli.js`): terminal & CI/CD automation (`init`, `pr`, `forge`, `sql`, `contract`, `autopsy`, `studio`).
3. **Local Web Studio** (`http://127.0.0.1:4321` / `http://localhost:4321`): self-contained dark-mode workbench with 1-click Enterprise Presets, 0–100 score gauges, and 1-click copy buttons.

---

## 2. Quickstart / Início Rápido

> **Pré-requisitos / Prerequisites:** Node.js >= 20, npm.

```bash
# 1. Instalar dependências / Install dependencies
npm install

# 2. Compilar TypeScript -> dist/ / Build TypeScript -> dist/
npm run build

# 3. Registrar o comando global `dev-cortex` / Register global `dev-cortex` CLI
npm link

# 4. Executar a suíte de verificação dos 5 motores / Run the 5-engine verification suite
npm test
# ou / or:
npx tsx test-runner.ts
```

Após `npm link` / After `npm link`:
```bash
dev-cortex --help
```

---

## 3. Usando `dev-cortex init` junto com `token-diet` / Using `dev-cortex init` Alongside `token-diet`

### 🇧🇷 Português
O comando `dev-cortex init [targetDir]` foi projetado para conviver **de forma não destrutiva** com o **`token-diet`** (ou outros servidores MCP e regras personalizadas):

- **`.vscode/mcp.json`**: lê o JSON existente e faz merge da chave `"dev-cortex"` dentro de `servers` e/ou `mcpServers` (criando `servers` apenas se nenhum dos dois existir), **preservando intacto `"token-diet"`** e demais servidores.
- **`.antigravityrules` e `.cursorrules`**: insere ou atualiza apenas o bloco delimitado `<!-- DEV-CORTEX-MCP:START -->` ... `<!-- DEV-CORTEX-MCP:END -->`, mantendo integralmente todas as regras existentes do `token-diet` e regras customizadas do projeto.

### 🇺🇸 English
`dev-cortex init [targetDir]` merges **non-destructively** alongside **`token-diet`** (and any other MCP servers or custom workspace rules):

- **`.vscode/mcp.json`**: reads existing JSON and merges `"dev-cortex"` into `servers` and/or `mcpServers` (creating `servers` only if neither exists), **preserving `"token-diet"`** and existing entries.
- **`.antigravityrules` and `.cursorrules`**: appends or updates only the delimited `<!-- DEV-CORTEX-MCP:START -->` ... `<!-- DEV-CORTEX-MCP:END -->` section, keeping all existing `token-diet` and custom project rules intact.

#### Fluxo recomendado / Recommended setup order

```bash
cd /path/to/your-project
token-diet init
dev-cortex init
```

#### Exemplo de `.vscode/mcp.json` mesclado / Merged `.vscode/mcp.json` example

```json
{
  "servers": {
    "token-diet": {
      "command": "node",
      "args": [
        "C:/Users/<user>/.gemini/antigravity/scratch/token-diet-mcp/dist/index.js"
      ]
    },
    "dev-cortex": {
      "command": "node",
      "args": [
        "C:/Users/<user>/.gemini/antigravity/scratch/dev-cortex-mcp/dist/index.js"
      ]
    }
  }
}
```

#### Exemplo de `.antigravityrules` / `.cursorrules` mesclado / Merged rules example

```markdown
# Token Diet MCP — Workspace Rules
(regras existentes do token-diet preservadas / existing token-diet rules preserved)

<!-- DEV-CORTEX-MCP:START -->
## Dev Cortex MCP — Engineering Guardrails & Automation

This project has **dev-cortex** configured in `.vscode/mcp.json`. Use these 5 `cortex_*` MCP tools alongside any existing workspace rules (including `token-diet`):

- **`cortex_pr_gatekeeper`**: Audit unified git diffs before opening or merging a PR for 8 high-risk patterns (`N_PLUS_ONE_IN_LOOP`, `RAW_SQL_INTERPOLATION`, `SWALLOWED_EXCEPTIONS`, `HARDCODED_SECRETS`, `SYNC_OVER_ASYNC_OR_UNAWAITED`, `MISSING_CANCELLATION_TOKEN`, `ERP_STRING_OVERFLOW_RISK`, `UNBOUNDED_SELECT_OR_MISSING_DISPOSE`) and generate an Executive PR Markdown summary.
- **`cortex_polyglot_forge`**: Convert JSON payloads or SQL `CREATE TABLE` DDL into synchronized .NET 8 immutable records, Dapper repositories (`IDbConnection` + `DynamicParameters` + `CommandDefinition`), ERP string sanitizers, TypeScript + Zod v4 schemas, and PostgreSQL/SQL Server DDL.
- **`cortex_sql_surgeon`**: Analyze SQL queries for Non-SARGable predicates (`YEAR()`, `UPPER()`, `CAST()`, `COALESCE()`), `SELECT *`, and leading-wildcard `LIKE '%...'`; produce SARGable rewrites and selectivity-ordered composite `CREATE INDEX` scripts.
- **`cortex_contract_guard`**: Detect schema drift (missing fields, type mismatches, nullability drift) between backend C# records/classes (`[JsonPropertyName]`) and frontend TypeScript interfaces or JSON payloads, and generate synchronization patches.
- **`cortex_error_autopsy`**: Parse .NET, Node.js/TypeScript, SQL Server, and PostgreSQL stack traces, correlate frames to local source files, extract suspicious expressions, and synthesize a defensive fix plus an xUnit or Vitest unit test.
<!-- DEV-CORTEX-MCP:END -->
```

---

## 4. Referência da CLI / CLI Reference (`dev-cortex`)

| Comando / Command | Descrição (PT / EN) | Opções / Options |
| --- | --- | --- |
| `dev-cortex init [targetDir]` | Mescla `dev-cortex` em `.vscode/mcp.json` e blocos delimitados em `.antigravityrules` e `.cursorrules`. / Merges `dev-cortex` into `.vscode/mcp.json` and delimited blocks in `.antigravityrules` & `.cursorrules`. | `[targetDir]` (default: cwd) |
| `dev-cortex pr [targetDir]` | Audita diff Git (ou arquivo/`-` stdin) e gera PR Markdown executivo. / Audits Git diff (or file/`-` stdin) and generates executive PR Markdown. | `--diff <file>`, `--staged`, `--base <branch>`, `--strict` (exit 1 if `BLOCKED`), `--json` |
| `dev-cortex forge <inputFile>` | Gera os 5 artefatos (C# Records, Dapper Repo, ERP Sanitizer, TS+Zod, SQL DDL) a partir de JSON ou SQL DDL (`-` para stdin). / Generates all 5 artifacts from JSON or SQL DDL (`-` for stdin). | `--name <EntityName>`, `--max-len <number>`, `--dialect <postgres\|sqlserver\|both>` (default: `both`), `--out-dir <dir>`, `--json` |
| `dev-cortex sql <queryOrFile>` | Analisa query SQL (caminho de arquivo, string SQL ou `-` stdin), reescreve Non-SARGables e recomenda índices. / Analyzes SQL query (file, raw SQL string, or `-` stdin), rewrites Non-SARGable predicates & recommends indexes. | `--dialect <postgres\|sqlserver\|auto>` (default: `auto`), `--json` |
| `dev-cortex contract <csharpFile> <tsFile>` | Compara contrato backend (`.cs`/`.json`) vs frontend (`.ts`/`.tsx`/`.json`) e gera patches. / Compares backend contract vs frontend contract and outputs sync patches. | `--json` |
| `dev-cortex autopsy <stackTraceOrFile>` | Diagnostica stack trace (.NET/Node/SQL), correlaciona com código local, sugere fix defensivo e teste (`xUnit`/`Vitest`). / Diagnoses stack trace, correlates local files, generates defensive fix & unit test. | `--root <projectRoot>`, `--radius <number>`, `--json` |
| `dev-cortex studio` | Inicia o servidor local do Web Studio. / Starts the local Web Studio server. | `--port <number>` (default: `4321`), `--no-open` |

### Exemplos de uso da CLI / CLI Usage Examples

```bash
# Auditar alterações staged com falha em CI caso BLOCKED / Audit staged changes strictly
dev-cortex pr --staged --strict

# Auditar diff de um arquivo / Audit a diff file
dev-cortex pr --diff changes.patch

# Gerar código poliglota e gravar os 5 arquivos / Forge polyglot code & write 5 files
dev-cortex forge ./samples/product.json --name ErpProduct --max-len 60 --dialect both --out-dir ./generated

# Otimizar consulta SQL / Optimize a SQL query
dev-cortex sql "SELECT * FROM orders o WHERE YEAR(o.created_at) = 2026 ORDER BY o.total_amount DESC"

# Verificar drift C# <-> TypeScript / Check C# <-> TS contract drift
dev-cortex contract ./Backend/OrderDto.cs ./Frontend/order.ts

# Autópsia de stack trace correlacionada ao repositório / Stack trace autopsy against repo root
dev-cortex autopsy ./crash.log --root . --radius 7

# Iniciar Web Studio sem abrir navegador automaticamente / Start Web Studio headless
dev-cortex studio --port 4321 --no-open
```

---

## 5. Referência das Ferramentas MCP / MCP Tools Reference

O servidor MCP (`node dist/index.js` via Stdio) registra as 5 ferramentas abaixo (todas `readOnlyHint: true`):

### 1. `cortex_pr_gatekeeper`
- **Função / Purpose:** Audita diffs Git unificados contra 8 padrões corporativos de risco (`N_PLUS_ONE_IN_LOOP`, `RAW_SQL_INTERPOLATION`, `SWALLOWED_EXCEPTIONS`, `HARDCODED_SECRETS`, `SYNC_OVER_ASYNC_OR_UNAWAITED`, `MISSING_CANCELLATION_TOKEN`, `ERP_STRING_OVERFLOW_RISK`, `UNBOUNDED_SELECT_OR_MISSING_DISPOSE`).
- **Parâmetros / Parameters:**
  - `targetDir?: string` — Diretório do repositório Git (quando `diffText` é omitido).
  - `diffText?: string` — Texto de diff unificado bruto (tem precedência sobre execução do `git diff`).
  - `stagedOnly?: boolean` — Auditar apenas `git diff --cached`.
  - `baseBranch?: string` — Branch base para `git diff <baseBranch>...HEAD`.
- **Retorno / Output:** Score (0–100), status (`READY` | `NEEDS_WORK` | `BLOCKED`), resumo por camadas, lista priorizada de findings e `prMarkdown` completo (camadas, riscos, checklist e rollback).

### 2. `cortex_polyglot_forge`
- **Função / Purpose:** Converte JSON (objeto único ou array de objetos) ou SQL `CREATE TABLE` DDL (PostgreSQL / SQL Server) nos 5 artefatos sincronizados.
- **Parâmetros / Parameters:**
  - `inputSource: string` *(obrigatório / required)* — Payload JSON ou DDL SQL.
  - `entityName?: string` — Nome PascalCase da entidade (inferido do SQL ou `"GeneratedEntity"`).
  - `maxStringLengthDefault?: number` (`1..65535`, default `60`) — Limite padrão de strings e truncamento ERP.
  - `namespace?: string` — Namespace .NET para C# Records, Repository e Sanitizer.
  - `dialect?: "postgres" | "sqlserver" | "both"` (default `"both"`).
- **Retorno / Output:** `csharpRecords`, `dapperRepository`, `erpSanitizer`, `typescriptZod` e `sqlDdl`.

### 3. `cortex_sql_surgeon`
- **Função / Purpose:** Detecta armadilhas Non-SARGable, `SELECT *`, `LIKE '%...'`, `NOT IN (SELECT ...)`, `OR` entre colunas diferentes e falta de paginação; reescreve a query e gera DDL de índices.
- **Parâmetros / Parameters:**
  - `query: string` *(obrigatório / required)* — Consulta SQL (ou múltiplas declarações separadas por `;`).
  - `dialect?: "postgres" | "sqlserver" | "auto"` (default `"auto"`).
- **Retorno / Output:** `detectedDialect`, `healthScore` (0–100), `tablesDetected`, `issues`, `rewrittenQuery` SARGable, `recommendedIndexes` e `indexScript` (`CREATE INDEX` ordenados `EQUALITY -> JOIN -> RANGE -> SORT`).

### 4. `cortex_contract_guard`
- **Função / Purpose:** Compara contratos Backend C# (records posicionais, classes/propriedades, `[JsonPropertyName]`) ou JSON contra Frontend TypeScript (`interface`/`type`) ou JSON/JSON Schema.
- **Parâmetros / Parameters:**
  - `backendSource: string` *(obrigatório / required)* — Definição C# ou JSON.
  - `frontendSource: string` *(obrigatório / required)* — Definição TypeScript ou JSON.
  - `backendFormat?: "auto" | "csharp" | "typescript" | "json"` (default `"auto"`).
  - `frontendFormat?: "auto" | "csharp" | "typescript" | "json"` (default `"auto"`).
- **Retorno / Output:** `compatible`, `compatibilityScore` (0–100), `mismatches` (`TYPE_MISMATCH`, `MISSING_IN_FRONTEND`, `MISSING_IN_BACKEND`, `NULLABILITY_MISMATCH`) e patches (`typescriptInterface`, `csharpRecord`, `unifiedDiffSummary`).

### 5. `cortex_error_autopsy`
- **Função / Purpose:** Faz autópsia de stack traces .NET, Node.js/TypeScript, SQL Server e PostgreSQL, resolve arquivos locais, extrai contexto ao redor da linha de falha e sintetiza correção e teste unitário.
- **Parâmetros / Parameters:**
  - `stackTrace: string` *(obrigatório / required)* — Mensagem de exceção e stack trace bruto.
  - `projectRoot?: string` — Raiz local do projeto para correlação de arquivos.
  - `contextRadius?: number` (`0..50`, default `7`) — Quantidade de linhas antes e depois da linha do erro.
- **Retorno / Output:** `runtime`, `exceptionType`, `sqlErrorCode` / `sqlDiagnosis`, `primaryFrame`, `codeContext` (com marcador `>>>`), `suspiciousExpressions`, `rootCause`, `defensiveFix` e `unitTestSuggestion` (`xUnit` ou `Vitest`).

---

## 6. Web Studio Workbench (`http://localhost:4321`)

### 🇧🇷 Português
Inicie o workbench local com:
```bash
npm run studio
# ou / or:
dev-cortex studio --port 4321
```
Acesse **`http://127.0.0.1:4321`** (ou **`http://localhost:4321`**) no navegador.

**Recursos da Interface (Cyber-Engineering Dark):**
- **5 abas interativas**: *PR Gatekeeper*, *Polyglot Forge*, *SQL Surgeon*, *Contract Guard C#<->TS* e *Error Autopsy*.
- **Botão "Load Enterprise Preset" em cada aba**: preenche em 1 clique cenários reais de produção (diff Dapper com N+1/SQLi/catch vazio; JSON ERP com `decimal`/datas/arrays; SQL lento com `SELECT *` + `UPPER` + `YEAR`; `OrderDto` com drift `decimal` vs `string`; stack trace `.NET SqlException 8152`).
- **Indicadores visuais**: badge/gauge de Score (0–100) com código de cores (verde/âmbar/vermelho) e tags de severidade (`CRITICAL`, `HIGH`, `MEDIUM`).
- **Botões "Copy" em 1 clique** em todos os artefatos gerados (PR Markdown, C# Records, Dapper Repo, ERP Sanitizer, TS+Zod, SQL DDL, Rewritten SQL, Index DDL, Patches, Defensive Fix e Unit Test).

**Endpoints REST da API Local (limite de payload JSON: 2 MB):**
- `GET /api/health` → `{ ok: true, service: "dev-cortex-studio" }`
- `POST /api/pr-audit` → `auditPrDiff(...)`
- `POST /api/forge` → `forgePolyglotArtifacts(...)`
- `POST /api/sql-surgeon` → `analyzeSqlQuery(...)`
- `POST /api/contract-guard` → `compareContracts(...)`
- `POST /api/autopsy` → `performErrorAutopsy(...)`

### 🇺🇸 English
Launch the local workbench with:
```bash
npm run studio
# or:
dev-cortex studio --port 4321
```
Open **`http://127.0.0.1:4321`** (or **`http://localhost:4321`**) in your browser.

**Workbench Features (Cyber-Engineering Dark theme):**
- **5 Interactive Tabs**: *PR Gatekeeper*, *Polyglot Forge*, *SQL Surgeon*, *Contract Guard C#<->TS*, and *Error Autopsy*.
- **1-Click "Load Enterprise Preset"** per tab to populate realistic production inputs immediately.
- **Visual Score Gauges (0–100)** with color-coded status (green/amber/red) and severity badges (`CRITICAL`, `HIGH`, `MEDIUM`).
- **1-Click "Copy" Buttons** on every generated artifact and code snippet.

**Local REST API Endpoints (2 MB JSON body limit):**
- `GET /api/health` → `{ ok: true, service: "dev-cortex-studio" }`
- `POST /api/pr-audit` → `auditPrDiff(...)`
- `POST /api/forge` → `forgePolyglotArtifacts(...)`
- `POST /api/sql-surgeon` → `analyzeSqlQuery(...)`
- `POST /api/contract-guard` → `compareContracts(...)`
- `POST /api/autopsy` → `performErrorAutopsy(...)`
