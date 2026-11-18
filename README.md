# dev-cortex-mcp

**Enterprise Developer Cortex — Servidor MCP, CLI Global (`dev-cortex`) e Web Studio Local**

Suíte de engenharia corporativa para stacks Full-Stack **.NET 8 (C# / Dapper / SQL Server / PostgreSQL) + TypeScript / Next.js / Zod / ERP**, composta por três interfaces integradas sobre os mesmos 5 motores determinísticos:

1. **Servidor MCP (Stdio)** (`dist/index.js`): expõe 5 ferramentas (`cortex_*`) para agentes de IA (Antigravity, Cursor, VS Code Copilot e Claude Code).
2. **CLI Global (`dev-cortex`)** (`dist/cli.js`): automação de terminal e pipelines de CI/CD (`init`, `pr`, `forge`, `sql`, `contract`, `autopsy`, `studio`).
3. **Web Studio Local** (`http://127.0.0.1:4321` / `http://localhost:4321`): workbench visual dark-mode com presets corporativos em 1 clique, medidores de score (0–100) e botões de cópia rápida.

---

## 1. Os 5 Motores Corporativos

- **PR Gatekeeper (`prGatekeeper`)**: analisa diffs Git unificados (`git diff` ou `diffText`), detecta 8 categorias de risco corporativo (`N_PLUS_ONE_IN_LOOP`, `RAW_SQL_INTERPOLATION`, `SWALLOWED_EXCEPTIONS`, `HARDCODED_SECRETS`, `SYNC_OVER_ASYNC_OR_UNAWAITED`, `MISSING_CANCELLATION_TOKEN`, `ERP_STRING_OVERFLOW_RISK`, `UNBOUNDED_SELECT_OR_MISSING_DISPOSE`), calcula o **PR Readiness Score (0–100)** com status (`READY` / `NEEDS_WORK` / `BLOCKED`) e gera o Markdown executivo do Pull Request (resumo por camadas, riscos, checklist de deploy/banco e plano de rollback).
- **Polyglot Forge (`polyglotForge`)**: recebe JSON complexo (objeto ou array, com inferência recursiva para objetos aninhados e arrays) ou script `CREATE TABLE` DDL (PostgreSQL / SQL Server) e gera 5 artefatos sincronizados:
  1. C# `.NET 8` Entity & DTO Records com `[JsonPropertyName]` e nulabilidade correta;
  2. Repositório Dapper completo (`I<Entity>Repository` + `<Entity>Repository` com `IDbConnection`, `DynamicParameters` e `CommandDefinition`);
  3. Sanitizador & Validador ERP em C# com `RegexOptions.Compiled`, normalização de acentos e truncamento seguro por tamanho máximo de coluna;
  4. Interfaces TypeScript + Schemas de validação **Zod**;
  5. Script SQL `CREATE TABLE` DDL para PostgreSQL e/ou SQL Server.
- **SQL Surgeon (`sqlSurgeon`)**: analisa queries SQL complexas (`JOIN`, CTEs, subqueries, `GROUP BY`, `ORDER BY`) para PostgreSQL e SQL Server, identifica predicados Non-SARGable (`UPPER()`, `LOWER()`, `YEAR()`, `MONTH()`, `CAST()`, `CONVERT()`, `COALESCE()`, `ISNULL()`, aritmética em coluna), `SELECT *`, `LIKE '%...'`, `NOT IN (SELECT ...)` e ausência de paginação; reescreve condições para forma SARGable e gera scripts `CREATE INDEX` compostos ordenados por seletividade (`EQUALITY -> JOIN -> RANGE -> SORT`).
- **Contract Guard (`contractGuard`)**: compara contratos do Backend (C# `record` posicional, classes/propriedades, `[JsonPropertyName]` ou JSON) contra contratos do Frontend (interfaces/types TypeScript ou JSON), detecta campos ausentes, divergências de tipo (`decimal` vs `string`) e divergências de nulabilidade, e gera os patches exatos de sincronização.
- **Error Autopsy (`errorAutopsy`)**: faz parse de stack traces `.NET`, `Node.js/TypeScript`, `SqlException` (ex.: `8152`, `2627`, `2601`, `547`, `515`, `1205`, `208`) e `PostgresException` (ex.: `23505`, `23503`, `23502`, `22001`, `42P01`, `42703`), localiza automaticamente o arquivo no repositório local extraindo as linhas ao redor da falha, aponta expressões suspeitas, explica a causa-raiz, sugere correção defensiva e gera teste unitário (`xUnit` ou `Vitest`).

---

## 2. Instalação e Início Rápido

> **Pré-requisitos:** Node.js >= 20 e npm.

```bash
# 1. Instalar dependências
npm install --no-audit --no-fund

# 2. Compilar TypeScript -> dist/
npm run build

# 3. Registrar o comando global `dev-cortex`
npm link

# 4. Rodar a suíte de testes automatizados dos 5 motores
npm test
# ou diretamente:
npx tsx test-runner.ts
```

Para confirmar que o comando global foi registrado corretamente:

```bash
dev-cortex --help
```

---

## 3. Como usar junto com o `token-diet`

O **`dev-cortex-mcp`** foi projetado para trabalhar em **parceria complementar** com o **`token-diet`** (`token-diet-mcp`):

| Servidor MCP | Papel no Projeto | Principais Ferramentas |
| --- | --- | --- |
| **`token-diet`** | **Economia de contexto e leitura cirúrgica** (reduz tokens de entrada e limpa logs ruidosos) | `diet_project_memory`, `diet_read_skeleton`, `diet_read_symbol`, `diet_compress_file`, `diet_smart_exec`, `diet_token_report` |
| **`dev-cortex`** | **Auditoria, geração poliglota e diagnóstico avançado** (.NET / Dapper / SQL / TS / Erros) | `cortex_pr_gatekeeper`, `cortex_polyglot_forge`, `cortex_sql_surgeon`, `cortex_contract_guard`, `cortex_error_autopsy` |

### 3.1. Configuração conjunta em qualquer projeto

O comando `dev-cortex init [targetDir]` realiza um **merge não destrutivo** — ele nunca sobrescreve o `token-diet` nem regras personalizadas já existentes no projeto:

1. Em **`.vscode/mcp.json`**: lê o JSON atual e adiciona/atualiza apenas a chave `"dev-cortex"` dentro de `servers` e/ou `mcpServers` (criando `servers` apenas se nenhuma das duas chaves existir), **mantendo `"token-diet"` intacto**.
2. Em **`.antigravityrules`** e **`.cursorrules`**: insere ou atualiza apenas o bloco delimitado por `<!-- DEV-CORTEX-MCP:START -->` e `<!-- DEV-CORTEX-MCP:END -->`, **preservando integralmente as regras do `token-diet`** acima ou abaixo dele.

#### Ordem recomendada de inicialização no seu projeto alvo:

```bash
cd C:\caminho\para\seu-projeto

# 1. Configura regras e MCP do token-diet (.vscode/mcp.json, .antigravityrules, .cursorrules, CLAUDE.md)
token-diet init

# 2. Faz o merge seguro do dev-cortex ao lado do token-diet sem sobrescrevê-lo
dev-cortex init
```

*(A ordem também pode ser invertida — se o `dev-cortex init` já tiver criado o arquivo, você pode executá-lo novamente depois caso outro setup sobrescreva `.antigravityrules` ou `.cursorrules`, pois o bloco delimitado é idempotente.)*

#### Exemplo de `.vscode/mcp.json` após rodar os dois comandos:

```json
{
  "servers": {
    "token-diet": {
      "command": "node",
      "args": [
        "C:\\Users\\seu-usuario\\.gemini\\antigravity\\scratch\\token-diet-mcp\\dist\\index.js"
      ]
    },
    "dev-cortex": {
      "command": "node",
      "args": [
        "C:\\Users\\seu-usuario\\.gemini\\antigravity\\scratch\\dev-cortex-mcp\\dist\\index.js"
      ]
    }
  }
}
```

#### Exemplo de `.antigravityrules` / `.cursorrules` mesclado:

```markdown
# Token Diet MCP — Regras Obrigatórias para Antigravity Pro
... (todas as regras 1 a 6 do token-diet preservadas integralmente) ...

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

### 3.2. Fluxo prático no dia a dia (IA + Terminal)

Ao trabalhar em uma feature ou correção usando os dois servidores MCP juntos no Antigravity, Cursor ou VS Code:

1. **Mapa inicial barato (`token-diet`)**: o agente começa chamando `diet_project_memory` (`action="read"`) para carregar stack e arquivos-chave em poucos tokens.
2. **Leitura cirúrgica (`token-diet`)**: em vez de ler arquivos inteiros, o agente usa `diet_read_skeleton` e `diet_read_symbol` (ou `diet_compress_file` em JSONs/dumps SQL grandes) para pegar apenas os DTOs C# e interfaces TS necessários.
3. **Geração e validação de contrato (`dev-cortex`)**:
   - Nova entidade/integração ERP? Usa `cortex_polyglot_forge` para gerar C# Record + Dapper + Sanitizer + TS/Zod + DDL sincronizados.
   - Alterou um DTO no backend ou interface no frontend? Usa `cortex_contract_guard` comparando os trechos extraídos pelo `token-diet` para impedir divergência de tipos/nulabilidade em runtime.
   - Escreveu ou alterou query SQL? Usa `cortex_sql_surgeon` para eliminar predicados Non-SARGable e gerar índices compostos ideais.
4. **Build, testes e autópsia de falhas (`token-diet` + `dev-cortex`)**:
   - Executa build/testes via `diet_smart_exec` (suprimindo logs verdes e mantendo só erros reais).
   - Se ocorrer exceção ou erro de banco (`SqlException 8152`, `NullReferenceException`, erro Postgres `23505`, etc.), passa o log para `cortex_error_autopsy` localizar o arquivo/linha no projeto, diagnosticar a causa-raiz e sugerir correção + teste `xUnit`/`Vitest`.
5. **Auditoria pré-PR (`dev-cortex`)**: antes de abrir o PR, executa `cortex_pr_gatekeeper` (ou `dev-cortex pr --staged --strict` no terminal/CI) para checar N+1, SQL injection, secrets, `.Result`, `CancellationToken` e overflow ERP, já gerando a descrição executiva do PR.
6. **Auditoria de economia (`token-diet`)**: ao final da sessão, `diet_token_report` ou `token-diet stats` mostra o total de tokens economizados.

---

## 4. Referência da CLI Global (`dev-cortex`)

| Comando | Descrição | Opções |
| --- | --- | --- |
| `dev-cortex init [targetDir]` | Mescla `"dev-cortex"` em `.vscode/mcp.json` e blocos delimitados em `.antigravityrules` e `.cursorrules` (preservando `token-diet`). | `[targetDir]` (padrão: diretório atual) |
| `dev-cortex pr [targetDir]` | Audita diff Git (ou arquivo/`-` via stdin) para riscos corporativos e gera Markdown executivo de PR. | `--diff <file>`, `--staged`, `--base <branch>`, `--strict` (sai com código 1 se `BLOCKED`), `--json` |
| `dev-cortex forge <inputFile>` | Gera os 5 artefatos (C# Records, Dapper Repo, ERP Sanitizer, TS+Zod, SQL DDL) a partir de arquivo JSON ou SQL DDL (`-` para stdin). | `--name <EntityName>`, `--namespace <namespace>`, `--max-len <number>`, `--dialect <postgres\|sqlserver\|both>` (padrão: `both`), `--out-dir <dir>`, `--json` |
| `dev-cortex sql <queryOrFile>` | Analisa query SQL (caminho de arquivo, string SQL direta ou `-` stdin), reescreve Non-SARGables e gera índices. | `--dialect <postgres\|sqlserver\|auto>` (padrão: `auto`), `--json` |
| `dev-cortex contract <csharpFile> <tsFile>` | Compara contrato backend (`.cs`/`.json`) vs frontend (`.ts`/`.tsx`/`.json`) apontando drift e patches. | `--json` |
| `dev-cortex autopsy <stackTraceOrFile>` | Analisa stack trace (.NET/Node/SQL), correlaciona com código local e sugere correção defensiva + teste (`xUnit`/`Vitest`). | `--root <projectRoot>`, `--radius <number>`, `--json` |
| `dev-cortex studio` | Inicia o servidor web local do Dev Cortex Studio. | `--port <number>` (padrão: `4321`), `--no-open` |

### Exemplos rápidos de terminal

```bash
# Auditar alterações em staging falhando no CI se houver risco BLOCKED
dev-cortex pr --staged --strict

# Auditar um arquivo .patch específico
dev-cortex pr --diff alteracoes.patch

# Gerar pacote completo (.NET 8 + Dapper + Sanitizer + TS/Zod + DDL) gravando em pasta
dev-cortex forge ./samples/produto.json --name ErpProduct --max-len 60 --dialect both --out-dir ./generated

# Otimizar query SQL direto pela linha de comando
dev-cortex sql "SELECT * FROM orders o WHERE YEAR(o.created_at) = 2026 ORDER BY o.total_amount DESC"

# Comparar DTO C# contra interface TypeScript
dev-cortex contract ./Backend/OrderDto.cs ./Frontend/order.ts

# Fazer autópsia de um log de crash correlacionando com a raiz do repositório
dev-cortex autopsy ./crash.log --root . --radius 7

# Subir o Web Studio local na porta 4321
dev-cortex studio --port 4321
```

---

## 5. Referência das Ferramentas MCP

O servidor MCP (`node dist/index.js` via Stdio) registra 5 ferramentas com validação Zod:

### 1. `cortex_pr_gatekeeper`
- **Objetivo:** Auditar diffs Git unificados contra 8 padrões corporativos (`N_PLUS_ONE_IN_LOOP`, `RAW_SQL_INTERPOLATION`, `SWALLOWED_EXCEPTIONS`, `HARDCODED_SECRETS`, `SYNC_OVER_ASYNC_OR_UNAWAITED`, `MISSING_CANCELLATION_TOKEN`, `ERP_STRING_OVERFLOW_RISK`, `UNBOUNDED_SELECT_OR_MISSING_DISPOSE`).
- **Parâmetros:** `targetDir?`, `diffText?`, `stagedOnly?`, `baseBranch?`.
- **Retorno:** `score` (0–100), `status` (`READY` | `NEEDS_WORK` | `BLOCKED`), resumo por camadas, lista detalhada de `findings` e `prMarkdown` executivo.

### 2. `cortex_polyglot_forge`
- **Objetivo:** Converter JSON (objeto ou array) ou SQL `CREATE TABLE` DDL nos 5 artefatos sincronizados.
- **Parâmetros:** `inputSource` *(obrigatório)*, `entityName?`, `maxStringLengthDefault?` (`1..65535`, padrão `60`), `namespace?`, `dialect?` (`"postgres" | "sqlserver" | "both"`).
- **Retorno:** `csharpRecords`, `dapperRepository`, `erpSanitizer`, `typescriptZod` e `sqlDdl`.

### 3. `cortex_sql_surgeon`
- **Objetivo:** Diagnosticar gargalos SQL (`SELECT *`, predicados Non-SARGable, `LIKE '%...'`, `NOT IN (SELECT ...)`, `OR` entre colunas distintas, ausência de `LIMIT`/`TOP`), reescrever em formato SARGable e gerar índices compostos.
- **Parâmetros:** `query` *(obrigatório)*, `dialect?` (`"postgres" | "sqlserver" | "auto"`).
- **Retorno:** `detectedDialect`, `healthScore` (0–100), `tablesDetected`, `issues`, `rewrittenQuery`, `recommendedIndexes` e `indexScript`.

### 4. `cortex_contract_guard`
- **Objetivo:** Detectar drift de contrato entre Backend (C# `record`/classe ou JSON) e Frontend (TypeScript `interface`/`type` ou JSON).
- **Parâmetros:** `backendSource` *(obrigatório)*, `frontendSource` *(obrigatório)*, `backendFormat?`, `frontendFormat?`.
- **Retorno:** `compatible`, `compatibilityScore` (0–100), `mismatches` (`MISSING_IN_FRONTEND`, `MISSING_IN_BACKEND`, `TYPE_MISMATCH`, `NULLABILITY_MISMATCH`) e patches (`typescriptInterface`, `csharpRecord`, `unifiedDiffSummary`).

### 5. `cortex_error_autopsy`
- **Objetivo:** Diagnosticar stack traces `.NET`, `Node.js/TypeScript`, `SQL Server` e `PostgreSQL`, correlacionando frames com arquivos locais.
- **Parâmetros:** `stackTrace` *(obrigatório)*, `projectRoot?`, `contextRadius?` (`0..50`, padrão `7`).
- **Retorno:** `runtime`, `exceptionType`, `sqlErrorCode`, `sqlDiagnosis`, `primaryFrame`, `codeContext` (com marcador `>>>`), `suspiciousExpressions`, `rootCause`, `defensiveFix` e `unitTestSuggestion` (`xUnit` ou `Vitest`).

---

## 6. Web Studio Workbench (`http://localhost:4321`)

Inicie o workbench visual localmente com:

```bash
npm run studio
# ou pelo comando global:
dev-cortex studio --port 4321
```

Acesse **`http://127.0.0.1:4321`** (ou **`http://localhost:4321`**) no navegador.

**Recursos da interface (Cyber-Engineering Dark):**
- **5 abas interativas**: *PR Gatekeeper*, *Polyglot Forge*, *SQL Surgeon*, *Contract Guard C#<->TS* e *Error Autopsy*;
- **Botão "Load Enterprise Preset" em cada aba**: preenche cenários corporativos realistas em 1 clique (diff Dapper com N+1/SQLi/catch vazio, JSON ERP com `decimal`/datas/arrays, SQL lento com `SELECT *` + `UPPER` + `YEAR`, `OrderDto` com drift `decimal` vs `string` e stack trace `.NET SqlException 8152`);
- **Indicadores visuais de score (0–100)** com cores por severidade e badges (`CRITICAL`, `HIGH`, `MEDIUM`);
- **Botões "Copy" em 1 clique** para todos os blocos de código, queries, índices, patches e testes gerados.

**Endpoints REST da API local (limite JSON: 2 MB):**
- `GET /api/health` → `{ ok: true, service: "dev-cortex-studio" }`
- `POST /api/pr-audit` → `auditPrDiff(...)`
- `POST /api/forge` → `forgePolyglotArtifacts(...)`
- `POST /api/sql-surgeon` → `analyzeSqlQuery(...)`
- `POST /api/contract-guard` → `compareContracts(...)`
- `POST /api/autopsy` → `performErrorAutopsy(...)`
