import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { auditPrDiff } from "./src/core/prGatekeeper.js";
import { forgePolyglotArtifacts } from "./src/core/polyglotForge.js";
import { analyzeSqlQuery } from "./src/core/sqlSurgeon.js";
import { compareContracts } from "./src/core/contractGuard.js";
import { performErrorAutopsy } from "./src/core/errorAutopsy.js";

function logPass(name: string, detail: string): void {
  console.log(`[PASS] ${name} -> ${detail}`);
}

function runTest1PrGatekeeper(): void {
  const dangerousDiff = [
    "diff --git a/src/Data/OrdersRepository.cs b/src/Data/OrdersRepository.cs",
    "index 1111111..2222222 100644",
    "--- a/src/Data/OrdersRepository.cs",
    "+++ b/src/Data/OrdersRepository.cs",
    "@@ -18,6 +18,20 @@ public sealed class OrdersRepository",
    "     public async Task LoadOrdersAsync(IDbConnection connection, IEnumerable<Guid> orderIds)",
    "     {",
    "+        try",
    "+        {",
    "+            foreach (var id in orderIds)",
    "+            {",
    '+                var rows = await connection.QueryAsync($"SELECT * FROM Orders WHERE Id = {id}");',
    "+            }",
    "+        }",
    "+        catch (Exception) {}",
    "     }",
  ].join("\n");

  const primaryResult = auditPrDiff({ diffText: dangerousDiff });
  const categories = new Set(primaryResult.findings.map((f) => f.category));

  assert.equal(categories.has("N_PLUS_ONE_IN_LOOP"), true, "Expected N_PLUS_ONE_IN_LOOP detection");
  assert.equal(categories.has("RAW_SQL_INTERPOLATION"), true, "Expected RAW_SQL_INTERPOLATION detection");
  assert.equal(categories.has("SWALLOWED_EXCEPTIONS"), true, "Expected SWALLOWED_EXCEPTIONS detection");
  assert.equal(categories.has("UNBOUNDED_SELECT_OR_MISSING_DISPOSE"), true, "Expected SELECT * detection");

  assert.ok(primaryResult.score < 100, `Expected score < 100, got ${primaryResult.score}`);
  assert.equal(primaryResult.status, "BLOCKED", `Expected BLOCKED status, got ${primaryResult.status}`);
  assert.ok(primaryResult.summary.criticalCount >= 2, "Expected >= 2 critical findings");
  assert.ok(primaryResult.summary.highCount >= 1, "Expected >= 1 high finding");
  assert.ok(primaryResult.layers.length >= 1, "Expected at least one architectural layer summary");

  assert.ok(primaryResult.prMarkdown.trim().length > 0, "Expected non-empty prMarkdown");
  assert.match(primaryResult.prMarkdown, /Risk Findings/i, "prMarkdown must include risk section");
  assert.match(primaryResult.prMarkdown, /Checklist/i, "prMarkdown must include checklist section");
  assert.match(primaryResult.prMarkdown, /Rollback/i, "prMarkdown must include rollback section");

  const extendedDiff = [
    "diff --git a/src/Api/ProductSyncController.cs b/src/Api/ProductSyncController.cs",
    "index 3333333..4444444 100644",
    "--- a/src/Api/ProductSyncController.cs",
    "+++ b/src/Api/ProductSyncController.cs",
    "@@ -10,4 +10,14 @@ public sealed class ProductSyncController",
    '+    private const string StripeApiKey = "sk-proj-1234567890abcdef1234567890abcdef";',
    "+    public async Task<IActionResult> Sync(ProductDto dto)",
    "+    {",
    "+        var existing = _repo.GetExistingAsync().Result;",
    "+        var entity = new ErpProduct();",
    "+        entity.B1_DESC = dto.Description;",
    "+        await _connection.ExecuteAsync(\"UPDATE Products SET Name = @Name\", new { Name = entity.B1_DESC });",
    "+        return Ok(existing);",
    "+    }",
  ].join("\n");

  const extendedResult = auditPrDiff({ diffText: extendedDiff });
  const extendedCategories = new Set(extendedResult.findings.map((f) => f.category));

  assert.equal(extendedCategories.has("HARDCODED_SECRETS"), true, "Expected HARDCODED_SECRETS detection");
  assert.equal(
    extendedCategories.has("SYNC_OVER_ASYNC_OR_UNAWAITED"),
    true,
    "Expected SYNC_OVER_ASYNC_OR_UNAWAITED (.Result) detection",
  );
  assert.equal(
    extendedCategories.has("ERP_STRING_OVERFLOW_RISK"),
    true,
    "Expected ERP_STRING_OVERFLOW_RISK detection",
  );
  assert.equal(
    extendedCategories.has("MISSING_CANCELLATION_TOKEN"),
    true,
    "Expected MISSING_CANCELLATION_TOKEN detection",
  );
  assert.equal(extendedResult.status, "BLOCKED", "Hardcoded secret diff must be BLOCKED");

  const cleanDiff = [
    "diff --git a/src/Core/CleanService.cs b/src/Core/CleanService.cs",
    "index 5555555..6666666 100644",
    "--- a/src/Core/CleanService.cs",
    "+++ b/src/Core/CleanService.cs",
    "@@ -1,4 +1,9 @@",
    "+public async Task<string> ReadSafeAsync(CancellationToken cancellationToken)",
    "+{",
    "+    await Task.Delay(10, cancellationToken);",
    '+    return "ok";',
    "+}",
  ].join("\n");

  const cleanResult = auditPrDiff({ diffText: cleanDiff });
  assert.equal(cleanResult.status, "READY", "Clean diff should be READY");
  assert.equal(cleanResult.score, 100, "Clean diff should score 100");

  logPass(
    "Test 1 (prGatekeeper)",
    `Primary score=${primaryResult.score} (${primaryResult.status}), findings=${primaryResult.findings.length}; Extended detected secrets/.Result/ERP overflow/CancellationToken`,
  );
}

function runTest2PolyglotForge(): void {
  const erpProductJson = JSON.stringify(
    {
      id: "550e8400-e29b-41d4-a716-446655440000",
      sku: "PROD-ERP-001",
      b1Desc: "Parafuso Sextavado M10 Aco Inox",
      unitPrice: 149.95,
      stockQuantity: 250,
      isActive: true,
      createdAt: "2026-11-18T02:00:00Z",
      supplier: {
        supplierId: "9a7b6c5d-4e3f-2a1b-8c9d-0e1f2a3b4c5d",
        companyName: "Acero Industrial Ltda",
        taxId: "12345678000199",
      },
      tags: ["fastener", "stainless"],
      items: [
        {
          warehouseCode: "WH-SP-01",
          availableQty: 120,
          reservedCost: 45.5,
        },
      ],
    },
    null,
    2,
  );

  const result = forgePolyglotArtifacts({
    inputSource: erpProductJson,
    entityName: "ErpProduct",
    maxStringLengthDefault: 60,
    namespace: "Acme.Erp",
    dialect: "both",
  });

  assert.equal(result.sourceKind, "json");
  assert.equal(result.entityName, "ErpProduct");
  assert.equal(result.maxStringLengthDefault, 60);
  assert.ok(result.nestedEntitiesCount >= 2, `Expected >= 2 nested entities, got ${result.nestedEntitiesCount}`);

  const fieldByName = new Map(result.fields.map((f) => [f.originalName, f]));
  assert.equal(fieldByName.get("id")?.inferredKind, "guid");
  assert.equal(fieldByName.get("unitPrice")?.inferredKind, "decimal");
  assert.equal(fieldByName.get("createdAt")?.inferredKind, "datetime");
  assert.equal(fieldByName.get("isActive")?.inferredKind, "boolean");
  assert.equal(fieldByName.get("supplier")?.inferredKind, "object");
  assert.equal(fieldByName.get("tags")?.inferredKind, "array");
  assert.equal(fieldByName.get("items")?.inferredKind, "array");

  const { csharpRecords, dapperRepository, erpSanitizer, typescriptZod, sqlDdl } = result.artifacts;

  assert.match(csharpRecords, /\brecord\s+ErpProduct\b/, "csharpRecords should declare record ErpProduct");
  assert.match(csharpRecords, /\[JsonPropertyName\("unitPrice"\)\]/, "csharpRecords should emit [JsonPropertyName]");
  assert.match(csharpRecords, /\bdecimal\b/, "csharpRecords should map unitPrice to decimal");

  assert.match(dapperRepository, /\bDynamicParameters\b/, "dapperRepository should use DynamicParameters");
  assert.match(dapperRepository, /\bIDbConnection\b/, "dapperRepository should inject IDbConnection");
  assert.match(dapperRepository, /\bCommandDefinition\b/, "dapperRepository should use CommandDefinition");
  assert.match(dapperRepository, /@\w+/, "dapperRepository should use parameterized SQL queries");

  assert.match(erpSanitizer, /\bRegex\b/, "erpSanitizer should use Regex");
  assert.match(erpSanitizer, /RegexOptions\.Compiled/, "erpSanitizer should compile Regex");
  assert.match(
    erpSanitizer,
    /DefaultMaxStringLength\s*=\s*60\b/,
    "erpSanitizer should expose DefaultMaxStringLength = 60",
  );
  assert.match(
    erpSanitizer,
    /(?:Substring|Truncate|maxLength|MaxLength)/,
    "erpSanitizer should perform string truncation",
  );

  assert.match(typescriptZod, /\bexport\s+interface\s+ErpProduct\b/, "typescriptZod should emit TS interface");
  assert.match(typescriptZod, /z\.object\(/, "typescriptZod should emit Zod z.object schema");
  assert.match(typescriptZod, /\.max\(60\)/, "typescriptZod should enforce maxStringLengthDefault 60");

  assert.match(sqlDdl, /CREATE TABLE/i, "sqlDdl should emit CREATE TABLE DDL");
  assert.match(sqlDdl, /DECIMAL\(18,\s*2\)|NUMERIC\(18,\s*2\)/i, "sqlDdl should include decimal precision");

  const ddlResult = forgePolyglotArtifacts({
    inputSource: `
      CREATE TABLE dbo.ErpCustomer (
        id UNIQUEIDENTIFIER NOT NULL PRIMARY KEY,
        customer_name NVARCHAR(80) NOT NULL,
        credit_limit DECIMAL(18, 2) NOT NULL,
        created_at DATETIME2 NOT NULL
      );
    `,
    dialect: "sqlserver",
  });
  assert.equal(ddlResult.sourceKind, "sql-ddl");
  assert.equal(ddlResult.entityName, "ErpCustomer");
  assert.equal(
    ddlResult.fields.find((f) => f.originalName === "customer_name")?.maxLength,
    80,
    "SQL DDL parser should extract NVARCHAR(80) maxLength",
  );

  logPass(
    "Test 2 (polyglotForge)",
    `Entity=${result.entityName}, fields=${result.fields.length}, nested=${result.nestedEntitiesCount}, JSON + SQL DDL modes verified`,
  );
}

function runTest3SqlSurgeon(): void {
  const slowQuery =
    "SELECT * FROM orders o JOIN customers c ON o.customer_id = c.id WHERE UPPER(o.status) = 'PAID' AND YEAR(o.created_at) = 2026 ORDER BY o.total_amount DESC";

  const result = analyzeSqlQuery({ query: slowQuery, dialect: "auto" });

  assert.ok(result.healthScore < 100, `Expected healthScore < 100, got ${result.healthScore}`);
  assert.ok(
    result.tablesDetected.some((t) => t.table === "orders" && t.alias === "o"),
    "Expected orders (o) in tablesDetected",
  );
  assert.ok(
    result.tablesDetected.some((t) => t.table === "customers" && t.alias === "c"),
    "Expected customers (c) in tablesDetected",
  );

  const issueCategories = new Set(result.issues.map((i) => i.category));
  assert.equal(issueCategories.has("SELECT_STAR_OVERHEAD"), true, "Expected SELECT_STAR_OVERHEAD issue");
  assert.equal(issueCategories.has("NON_SARGABLE_PREDICATE"), true, "Expected NON_SARGABLE_PREDICATE issue");

  const nonSargableFragments = result.issues
    .filter((i) => i.category === "NON_SARGABLE_PREDICATE")
    .map((i) => i.fragment.toUpperCase());
  assert.ok(
    nonSargableFragments.some((frag) => frag.includes("UPPER(")),
    "Expected UPPER(...) flagged as NON_SARGABLE_PREDICATE",
  );
  assert.ok(
    nonSargableFragments.some((frag) => frag.includes("YEAR(")),
    "Expected YEAR(...) flagged as NON_SARGABLE_PREDICATE",
  );

  assert.match(
    result.rewrittenQuery,
    /o\.created_at\s*>=\s*'2026-01-01'/,
    "Expected SARGable >= '2026-01-01' rewrite",
  );
  assert.match(
    result.rewrittenQuery,
    /o\.created_at\s*<\s*'2027-01-01'/,
    "Expected SARGable < '2027-01-01' rewrite",
  );
  assert.ok(
    !/\bYEAR\s*\(/i.test(result.rewrittenQuery),
    "Rewritten query should eliminate YEAR(...) call",
  );

  assert.ok(result.recommendedIndexes.length >= 1, "Expected recommended composite indexes");
  const ordersIndex = result.recommendedIndexes.find((idx) => idx.table.toLowerCase() === "orders");
  assert.ok(ordersIndex, "Expected recommended index for orders table");

  const roles = ordersIndex.columns.map((c) => c.role);
  assert.ok(roles.includes("EQUALITY"), "Orders index should include EQUALITY column (status)");
  assert.ok(roles.includes("JOIN"), "Orders index should include JOIN column (customer_id)");
  assert.ok(roles.includes("RANGE"), "Orders index should include RANGE column (created_at)");
  assert.ok(roles.includes("SORT"), "Orders index should include SORT column (total_amount)");

  const roleRank: Record<string, number> = { EQUALITY: 0, JOIN: 1, RANGE: 2, SORT: 3 };
  for (let i = 1; i < ordersIndex.columns.length; i++) {
    assert.ok(
      roleRank[ordersIndex.columns[i - 1].role] <= roleRank[ordersIndex.columns[i].role],
      `Expected composite index order EQUALITY -> JOIN -> RANGE -> SORT, got ${roles.join(" -> ")}`,
    );
  }

  const sortCol = ordersIndex.columns.find((c) => c.role === "SORT");
  assert.equal(sortCol?.direction, "DESC", "Expected SORT column direction DESC");
  assert.match(result.indexScript, /CREATE INDEX/i, "indexScript must contain CREATE INDEX");

  const wildcardResult = analyzeSqlQuery({
    query: "SELECT id, name FROM customers WHERE name ILIKE '%silva%' LIMIT 25",
    dialect: "postgres",
  });
  assert.equal(wildcardResult.detectedDialect, "postgres");
  assert.ok(
    wildcardResult.issues.some((i) => i.category === "LEADING_WILDCARD_LIKE"),
    "Expected LEADING_WILDCARD_LIKE detection",
  );
  assert.match(wildcardResult.indexScript, /pg_trgm/i, "Expected pg_trgm recommendation for leading wildcard");

  logPass(
    "Test 3 (sqlSurgeon)",
    `healthScore=${result.healthScore}, issues=${result.issues.length}, ordersIndex=${ordersIndex.columns.map((c) => `${c.column}:${c.role}`).join("->")}`,
  );
}

function runTest4ContractGuard(): void {
  const csharpRecord = "public record OrderDto(Guid Id, decimal TotalAmount, string? Notes, DateTime CreatedAt);";
  const tsInterface = "export interface OrderDto { id: string; totalAmount: string; createdAt: string; }";

  const result = compareContracts({
    backendSource: csharpRecord,
    frontendSource: tsInterface,
  });

  assert.equal(result.compatible, false, "Drifted contracts must not be marked compatible");
  assert.ok(result.compatibilityScore < 100, `Expected compatibilityScore < 100, got ${result.compatibilityScore}`);
  assert.equal(result.backendName, "OrderDto");
  assert.equal(result.frontendName, "OrderDto");

  const totalAmountMismatch = result.mismatches.find(
    (m) => m.kind === "TYPE_MISMATCH" && m.fieldName.toLowerCase() === "totalamount",
  );
  assert.ok(totalAmountMismatch, "Expected TYPE_MISMATCH on totalAmount (decimal vs string)");
  assert.equal(totalAmountMismatch.severity, "CRITICAL");
  assert.match(totalAmountMismatch.backendType ?? "", /decimal/i);
  assert.match(totalAmountMismatch.frontendType ?? "", /string/i);

  const missingNotes = result.mismatches.find(
    (m) => m.kind === "MISSING_IN_FRONTEND" && m.fieldName.toLowerCase() === "notes",
  );
  assert.ok(missingNotes, "Expected MISSING_IN_FRONTEND on Notes/notes");

  assert.match(
    result.patches.typescriptInterface,
    /export interface OrderDto/,
    "Expected TS patch interface header",
  );
  assert.match(
    result.patches.typescriptInterface,
    /totalAmount:\s*number;/,
    "Expected TS patch to correct totalAmount to number",
  );
  assert.match(
    result.patches.typescriptInterface,
    /notes\??:\s*string\s*\|\s*null;/,
    "Expected TS patch to include nullable notes",
  );

  assert.match(
    result.patches.csharpRecord,
    /\brecord\s+OrderDto\b/,
    "Expected C# patch record",
  );
  assert.match(
    result.patches.csharpRecord,
    /decimal\s+TotalAmount/,
    "Expected C# patch to preserve decimal TotalAmount",
  );
  assert.ok(result.patches.unifiedDiffSummary.trim().length > 0, "Expected non-empty unifiedDiffSummary");

  const syncedResult = compareContracts({
    backendSource: csharpRecord,
    frontendSource: "export interface OrderDto { id: string; totalAmount: number; notes?: string | null; createdAt: string; }",
  });
  assert.equal(syncedResult.compatible, true, "Synchronized contracts should be compatible");
  assert.equal(syncedResult.compatibilityScore, 100, "Synchronized contracts should score 100");

  logPass(
    "Test 4 (contractGuard)",
    `compatibilityScore=${result.compatibilityScore}, mismatches=${result.mismatches.length} (TYPE_MISMATCH on totalAmount, MISSING_IN_FRONTEND on notes), patches verified`,
  );
}

function runTest5ErrorAutopsy(): void {
  const tempFilePath = path.join(
    os.tmpdir(),
    `dev-cortex-autopsy-${process.pid}-${Date.now()}.cs`,
  );

  const csSourceLines = [
    "using System;",
    "using System.Data;",
    "using System.Threading.Tasks;",
    "using Dapper;",
    "",
    "namespace Acme.Erp.Data;",
    "",
    "public sealed class OrderRepository",
    "{",
    "    public async Task SaveOrderAsync(IDbConnection connection, OrderRequest request)",
    "    {",
    '        var sql = "INSERT INTO Orders (CustomerName, Notes) VALUES (@CustomerName, @Notes)";',
    "        await connection.ExecuteAsync(sql, new { CustomerName = request.Customer.Name, Notes = request.Notes });",
    "    }",
    "}",
  ];

  const failingLineNumber = 13;
  fs.writeFileSync(tempFilePath, csSourceLines.join("\n"), "utf8");

  try {
    const stackTrace = [
      "System.Data.SqlClient.SqlException (0x80131904): String or binary data would be truncated in table 'ErpDb.dbo.Orders', column 'Notes'.",
      "The statement has been terminated.",
      `   at Acme.Erp.Data.OrderRepository.SaveOrderAsync(IDbConnection connection, OrderRequest request) in ${tempFilePath}:line ${failingLineNumber}`,
      "   at Acme.Erp.Api.OrdersController.Post(OrderRequest request) in C:\\Missing\\OrdersController.cs:line 44",
    ].join("\n");

    const result = performErrorAutopsy({
      stackTrace,
      contextRadius: 4,
    });

    assert.ok(result.primaryFrame, "Expected primaryFrame to be populated");
    assert.equal(result.primaryFrame.existsLocally, true, "Expected primaryFrame to resolve temp .cs file locally");
    assert.equal(result.primaryFrame.line, failingLineNumber, `Expected line ${failingLineNumber}`);
    assert.equal(
      path.resolve(result.primaryFrame.resolvedPath ?? ""),
      path.resolve(tempFilePath),
      "Expected resolvedPath to match temp .cs file",
    );

    assert.ok(result.codeContext, "Expected codeContext to be extracted");
    assert.equal(result.codeContext.crashLine, failingLineNumber);
    assert.match(result.codeContext.rendered, />>>/, "Expected crash line marker >>> in rendered context");
    assert.match(
      result.codeContext.rendered,
      /connection\.ExecuteAsync\(sql/,
      "Expected failing line content in codeContext.rendered",
    );

    assert.equal(result.sqlErrorCode, "8152", "Expected SQL Server error code 8152");
    assert.ok(
      typeof result.sqlDiagnosis === "string" && /truncat/i.test(result.sqlDiagnosis),
      "Expected SQL diagnosis describing truncation",
    );
    assert.ok(result.rootCause.trim().length > 0, "Expected non-empty rootCause");
    assert.ok(result.defensiveFix.trim().length > 0, "Expected non-empty defensiveFix");
    assert.match(
      result.defensiveFix,
      /(?:Truncate|Substring|MaxLength|StringLength|size:|SqlDbType)/i,
      "Expected truncation-focused defensiveFix",
    );
    assert.equal(result.unitTestSuggestion.framework, "xUnit", "Expected xUnit suggestion for .NET/SQL");
    assert.match(result.unitTestSuggestion.code, /\[Fact\]/, "Expected runnable xUnit [Fact] test");

    const nullRefTrace = [
      "System.NullReferenceException: Object reference not set to an instance of an object.",
      `   at Acme.Erp.Data.OrderRepository.SaveOrderAsync(IDbConnection connection, OrderRequest request) in ${tempFilePath}:line ${failingLineNumber}`,
    ].join("\n");

    const nullRefResult = performErrorAutopsy({ stackTrace: nullRefTrace, contextRadius: 3 });
    assert.equal(nullRefResult.runtime, "dotnet");
    assert.match(nullRefResult.exceptionType, /NullReferenceException/);
    assert.ok(nullRefResult.codeContext, "Expected codeContext for NullReferenceException");
    assert.ok(
      nullRefResult.suspiciousExpressions.length > 0,
      "Expected suspiciousExpressions extracted from crash line",
    );
    assert.match(nullRefResult.defensiveFix, /null|Null|ArgumentNullException|\?\./);

    logPass(
      "Test 5 (errorAutopsy)",
      `runtime=${result.runtime}, sqlErrorCode=${result.sqlErrorCode}, NullRef suspicious=${nullRefResult.suspiciousExpressions.length}, file=${path.basename(tempFilePath)}:${result.primaryFrame.line}, framework=${result.unitTestSuggestion.framework}`,
    );
  } finally {
    fs.rmSync(tempFilePath, { force: true });
  }
}

function main(): void {
  console.log("=== Dev-Cortex Enterprise Engine Verification Suite ===");
  runTest1PrGatekeeper();
  runTest2PolyglotForge();
  runTest3SqlSurgeon();
  runTest4ContractGuard();
  runTest5ErrorAutopsy();
  console.log("[PASS] ALL 5 DEV-CORTEX ENTERPRISE ENGINES VERIFIED!");
}

main();
