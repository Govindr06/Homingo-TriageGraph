import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const localTsPath = path.resolve(
  __dirname,
  "../../frontend/node_modules/typescript"
);
const ts = fs.existsSync(localTsPath)
  ? require(localTsPath)
  : require("typescript");

const HTTP_METHODS = new Set([
  "get",
  "post",
  "put",
  "patch",
  "delete",
  "options",
  "head",
  "all",
  "use",
]);

const TAINT_HINTS = [
  "req",
  "request",
  "body",
  "query",
  "params",
  "headers",
  "payload",
  "input",
  "url",
  "target",
  "template",
  "layout",
  "raw",
  "data",
];

function isProductionPath(relPath) {
  const norm = relPath.replaceAll("\\", "/").toLowerCase();
  const parts = norm.split("/");
  if (
    parts
      .slice(0, -1)
      .some((p) =>
        ["tests", "test", "__tests__", "scripts", "benchmarks", "examples"].includes(p)
      )
  ) {
    return false;
  }
  const fname = parts[parts.length - 1];
  if (fname.includes(".test.") || fname.includes(".spec.")) {
    return false;
  }
  return true;
}

function getDottedName(node) {
  if (!node) return null;
  if (ts.isIdentifier(node)) return node.text;
  if (ts.isPropertyAccessExpression(node)) {
    const base = getDottedName(node.expression);
    return base ? `${base}.${node.name.text}` : node.name.text;
  }
  if (ts.isCallExpression(node)) return getDottedName(node.expression);
  return null;
}

function getConstScalar(node) {
  if (!node) return undefined;
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    if (node.text === "true") return true;
    if (node.text === "false") return false;
    return node.text;
  }
  if (node.kind === ts.SyntaxKind.TrueKeyword) return true;
  if (node.kind === ts.SyntaxKind.FalseKeyword) return false;
  if (ts.isNumericLiteral(node)) return Number(node.text);
  return undefined;
}

function normalizeEnvVar(raw) {
  const stripped = raw
    .replace(/^process\.env\./, "")
    .replace(/^env\./, "")
    .replace(/^config\./, "")
    .replace(/^settings\./, "");
  return `env:${stripped.toUpperCase()}`;
}

function semanticGuardVar(fnName, resolvedName) {
  const low = fnName.toLowerCase();
  if (low.includes("origin") || low.includes("url") || low.includes("ssrf")) {
    return "guard:ssrf_validated";
  }
  if (
    (low.includes("validate") || low.includes("sanitize") || low.includes("escape")) &&
    (low.includes("template") || low.includes("html"))
  ) {
    return "guard:template_sanitized";
  }
  if (low.includes("key") || low.includes("proto") || low.includes("sanitize") || low.includes("escape")) {
    return "guard:input_sanitized";
  }
  if (low.includes("admin") || low.includes("auth") || low.includes("role")) {
    return "guard:auth_verified";
  }
  return `guard:${resolvedName}`;
}

function negatePredicate(pred) {
  if (pred.op === "is_true") {
    return { ...pred, op: "is_false", label: `NOT (${pred.label})` };
  }
  if (pred.op === "is_false") {
    return { ...pred, op: "is_true", label: `NOT (${pred.label})` };
  }
  if (pred.op === "eq") {
    return { ...pred, op: "neq", label: `NOT (${pred.label})` };
  }
  if (pred.op === "neq") {
    return { ...pred, op: "eq", label: `NOT (${pred.label})` };
  }
  return pred;
}

function extractConditionPredicates(expr, sourceFile, relPath, imports) {
  if (!expr) return [];
  const line =
    sourceFile.getLineAndCharacterOfPosition(expr.getStart(sourceFile)).line + 1;

  if (ts.isParenthesizedExpression(expr)) {
    return extractConditionPredicates(expr.expression, sourceFile, relPath, imports);
  }

  if (
    ts.isBinaryExpression(expr) &&
    expr.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken
  ) {
    return [
      ...extractConditionPredicates(expr.left, sourceFile, relPath, imports),
      ...extractConditionPredicates(expr.right, sourceFile, relPath, imports),
    ];
  }

  if (
    ts.isPrefixUnaryExpression(expr) &&
    expr.operator === ts.SyntaxKind.ExclamationToken
  ) {
    const inner = extractConditionPredicates(
      expr.operand,
      sourceFile,
      relPath,
      imports
    );
    return inner.map(negatePredicate);
  }

  if (
    ts.isBinaryExpression(expr) &&
    (expr.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
      expr.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken ||
      expr.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
      expr.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsToken)
  ) {
    const leftName = getDottedName(expr.left);
    const rightVal = getConstScalar(expr.right);
    if (leftName && rightVal !== undefined) {
      const isEq =
        expr.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
        expr.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken;
      const varName =
        leftName.startsWith("process.env.") ||
        leftName.startsWith("env.") ||
        leftName.startsWith("config.") ||
        leftName.startsWith("settings.")
          ? normalizeEnvVar(leftName)
          : `var:${leftName}`;
      return [
        {
          var: varName,
          op: isEq ? "eq" : "neq",
          value: rightVal,
          source: "code_guard",
          label: `${leftName} ${isEq ? "===" : "!=="} ${JSON.stringify(rightVal)}`,
          file_path: relPath,
          line,
        },
      ];
    }
  }

  if (ts.isCallExpression(expr)) {
    const fnRaw = getDottedName(expr.expression) || "";
    const short = fnRaw.split(".").pop() || fnRaw;
    if (short === "envBool" || short === "getEnvBool") {
      const firstArg = expr.arguments[0];
      const key = getConstScalar(firstArg);
      if (typeof key === "string") {
        return [
          {
            var: `env:${key.toUpperCase()}`,
            op: "is_true",
            value: true,
            source: "code_guard",
            label: `${short}("${key}") === true`,
            file_path: relPath,
            line,
          },
        ];
      }
    }
    const resolved = imports[fnRaw] || fnRaw;
    const gvar = semanticGuardVar(short, resolved);
    // Special naming for dangerous-key detectors: if (hasDangerousKeys(body)) return 400 -> negated is input_sanitized!
    if (short.toLowerCase().includes("dangerous")) {
      return [
        {
          var: "guard:input_sanitized",
          op: "is_false",
          value: false,
          source: "code_guard",
          label: `${short}(...) detected dangerous keys`,
          file_path: relPath,
          line,
        },
      ];
    }
    return [
      {
        var: gvar,
        op: "is_true",
        value: true,
        source: "code_guard",
        label: `${short}(...) passes`,
        file_path: relPath,
        line,
      },
    ];
  }

  const dotted = getDottedName(expr);
  if (dotted) {
    const varName =
      dotted.startsWith("process.env.") ||
      dotted.startsWith("env.") ||
      dotted.startsWith("config.") ||
      dotted.startsWith("settings.")
        ? normalizeEnvVar(dotted)
        : `var:${dotted}`;
    return [
      {
        var: varName,
        op: "is_true",
        value: true,
        source: "code_guard",
        label: `${dotted} is truthy`,
        file_path: relPath,
        line,
      },
    ];
  }

  return [];
}

function blockAlwaysTerminates(node) {
  if (!node) return false;
  if (ts.isReturnStatement(node) || ts.isThrowStatement(node)) return true;
  if (ts.isBlock(node) && node.statements.length > 0) {
    const last = node.statements[node.statements.length - 1];
    return ts.isReturnStatement(last) || ts.isThrowStatement(last);
  }
  return false;
}

function isExprTainted(node, taintedVars) {
  let tainted = false;
  function walk(n) {
    if (!n || tainted) return;
    if (ts.isIdentifier(n)) {
      const low = n.text.toLowerCase();
      if (taintedVars.has(n.text) || TAINT_HINTS.some((h) => low.includes(h))) {
        tainted = true;
        return;
      }
    }
    if (ts.isPropertyAccessExpression(n)) {
      const d = (getDottedName(n) || "").toLowerCase();
      if (TAINT_HINTS.some((h) => d.includes(h))) {
        tainted = true;
        return;
      }
    }
    ts.forEachChild(n, walk);
  }
  walk(node);
  return tainted;
}

function extractCallArgFacts(callExpr, resolved, relPath, line, tainted) {
  const facts = [];
  const low = resolved.toLowerCase();

  if (low.includes("lodash.template") || low.endsWith(".template")) {
    facts.push({
      var: "arg:template_compiled",
      op: "is_true",
      value: true,
      source: "call_arg",
      label: `${resolved}(...) compiles dynamic JS template`,
      file_path: relPath,
      line,
    });
  }

  if (low.includes("lodash.merge") || low.endsWith(".merge")) {
    facts.push({
      var: "arg:deep_merge",
      op: "is_true",
      value: true,
      source: "call_arg",
      label: `${resolved}(...) performs recursive object merge`,
      file_path: relPath,
      line,
    });
  }

  if (low.includes("axios.")) {
    let verifyTls = true;
    for (const arg of callExpr.arguments) {
      if (ts.isObjectLiteralExpression(arg)) {
        for (const prop of arg.properties) {
          if (ts.isPropertyAssignment(prop)) {
            const pname = prop.name.getText();
            if (pname === "rejectUnauthorized") {
              const val = getConstScalar(prop.initializer);
              if (typeof val === "boolean") verifyTls = val;
            }
          }
        }
      }
    }
    facts.push({
      var: "arg:verify_tls",
      op: verifyTls ? "is_true" : "is_false",
      value: verifyTls,
      source: "call_arg",
      label: `axios TLS verification=${verifyTls}`,
      file_path: relPath,
      line,
    });
  }

  if (tainted) {
    facts.push({
      var: "taint:input_untrusted",
      op: "is_true",
      value: true,
      source: "taint_flow",
      label: "Untrusted HTTP request data reaches call arguments",
      file_path: relPath,
      line,
    });
  }
  return facts;
}

function analyzeFile(filePath, repoRoot) {
  const relPath = path.relative(repoRoot, filePath).replaceAll("\\", "/");
  const source = fs.readFileSync(filePath, "utf8");
  const lines = source.split(/\r?\n/);
  const ext = path.extname(filePath).toLowerCase();
  const language = ext === ".ts" || ext === ".tsx" ? "typescript" : "javascript";
  const isProd = isProductionPath(relPath);

  const scriptKind =
    ext === ".tsx"
      ? ts.ScriptKind.TSX
      : ext === ".ts"
      ? ts.ScriptKind.TS
      : ext === ".jsx"
      ? ts.ScriptKind.JSX
      : ts.ScriptKind.JS;
  const sourceFile = ts.createSourceFile(
    relPath,
    source,
    ts.ScriptTarget.Latest,
    true,
    scriptKind
  );

  const imports = {};
  const functions = [];
  const entrypoints = [];
  const edges = [];

  // 1. Collect ESM and CommonJS imports
  function collectImports(node) {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const mod = node.moduleSpecifier.text;
      const clause = node.importClause;
      if (clause) {
        if (clause.name) {
          imports[clause.name.text] = mod;
        }
        if (clause.namedBindings) {
          if (ts.isNamespaceImport(clause.namedBindings)) {
            imports[clause.namedBindings.name.text] = mod;
          } else if (ts.isNamedImports(clause.namedBindings)) {
            for (const el of clause.namedBindings.elements) {
              imports[el.name.text] = `${mod}.${(el.propertyName || el.name).text}`;
            }
          }
        }
      }
    } else if (
      ts.isVariableStatement(node) &&
      node.declarationList.declarations.length > 0
    ) {
      for (const decl of node.declarationList.declarations) {
        if (
          decl.initializer &&
          ts.isCallExpression(decl.initializer) &&
          getDottedName(decl.initializer.expression) === "require" &&
          decl.initializer.arguments.length === 1 &&
          ts.isStringLiteral(decl.initializer.arguments[0])
        ) {
          const mod = decl.initializer.arguments[0].text;
          if (ts.isIdentifier(decl.name)) {
            imports[decl.name.text] = mod;
          } else if (ts.isObjectBindingPattern(decl.name)) {
            for (const el of decl.name.elements) {
              if (ts.isIdentifier(el.name)) {
                const orig = el.propertyName ? el.propertyName.getText(sourceFile) : el.name.text;
                imports[el.name.text] = `${mod}.${orig}`;
              }
            }
          }
        }
      }
    }
    ts.forEachChild(node, collectImports);
  }
  collectImports(sourceFile);

  function resolveSymbol(raw, localAliases) {
    if (!raw) return raw;
    if (localAliases[raw]) return localAliases[raw];
    const parts = raw.split(".");
    if (localAliases[parts[0]]) {
      return [localAliases[parts[0]], ...parts.slice(1)].join(".");
    }
    if (imports[parts[0]]) {
      return [imports[parts[0]], ...parts.slice(1)].join(".");
    }
    return raw;
  }

  function analyzeFunctionBody(
    callerId,
    bodyNode,
    params,
    isEntrypoint,
    localAliases = {}
  ) {
    const guardStack = [];
    const taintedVars = new Set(params);
    if (isEntrypoint) {
      for (const p of params) taintedVars.add(p);
    }

    function walkStmtList(stmts) {
      let pushedDominators = 0;
      for (const stmt of stmts) {
        if (ts.isIfStatement(stmt)) {
          const preds = extractConditionPredicates(
            stmt.expression,
            sourceFile,
            relPath,
            imports
          );
          guardStack.push(...preds);
          walkNode(stmt.thenStatement);
          for (let i = 0; i < preds.length; i++) guardStack.pop();

          const negPreds = preds.map(negatePredicate);
          if (stmt.elseStatement) {
            guardStack.push(...negPreds);
            walkNode(stmt.elseStatement);
            for (let i = 0; i < negPreds.length; i++) guardStack.pop();
          }

          if (blockAlwaysTerminates(stmt.thenStatement) && !stmt.elseStatement) {
            guardStack.push(...negPreds);
            pushedDominators += negPreds.length;
          } else if (blockAlwaysTerminates(stmt.elseStatement)) {
            guardStack.push(...preds);
            pushedDominators += preds.length;
          }
        } else {
          walkNode(stmt);
        }
      }
      for (let i = 0; i < pushedDominators; i++) guardStack.pop();
    }

    function walkNode(n) {
      if (!n) return;
      if (ts.isBlock(n)) {
        walkStmtList(n.statements);
        return;
      }
      if (ts.isVariableDeclaration(n) && n.initializer) {
        if (ts.isIdentifier(n.name)) {
          if (isExprTainted(n.initializer, taintedVars)) {
            taintedVars.add(n.name.text);
          }
          if (ts.isIdentifier(n.initializer) || ts.isPropertyAccessExpression(n.initializer)) {
            const rhs = getDottedName(n.initializer);
            if (rhs) {
              localAliases[n.name.text] = resolveSymbol(rhs, localAliases);
            }
          }
        }
      }
      if (ts.isCallExpression(n)) {
        const rawName = getDottedName(n.expression);
        if (rawName) {
          const resolved = resolveSymbol(rawName, localAliases);
          const line =
            sourceFile.getLineAndCharacterOfPosition(n.getStart(sourceFile)).line +
            1;
          const tainted = n.arguments.some((a) => isExprTainted(a, taintedVars));
          const argFacts = extractCallArgFacts(
            n,
            resolved,
            relPath,
            line,
            tainted
          );
          edges.push({
            caller_id: callerId,
            callee_id: null,
            callee_symbol: resolved,
            file_path: relPath,
            line,
            guards: [...guardStack],
            arg_facts: argFacts,
            tainted,
            snippet: (lines[line - 1] || "").trim(),
          });
        }
      }
      ts.forEachChild(n, walkNode);
    }

    if (bodyNode) {
      if (ts.isBlock(bodyNode)) {
        walkStmtList(bodyNode.statements);
      } else {
        walkNode(bodyNode);
      }
    }
  }

  function registerFunction(name, bodyNode, params, startNode, isEp, route) {
    const startLine =
      sourceFile.getLineAndCharacterOfPosition(startNode.getStart(sourceFile)).line +
      1;
    const endLine =
      sourceFile.getLineAndCharacterOfPosition(startNode.getEnd()).line + 1;
    const idPrefix = language === "typescript" ? "ts" : "js";
    const fnId = `${idPrefix}:${relPath}:${name}`;
    const excerpt = lines.slice(startLine - 1, endLine).join("\n");

    functions.push({
      id: fnId,
      name,
      qualname: name,
      file_path: relPath,
      line: startLine,
      end_line: endLine,
      language,
      is_entrypoint: isEp,
      is_production: isProd,
      route: route || null,
      params,
      source_excerpt: excerpt,
    });

    if (isEp) {
      entrypoints.push({
        id: fnId,
        name,
        kind: "http_route",
        route: route || `HANDLER ${name}`,
        file_path: relPath,
        line: startLine,
        language,
        is_production: isProd,
      });
    }

    analyzeFunctionBody(fnId, bodyNode, params, isEp);
  }

  // 2. Scan top-level functions, arrow assignments, and Express/Fastify routes
  for (const stmt of sourceFile.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name) {
      const fnName = stmt.name.text;
      const isNextRoute = ["GET", "POST", "PUT", "PATCH", "DELETE"].includes(fnName);
      const isExported =
        stmt.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword) ?? false;
      const isEp = isNextRoute && isExported;
      const params = stmt.parameters.map((p) => p.name.getText(sourceFile));
      registerFunction(
        fnName,
        stmt.body,
        params,
        stmt,
        isEp,
        isEp ? `${fnName} /${relPath}` : null
      );
    } else if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (
          ts.isIdentifier(decl.name) &&
          decl.initializer &&
          (ts.isArrowFunction(decl.initializer) ||
            ts.isFunctionExpression(decl.initializer))
        ) {
          const fnName = decl.name.text;
          const params = decl.initializer.parameters.map((p) =>
            p.name.getText(sourceFile)
          );
          registerFunction(fnName, decl.initializer.body, params, stmt, false, null);
        }
      }
    } else if (
      ts.isExpressionStatement(stmt) &&
      ts.isCallExpression(stmt.expression)
    ) {
      const call = stmt.expression;
      const callee = getDottedName(call.expression) || "";
      const parts = callee.split(".");
      const method = parts[parts.length - 1].toLowerCase();
      if (HTTP_METHODS.has(method) && call.arguments.length >= 2) {
        const routeLit = getConstScalar(call.arguments[0]);
        if (typeof routeLit === "string") {
          const handlerArg = call.arguments[call.arguments.length - 1];
          const routeLabel = `${method.toUpperCase()} ${routeLit}`;
          if (ts.isArrowFunction(handlerArg) || ts.isFunctionExpression(handlerArg)) {
            const safeRoute = routeLit.replace(/[^a-zA-Z0-9_]/g, "_");
            const fnName = `route_${method}${safeRoute}`;
            const params = handlerArg.parameters.map((p) =>
              p.name.getText(sourceFile)
            );
            registerFunction(
              fnName,
              handlerArg.body,
              params,
              stmt,
              true,
              routeLabel
            );
          } else if (ts.isIdentifier(handlerArg)) {
            // Mark named handler function as entrypoint if already registered
            const existing = functions.find((f) => f.name === handlerArg.text);
            if (existing) {
              existing.is_entrypoint = true;
              existing.route = routeLabel;
              entrypoints.push({
                id: existing.id,
                name: existing.name,
                kind: "http_route",
                route: routeLabel,
                file_path: relPath,
                line: existing.line,
                language,
                is_production: isProd,
              });
            }
          }
        }
      }
    }
  }

  return { rel_path: relPath, functions, entrypoints, edges, imports };
}

function main() {
  const inputRaw = fs.readFileSync(0, "utf8");
  const payload = JSON.parse(inputRaw);
  const repoRoot = payload.repo_root;
  const files = payload.files || [];
  const results = files.map((f) => analyzeFile(f, repoRoot));
  process.stdout.write(JSON.stringify({ files: results }));
}

main();
