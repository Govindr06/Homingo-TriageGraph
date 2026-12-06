"""Structured AST/brace-block analyzers for Go (.go), Java (.java), and Rust (.rs)."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Dict, List, Optional, Set, Tuple

from triagegraph.analyzer.python_ast import PythonFileAnalysis, _is_production_path, _negate_predicate
from triagegraph.models import CallEdge, ConstraintPredicate, Entrypoint, FunctionNode


TAINT_HINTS = (
    "req",
    "request",
    "body",
    "payload",
    "query",
    "param",
    "input",
    "user",
    "raw",
    "yaml",
    "json",
    "token",
    "pattern",
    "url",
    "msg",
    "message",
    "data",
    "sql",
    "template",
)


def _semantic_guard(fn_or_expr: str) -> str:
    low = fn_or_expr.lower()
    if any(k in low for k in ("url", "origin", "ssrf", "redirect")):
        return "guard:ssrf_validated"
    if any(k in low for k in ("template", "html", "xss")):
        return "guard:template_sanitized"
    if any(k in low for k in ("auth", "admin", "role", "perm", "audience", "jwt", "claim", "alg")):
        return "guard:auth_verified"
    if any(k in low for k in ("param", "bind", "prepared", "sql_safe")):
        return "guard:sql_parameterized"
    if any(k in low for k in ("sanitize", "validate", "safe", "escape", "check", "disallow", "clean", "jndi", "regex")):
        return "guard:input_sanitized"
    return f"guard:{fn_or_expr.strip()}"


def _parse_condition_predicates(cond: str, rel_path: str, line: int) -> List[ConstraintPredicate]:
    """Translate Go/Java/Rust `if` condition expressions into ConstraintPredicates."""
    cleaned = cond.strip()
    if cleaned.startswith("(") and cleaned.endswith(")"):
        cleaned = cleaned[1:-1].strip()

    negated = False
    if cleaned.startswith("!"):
        negated = True
        cleaned = cleaned[1:].strip()
        if cleaned.startswith("(") and cleaned.endswith(")"):
            cleaned = cleaned[1:-1].strip()

    preds: List[ConstraintPredicate] = []

    # Env flag checks: os.Getenv("FLAG") == "true" / System.getenv("FLAG") / env::var("FLAG")
    m_env = re.search(
        r"(?:os\.Getenv|System\.getenv|env::var)\(\s*[\"']([A-Za-z0-9_]+)[\"']\s*\)",
        cleaned,
    )
    if m_env:
        flag = m_env.group(1).upper()
        is_false_cmp = "== \"false\"" in cleaned or "== 'false'" in cleaned or "equals(\"false\")" in cleaned or "is_err()" in cleaned
        op = "is_false" if is_false_cmp else "is_true"
        p = ConstraintPredicate(
            var=f"env:{flag}",
            op=op,  # type: ignore[arg-type]
            value=(op == "is_true"),
            source="code_guard",
            label=f"env:{flag} {op}",
            file_path=rel_path,
            line=line,
        )
        preds.append(_negate_predicate(p) if negated else p)
        return preds

    # Function-call guard: isSafePublicURL(u), sanitizeInput(x), etc.
    m_call = re.match(r"^([A-Za-z_][A-Za-z0-9_\.:]*)\s*\(", cleaned)
    if m_call:
        fn_name = m_call.group(1).split(".")[-1].split("::")[-1]
        gvar = _semantic_guard(fn_name)
        p = ConstraintPredicate(
            var=gvar,
            op="is_true",
            value=True,
            source="code_guard",
            label=f"{fn_name}(...) passes",
            file_path=rel_path,
            line=line,
        )
        preds.append(_negate_predicate(p) if negated else p)
        return preds

    # Boolean flag variable: settings.ENABLE_... or enableLegacy
    m_var = re.match(r"^([A-Za-z_][A-Za-z0-9_\.]*)$", cleaned)
    if m_var:
        raw = m_var.group(1)
        var = f"env:{raw.split('.')[-1].upper()}" if raw.isupper() or "ENABLE_" in raw.upper() else f"var:{raw}"
        p = ConstraintPredicate(
            var=var,
            op="is_true",
            value=True,
            source="code_guard",
            label=f"{raw} is truthy",
            file_path=rel_path,
            line=line,
        )
        preds.append(_negate_predicate(p) if negated else p)
        return preds

    return preds


def _find_matching_brace(lines: List[str], start_line_idx: int) -> int:
    """Return 0-based line index where the brace block opened on/after start_line_idx closes."""
    depth = 0
    opened = False
    for idx in range(start_line_idx, len(lines)):
        line = lines[idx]
        i = 0
        n = len(line)
        in_str: Optional[str] = None
        while i < n:
            ch = line[i]
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                i += 1
                continue
            if ch == "/" and i + 1 < n and line[i + 1] == "/":
                break
            if ch in ('"', "'", "`"):
                in_str = ch
                i += 1
                continue
            if ch == "{":
                depth += 1
                opened = True
            elif ch == "}":
                depth -= 1
                if opened and depth <= 0:
                    return idx
            i += 1
    return len(lines) - 1


def _scan_body_calls_and_guards(
    caller_id: str,
    rel_path: str,
    lines: List[str],
    start_idx: int,
    end_idx: int,
    params: List[str],
    is_ep: bool,
    extra_facts: Optional[List[ConstraintPredicate]] = None,
) -> List[CallEdge]:
    """Walk a function body tracking block guards, early-return dominators, and call expressions."""
    edges: List[CallEdge] = []
    guard_stack: List[Tuple[int, ConstraintPredicate]] = []  # (close_line_idx, pred)
    tainted_vars: Set[str] = {
        p for p in params if is_ep or any(h in p.lower() for h in TAINT_HINTS)
    }
    class_facts = list(extra_facts or [])

    # Simple line-by-line scanner with block stack for if-guards
    idx = start_idx
    while idx <= end_idx:
        # Pop expired block guards
        guard_stack = [(close_idx, pred) for (close_idx, pred) in guard_stack if idx <= close_idx]
        line_txt = lines[idx]
        stripped = line_txt.strip()
        lineno = idx + 1

        # Track tainted variable assignments (`x := ...` / `String x = ...` / `let x = ...`)
        if "=" in stripped and not stripped.startswith(("if ", "else", "for ", "while ")):
            lhs = stripped.split("=", 1)[0].strip().rstrip(":")
            rhs = stripped.split("=", 1)[1]
            var_tok = lhs.split()[-1].strip("*& ") if lhs else ""
            if var_tok and any(tv in rhs for tv in tainted_vars) or any(h in rhs.lower() for h in TAINT_HINTS):
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", var_tok):
                    tainted_vars.add(var_tok)

        # Track `if (...) {` or `if ... {`
        m_if = re.match(r"^if\s*(.+?)\s*\{", stripped)
        if m_if:
            cond_text = m_if.group(1)
            if cond_text.startswith("(") and cond_text.endswith(")"):
                cond_text = cond_text[1:-1]
            preds = _parse_condition_predicates(cond_text, rel_path, lineno)
            if preds:
                close_idx = _find_matching_brace(lines, idx)
                block_body = "\n".join(lines[idx : min(len(lines), close_idx + 1)])
                terminates = bool(re.search(r"\b(return|throw|panic!|http\.Error)\b", block_body))
                for p in preds:
                    guard_stack.append((close_idx, p))
                if terminates and close_idx < end_idx:
                    # Guard clause dominator: negated condition holds for the rest of the function!
                    for p in preds:
                        guard_stack.append((end_idx, _negate_predicate(p)))
            idx += 1
            continue

        # Detect sanitizer statement calls like `binder.setDisallowedFields(...)`
        if "setDisallowedFields" in stripped or "UnmarshalStrict" in stripped:
            guard_stack.append(
                (
                    end_idx,
                    ConstraintPredicate(
                        var="guard:input_sanitized",
                        op="is_true",
                        value=True,
                        source="code_guard",
                        label=stripped[:60],
                        file_path=rel_path,
                        line=lineno,
                    ),
                )
            )

        # Extract call expressions on this line: `pkg.Func(args)` or `Pkg::func(args)` or `func(args)`
        for m_call in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*(?:(?:\.|::)[A-Za-z_][A-Za-z0-9_]*)*)\s*\(([^;{}]*)\)?", stripped):
            sym = m_call.group(1)
            args_str = m_call.group(2) or ""
            if sym in {"if", "for", "while", "switch", "return", "func", "fn", "catch", "sizeof"}:
                continue

            low_sym = sym.lower()
            tainted = any(tv in args_str for tv in tainted_vars) or any(h in args_str.lower() for h in TAINT_HINTS)
            arg_facts: List[ConstraintPredicate] = list(class_facts)

            if "yaml.unmarshal" in low_sym:
                arg_facts.append(
                    ConstraintPredicate(
                        var="arg:loader_unsafe",
                        op="is_true",
                        value=True,
                        source="call_arg",
                        label="Non-strict yaml.Unmarshal",
                        file_path=rel_path,
                        line=lineno,
                    )
                )
            if "enabledefaulttyping" in low_sym or "activatedefaulttyping" in low_sym:
                class_facts.append(
                    ConstraintPredicate(
                        var="arg:default_typing",
                        op="is_true",
                        value=True,
                        source="call_arg",
                        label="Jackson enableDefaultTyping() enabled",
                        file_path=rel_path,
                        line=lineno,
                    )
                )
                arg_facts.extend(class_facts)
            if "readvalue" in low_sym and not any(af.var == "arg:default_typing" for af in arg_facts):
                # Check if enclosing file enables default typing
                full_slice = "\n".join(lines[: end_idx + 1])
                if "enableDefaultTyping" in full_slice or "activateDefaultTyping" in full_slice:
                    arg_facts.append(
                        ConstraintPredicate(
                            var="arg:default_typing",
                            op="is_true",
                            value=True,
                            source="call_arg",
                            label="ObjectMapper has enableDefaultTyping()",
                            file_path=rel_path,
                            line=lineno,
                        )
                    )
            if "sqlx::query" in low_sym and ".bind(" in stripped:
                guard_stack.append(
                    (
                        lineno,
                        ConstraintPredicate(
                            var="guard:sql_parameterized",
                            op="is_true",
                            value=True,
                            source="code_guard",
                            label="Uses parameterized .bind(...)",
                            file_path=rel_path,
                            line=lineno,
                        ),
                    )
                )
            if tainted:
                arg_facts.append(
                    ConstraintPredicate(
                        var="taint:input_untrusted",
                        op="is_true",
                        value=True,
                        source="taint_flow",
                        label="Untrusted input reaches call arguments",
                        file_path=rel_path,
                        line=lineno,
                    )
                )

            edges.append(
                CallEdge(
                    caller_id=caller_id,
                    callee_id=None,
                    callee_symbol=sym,
                    file_path=rel_path,
                    line=lineno,
                    guards=[p for _, p in guard_stack],
                    arg_facts=arg_facts,
                    tainted=tainted,
                    snippet=stripped,
                )
            )

        idx += 1

    return edges


def analyze_go_file(path: Path, repo_root: Path) -> PythonFileAnalysis:
    """Analyze a Go (.go) source file for HTTP routes, functions, guards, and sink calls."""
    rel_path = path.relative_to(repo_root).as_posix()
    source = path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    is_prod = _is_production_path(rel_path) and not rel_path.endswith("_test.go")
    result = PythonFileAnalysis(rel_path=rel_path)

    # Detect route registrations like `r.POST("/path", handler)` or `http.HandleFunc("/path", handler)`
    route_handlers: Dict[str, str] = {}
    for ln in lines:
        m_gin = re.search(r"\.\s*(GET|POST|PUT|PATCH|DELETE)\(\s*\"([^\"]+)\"\s*,\s*([A-Za-z_][A-Za-z0-9_]*)", ln)
        if m_gin:
            route_handlers[m_gin.group(3)] = f"{m_gin.group(1)} {m_gin.group(2)}"
        m_std = re.search(r"http\.HandleFunc\(\s*\"([^\"]+)\"\s*,\s*([A-Za-z_][A-Za-z0-9_]*)", ln)
        if m_std:
            route_handlers[m_std.group(2)] = f"ANY {m_std.group(1)}"

    for idx, line in enumerate(lines):
        m_fn = re.match(r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)", line)
        if not m_fn:
            continue
        fn_name = m_fn.group(1)
        raw_params = m_fn.group(2)
        params = [p.strip().split()[0] for p in raw_params.split(",") if p.strip()]
        end_idx = _find_matching_brace(lines, idx)
        fn_id = f"go:{rel_path}:{fn_name}"

        route = route_handlers.get(fn_name)
        is_ep = bool(route) or (fn_name == "main" and is_prod)
        if fn_name == "main" and not route:
            route = f"CLI {rel_path}:main"
        ep_kind = "http_route" if fn_name in route_handlers else "cli"

        result.functions.append(
            FunctionNode(
                id=fn_id,
                name=fn_name,
                qualname=fn_name,
                file_path=rel_path,
                line=idx + 1,
                end_line=end_idx + 1,
                language="go",
                is_entrypoint=is_ep,
                is_production=is_prod,
                route=route,
                params=params,
                source_excerpt="\n".join(lines[idx : end_idx + 1]),
            )
        )
        if is_ep:
            result.entrypoints.append(
                Entrypoint(
                    id=fn_id,
                    name=fn_name,
                    kind=ep_kind,  # type: ignore[arg-type]
                    route=route,
                    file_path=rel_path,
                    line=idx + 1,
                    language="go",
                    is_production=is_prod,
                )
            )
        result.edges.extend(
            _scan_body_calls_and_guards(fn_id, rel_path, lines, idx + 1, end_idx, params, is_ep)
        )

    return result


def analyze_java_file(path: Path, repo_root: Path) -> PythonFileAnalysis:
    """Analyze a Java (.java) source file for Spring endpoints, guards, and sink calls."""
    rel_path = path.relative_to(repo_root).as_posix()
    source = path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    is_prod = _is_production_path(rel_path) and "/src/test/" not in f"/{rel_path.lower()}"
    result = PythonFileAnalysis(rel_path=rel_path)

    class_prefix = ""
    for ln in lines[:40]:
        m_cls_map = re.search(r"@RequestMapping\(\s*(?:value\s*=\s*)?\"([^\"]+)\"", ln)
        if m_cls_map:
            class_prefix = m_cls_map.group(1).rstrip("/")

    for idx, line in enumerate(lines):
        m_meth = re.match(
            r"^\s*(?:public|private|protected)\s+(?:static\s+)?[\w<>\[\],\s]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)",
            line,
        )
        if not m_meth:
            continue
        meth_name = m_meth.group(1)
        if meth_name in {"if", "for", "while", "switch", "catch"}:
            continue
        raw_params = m_meth.group(2)
        params = [p.strip().split()[-1] for p in raw_params.split(",") if p.strip()]
        end_idx = _find_matching_brace(lines, idx)
        fn_id = f"java:{rel_path}:{meth_name}"

        # Inspect annotations immediately above method
        route: Optional[str] = None
        is_ep = False
        ep_kind = "http_route"
        for lookback in range(max(0, idx - 4), idx):
            ann = lines[lookback].strip()
            m_map = re.search(
                r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\(\s*(?:value\s*=\s*)?\"([^\"]+)\"",
                ann,
            )
            if m_map:
                verb = m_map.group(1).replace("Mapping", "").upper()
                if verb == "REQUEST":
                    verb = "ANY"
                sub = m_map.group(2)
                route = f"{verb} {class_prefix}{sub if sub.startswith('/') else '/' + sub}"
                is_ep = True
                break

        if not is_ep and meth_name == "main" and is_prod:
            is_ep = True
            ep_kind = "cli"
            route = f"CLI {rel_path}:main"

        result.functions.append(
            FunctionNode(
                id=fn_id,
                name=meth_name,
                qualname=meth_name,
                file_path=rel_path,
                line=idx + 1,
                end_line=end_idx + 1,
                language="java",
                is_entrypoint=is_ep,
                is_production=is_prod,
                route=route,
                params=params,
                source_excerpt="\n".join(lines[idx : end_idx + 1]),
            )
        )
        if is_ep:
            result.entrypoints.append(
                Entrypoint(
                    id=fn_id,
                    name=meth_name,
                    kind=ep_kind,  # type: ignore[arg-type]
                    route=route,
                    file_path=rel_path,
                    line=idx + 1,
                    language="java",
                    is_production=is_prod,
                )
            )
        result.edges.extend(
            _scan_body_calls_and_guards(fn_id, rel_path, lines, idx + 1, end_idx, params, is_ep)
        )

    return result


def analyze_rust_file(path: Path, repo_root: Path) -> PythonFileAnalysis:
    """Analyze a Rust (.rs) source file for Actix/Axum/Rocket handlers, guards, and sink calls."""
    rel_path = path.relative_to(repo_root).as_posix()
    source = path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    is_prod = _is_production_path(rel_path) and not rel_path.endswith("_test.rs")
    result = PythonFileAnalysis(rel_path=rel_path)

    # Detect Axum `.route("/path", post(handler))` registrations
    axum_routes: Dict[str, str] = {}
    for ln in lines:
        m_axum = re.search(r"\.route\(\s*\"([^\"]+)\"\s*,\s*(get|post|put|delete)\(\s*([A-Za-z_][A-Za-z0-9_]*)", ln)
        if m_axum:
            axum_routes[m_axum.group(3)] = f"{m_axum.group(2).upper()} {m_axum.group(1)}"

    for idx, line in enumerate(lines):
        m_fn = re.match(r"^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)", line)
        if not m_fn:
            continue
        fn_name = m_fn.group(1)
        raw_params = m_fn.group(2)
        params = [
            p.split(":", 1)[0].strip().lstrip("mut ")
            for p in raw_params.split(",")
            if p.strip() and "self" not in p.split(":", 1)[0]
        ]
        end_idx = _find_matching_brace(lines, idx)
        fn_id = f"rs:{rel_path}:{fn_name}"

        route = axum_routes.get(fn_name)
        is_ep = bool(route)
        ep_kind = "http_route"
        for lookback in range(max(0, idx - 3), idx):
            ann = lines[lookback].strip()
            m_actix = re.match(r"#\[(get|post|put|delete|patch)\(\s*\"([^\"]+)\"", ann)
            if m_actix:
                route = f"{m_actix.group(1).upper()} {m_actix.group(2)}"
                is_ep = True
                break

        if not is_ep and fn_name == "main" and is_prod:
            is_ep = True
            ep_kind = "cli"
            route = f"CLI {rel_path}:main"

        result.functions.append(
            FunctionNode(
                id=fn_id,
                name=fn_name,
                qualname=fn_name,
                file_path=rel_path,
                line=idx + 1,
                end_line=end_idx + 1,
                language="rust",
                is_entrypoint=is_ep,
                is_production=is_prod,
                route=route,
                params=params,
                source_excerpt="\n".join(lines[idx : end_idx + 1]),
            )
        )
        if is_ep:
            result.entrypoints.append(
                Entrypoint(
                    id=fn_id,
                    name=fn_name,
                    kind=ep_kind,  # type: ignore[arg-type]
                    route=route,
                    file_path=rel_path,
                    line=idx + 1,
                    language="rust",
                    is_production=is_prod,
                )
            )
        result.edges.extend(
            _scan_body_calls_and_guards(fn_id, rel_path, lines, idx + 1, end_idx, params, is_ep)
        )

    return result
