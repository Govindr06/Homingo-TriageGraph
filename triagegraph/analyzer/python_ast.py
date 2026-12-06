"""Deep Python AST analyzer for entrypoints, call edges, branch guards, and argument facts."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Dict, List, Optional, Set, Tuple

from triagegraph.models import ConstraintPredicate, Entrypoint, FunctionNode, CallEdge


HTTP_DECORATOR_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "route", "api_route"}
CLI_DECORATOR_NAMES = {"command", "option", "main"}
WORKER_DECORATOR_NAMES = {"task", "shared_task", "periodic_task"}

SAFE_URL_GUARD_NAMES = {
    "is_safe_public_url",
    "is_allowed_url",
    "validate_outbound_url",
    "check_ssrf_allowlist",
    "is_valid_webhook_url",
}
KEY_SANITIZER_GUARD_NAMES = {
    "sanitize_keys",
    "has_dangerous_keys",
    "validate_safe_keys",
    "strip_proto_keys",
}
AUTH_GUARD_NAMES = {
    "require_admin",
    "is_admin",
    "verify_admin_role",
    "has_permission",
    "is_authenticated",
}
TEMPLATE_SANITIZER_NAMES = {
    "sanitize_template",
    "escape_template",
    "validate_safe_template",
}

TAINT_SOURCE_HINTS = (
    "request",
    "req",
    "payload",
    "body",
    "query",
    "params",
    "headers",
    "user_input",
    "raw_yaml",
    "template_str",
    "url",
    "target_url",
    "webhook_url",
    "xml_data",
    "raw_input",
    "data",
)


@dataclass
class PythonFileAnalysis:
    """Extraction output for a single Python source file."""

    rel_path: str
    functions: List[FunctionNode] = field(default_factory=list)
    entrypoints: List[Entrypoint] = field(default_factory=list)
    edges: List[CallEdge] = field(default_factory=list)
    imports: Dict[str, str] = field(default_factory=dict)


def _is_production_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    parts = norm.split("/")
    if any(p in {"tests", "test", "__tests__", "scripts", "benchmarks", "examples"} for p in parts[:-1]):
        return False
    fname = parts[-1]
    if fname.startswith("test_") or fname.endswith("_test.py") or fname == "conftest.py":
        return False
    return True


def _dotted_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted_name(node.func)
    return None


def _const_bool_or_scalar(node: ast.AST) -> Optional[object]:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (bool, str, int)):
            return node.value
    return None


def _strip_prefix(name: str, prefixes: Tuple[str, ...]) -> str:
    for prefix in prefixes:
        if name.startswith(prefix):
            return name[len(prefix):]
    return name


def _normalize_env_name(raw: str) -> str:
    cleaned = _strip_prefix(raw, ("settings.", "config.", "cfg.", "env.", "os.environ."))
    return cleaned.upper()


def _negate_predicate(pred: ConstraintPredicate) -> ConstraintPredicate:
    if pred.op == "is_true":
        return pred.model_copy(update={"op": "is_false", "label": f"NOT ({pred.label})"})
    if pred.op == "is_false":
        return pred.model_copy(update={"op": "is_true", "label": f"NOT ({pred.label})"})
    if pred.op == "eq":
        return pred.model_copy(update={"op": "neq", "label": f"NOT ({pred.label})"})
    if pred.op == "neq":
        return pred.model_copy(update={"op": "eq", "label": f"NOT ({pred.label})"})
    return pred


def _extract_condition_predicates(
    test: ast.AST,
    file_path: str,
    imports: Dict[str, str],
) -> List[ConstraintPredicate]:
    """Translate Python `if` condition AST into symbolic ConstraintPredicates."""
    line = getattr(test, "lineno", None)

    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        preds: List[ConstraintPredicate] = []
        for val in test.values:
            preds.extend(_extract_condition_predicates(val, file_path, imports))
        return preds

    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = _extract_condition_predicates(test.operand, file_path, imports)
        return [_negate_predicate(p) for p in inner]

    if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        left = _dotted_name(test.left)
        right_val = _const_bool_or_scalar(test.comparators[0])
        op_node = test.ops[0]
        if left and right_val is not None:
            op = "eq" if isinstance(op_node, (ast.Eq, ast.Is)) else "neq" if isinstance(op_node, (ast.NotEq, ast.IsNot)) else None
            if op:
                var = _map_var_name(left)
                return [
                    ConstraintPredicate(
                        var=var,
                        op=op,
                        value=right_val,  # type: ignore[arg-type]
                        source="code_guard",
                        label=f"{left} {'==' if op == 'eq' else '!='} {right_val!r}",
                        file_path=file_path,
                        line=line,
                    )
                ]

    if isinstance(test, ast.Call):
        fn_name = _dotted_name(test.func) or ""
        short_fn = fn_name.split(".")[-1]
        resolved_fn = imports.get(fn_name, fn_name)
        var = _semantic_guard_var(short_fn, resolved_fn)
        return [
            ConstraintPredicate(
                var=var,
                op="is_true",
                value=True,
                source="code_guard",
                label=f"{short_fn}(...) passes",
                file_path=file_path,
                line=line,
            )
        ]

    dotted = _dotted_name(test)
    if dotted:
        var = _map_var_name(dotted)
        return [
            ConstraintPredicate(
                var=var,
                op="is_true",
                value=True,
                source="code_guard",
                label=f"{dotted} is truthy",
                file_path=file_path,
                line=line,
            )
        ]

    return []


def _semantic_guard_var(short_fn: str, resolved_fn: str) -> str:
    low = short_fn.lower()
    if short_fn in SAFE_URL_GUARD_NAMES or ("safe" in low and "url" in low) or "ssrf" in low:
        return "guard:ssrf_validated"
    if short_fn in KEY_SANITIZER_GUARD_NAMES or "sanitize" in low or "escape" in low:
        if "template" in low or "html" in low:
            return "guard:template_sanitized"
        return "guard:input_sanitized"
    if short_fn in AUTH_GUARD_NAMES or "admin" in low or "auth" in low or "permission" in low:
        return "guard:auth_verified"
    if short_fn in TEMPLATE_SANITIZER_NAMES:
        return "guard:template_sanitized"
    return f"guard:{resolved_fn}"


def _map_var_name(dotted: str) -> str:
    low = dotted.lower()
    if dotted.startswith(("settings.", "config.", "cfg.", "env.")):
        return f"env:{_normalize_env_name(dotted)}"
    if dotted.isupper() and len(dotted) >= 3:
        return f"env:{dotted}"
    if "admin" in low or "role" in low or "auth" in low:
        return f"auth:{dotted.split('.')[-1]}"
    if "verify" in low or "tls" in low or "ssl" in low:
        return "arg:verify_tls"
    if "autoescape" in low:
        return "arg:autoescape"
    if "sandbox" in low:
        return "arg:sandboxed"
    if "allow_internal" in low or "ssrf" in low:
        return "guard:ssrf_validated"
    return f"var:{dotted}"


def _stmt_always_terminates(stmt: ast.stmt) -> bool:
    if isinstance(stmt, (ast.Raise, ast.Return)):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        fn = (_dotted_name(stmt.value.func) or "").lower()
        if fn in {"sys.exit", "exit", "abort"}:
            return True
    return False


def _block_always_terminates(stmts: List[ast.stmt]) -> bool:
    return bool(stmts) and _stmt_always_terminates(stmts[-1])


def _detect_decorator_entrypoint(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    rel_path: str,
    is_prod: bool,
) -> Tuple[bool, Optional[str], str]:
    """Return (is_entrypoint, route_string, kind)."""
    for dec in fn_node.decorator_list:
        if isinstance(dec, ast.Call):
            dec_name = _dotted_name(dec.func) or ""
            short = dec_name.split(".")[-1].lower()
            if short in HTTP_DECORATOR_METHODS:
                route_path = "/"
                if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                    route_path = dec.args[0].value
                method = short.upper() if short not in {"route", "api_route"} else "ANY"
                for kw in dec.keywords:
                    if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        vals = [
                            elt.value for elt in kw.value.elts
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                        ]
                        if vals:
                            method = "/".join(vals)
                return True, f"{method} {route_path}", "http_route"
            if short in WORKER_DECORATOR_NAMES:
                return True, f"WORKER {fn_node.name}", "worker"
            if short in CLI_DECORATOR_NAMES:
                return True, f"CLI {fn_node.name}", "cli"
        else:
            dec_name = (_dotted_name(dec) or "").split(".")[-1].lower()
            if dec_name in WORKER_DECORATOR_NAMES:
                return True, f"WORKER {fn_node.name}", "worker"
            if dec_name in CLI_DECORATOR_NAMES:
                return True, f"CLI {fn_node.name}", "cli"

    # Also treat top-level `main()` in non-test scripts as CLI entrypoint when explicitly named main
    if fn_node.name == "main" and not is_prod:
        return True, f"SCRIPT {rel_path}:main", "cli"
    return False, None, "exported_handler"


class _FunctionBodyVisitor(ast.NodeVisitor):
    """Walks a single function body tracking enclosing guards, early-return dominators, and calls."""

    def __init__(
        self,
        caller_id: str,
        rel_path: str,
        source_lines: List[str],
        imports: Dict[str, str],
        local_aliases: Dict[str, str],
        params: List[str],
        is_entrypoint: bool,
    ) -> None:
        self.caller_id = caller_id
        self.rel_path = rel_path
        self.source_lines = source_lines
        self.imports = imports
        self.local_aliases = dict(local_aliases)
        self.params = set(params)
        self.is_entrypoint = is_entrypoint
        self.guard_stack: List[ConstraintPredicate] = []
        self.local_facts: Dict[str, List[ConstraintPredicate]] = {}
        self.tainted_vars: Set[str] = {p for p in params if p.lower() in TAINT_SOURCE_HINTS or is_entrypoint}
        self.edges: List[CallEdge] = []

    def _resolve_symbol(self, raw_name: str) -> str:
        if raw_name in self.local_aliases:
            return self.local_aliases[raw_name]
        parts = raw_name.split(".")
        if parts[0] in self.local_aliases:
            return ".".join([self.local_aliases[parts[0]], *parts[1:]])
        if parts[0] in self.imports:
            return ".".join([self.imports[parts[0]], *parts[1:]])
        return raw_name

    def _snippet(self, line: int) -> str:
        if 1 <= line <= len(self.source_lines):
            return self.source_lines[line - 1].strip()
        return ""

    def _is_expr_tainted(self, node: ast.AST) -> bool:
        for child in ast.walk(node):
            if isinstance(child, ast.Name):
                low = child.id.lower()
                if child.id in self.tainted_vars or any(h in low for h in TAINT_SOURCE_HINTS):
                    return True
            elif isinstance(child, ast.Attribute):
                dotted = (_dotted_name(child) or "").lower()
                if any(h in dotted for h in TAINT_SOURCE_HINTS):
                    return True
        return False

    def _extract_call_arg_facts(
        self,
        call: ast.Call,
        resolved_symbol: str,
        line: int,
    ) -> Tuple[List[ConstraintPredicate], bool]:
        facts: List[ConstraintPredicate] = []
        tainted = any(self._is_expr_tainted(a) for a in call.args) or any(
            self._is_expr_tainted(kw.value) for kw in call.keywords
        )
        sym_low = resolved_symbol.lower()

        # Check keyword arguments
        kw_map = {kw.arg: kw.value for kw in call.keywords if kw.arg}
        if "jinja2" in sym_low or sym_low.endswith("template") or "from_string" in sym_low:
            if "autoescape" in kw_map:
                val = _const_bool_or_scalar(kw_map["autoescape"])
                if isinstance(val, bool):
                    facts.append(
                        ConstraintPredicate(
                            var="arg:autoescape",
                            op="is_true" if val else "is_false",
                            value=val,
                            source="call_arg",
                            label=f"Template autoescape={val}",
                            file_path=self.rel_path,
                            line=line,
                        )
                    )
            else:
                # jinja2.Template defaults autoescape=False unless explicitly set!
                if "jinja2" in sym_low or resolved_symbol.endswith("Template"):
                    facts.append(
                        ConstraintPredicate(
                            var="arg:autoescape",
                            op="is_false",
                            value=False,
                            source="call_arg",
                            label="jinja2.Template defaults autoescape=False",
                            file_path=self.rel_path,
                            line=line,
                        )
                    )
            if "sandboxed" in sym_low:
                facts.append(
                    ConstraintPredicate(
                        var="arg:sandboxed",
                        op="is_true",
                        value=True,
                        source="call_arg",
                        label="Uses jinja2.sandbox.SandboxedEnvironment",
                        file_path=self.rel_path,
                        line=line,
                    )
                )

        if "yaml." in sym_low or sym_low.endswith(".load") or sym_low in {"yaml.load", "yaml.unsafe_load", "yaml.safe_load"}:
            if "safe_load" in sym_low:
                facts.append(
                    ConstraintPredicate(
                        var="arg:loader_unsafe",
                        op="is_false",
                        value=False,
                        source="call_arg",
                        label="yaml.safe_load restricts arbitrary Python object tags",
                        file_path=self.rel_path,
                        line=line,
                    )
                )
            elif "unsafe_load" in sym_low:
                facts.append(
                    ConstraintPredicate(
                        var="arg:loader_unsafe",
                        op="is_true",
                        value=True,
                        source="call_arg",
                        label="yaml.unsafe_load allows arbitrary object deserialization",
                        file_path=self.rel_path,
                        line=line,
                    )
                )
            elif "Loader" in kw_map:
                loader_name = self._resolve_symbol(_dotted_name(kw_map["Loader"]) or "")
                unsafe = any(tag in loader_name for tag in ("FullLoader", "UnsafeLoader", "Loader")) and "SafeLoader" not in loader_name
                facts.append(
                    ConstraintPredicate(
                        var="arg:loader_unsafe",
                        op="is_true" if unsafe else "is_false",
                        value=unsafe,
                        source="call_arg",
                        label=f"yaml.load(..., Loader={loader_name})",
                        file_path=self.rel_path,
                        line=line,
                    )
                )

        if "requests." in sym_low or "httpx." in sym_low or "urllib" in sym_low:
            if "verify" in kw_map:
                val = _const_bool_or_scalar(kw_map["verify"])
                if isinstance(val, bool):
                    facts.append(
                        ConstraintPredicate(
                            var="arg:verify_tls",
                            op="is_true" if val else "is_false",
                            value=val,
                            source="call_arg",
                            label=f"HTTP client verify={val}",
                            file_path=self.rel_path,
                            line=line,
                        )
                    )
            if "allow_redirects" in kw_map:
                val = _const_bool_or_scalar(kw_map["allow_redirects"])
                if isinstance(val, bool):
                    facts.append(
                        ConstraintPredicate(
                            var="arg:allow_redirects",
                            op="is_true" if val else "is_false",
                            value=val,
                            source="call_arg",
                            label=f"allow_redirects={val}",
                            file_path=self.rel_path,
                            line=line,
                        )
                    )

        if "subprocess." in sym_low or "os.system" in sym_low:
            if "shell" in kw_map:
                val = _const_bool_or_scalar(kw_map["shell"])
                if isinstance(val, bool):
                    facts.append(
                        ConstraintPredicate(
                            var="arg:shell_true",
                            op="is_true" if val else "is_false",
                            value=val,
                            source="call_arg",
                            label=f"subprocess shell={val}",
                            file_path=self.rel_path,
                            line=line,
                        )
                    )
            elif "os.system" in sym_low:
                facts.append(
                    ConstraintPredicate(
                        var="arg:shell_true",
                        op="is_true",
                        value=True,
                        source="call_arg",
                        label="os.system always invokes system shell",
                        file_path=self.rel_path,
                        line=line,
                    )
                )

        if tainted:
            facts.append(
                ConstraintPredicate(
                    var="taint:input_untrusted",
                    op="is_true",
                    value=True,
                    source="taint_flow",
                    label="Untrusted/user-controlled input reaches call arguments",
                    file_path=self.rel_path,
                    line=line,
                )
            )
        return facts, tainted

    def _visit_block(self, stmts: List[ast.stmt]) -> None:
        pushed_dominators = 0
        for stmt in stmts:
            if isinstance(stmt, ast.If):
                cond_preds = _extract_condition_predicates(stmt.test, self.rel_path, self.imports)
                # Visit `if` body with cond_preds active
                self.guard_stack.extend(cond_preds)
                self._visit_block(stmt.body)
                for _ in cond_preds:
                    self.guard_stack.pop()

                # Visit `else` body with negated cond_preds
                neg_preds = [_negate_predicate(p) for p in cond_preds]
                if stmt.orelse:
                    self.guard_stack.extend(neg_preds)
                    self._visit_block(stmt.orelse)
                    for _ in neg_preds:
                        self.guard_stack.pop()

                # Guard clause dominator: `if not X: raise/return` means X holds for remaining stmts!
                if _block_always_terminates(stmt.body) and not stmt.orelse:
                    self.guard_stack.extend(neg_preds)
                    pushed_dominators += len(neg_preds)
                elif _block_always_terminates(stmt.orelse):
                    self.guard_stack.extend(cond_preds)
                    pushed_dominators += len(cond_preds)
            else:
                self.visit(stmt)

        for _ in range(pushed_dominators):
            self.guard_stack.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        # Track simple aliasing like `env = SandboxedEnvironment(...)` or `tpl = jinja2.Template(...)`
        if isinstance(node.value, ast.Call):
            fn = _dotted_name(node.value.func)
            if fn:
                resolved = self._resolve_symbol(fn)
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.local_aliases[target.id] = resolved
        elif isinstance(node.value, ast.Name) or isinstance(node.value, ast.Attribute):
            rhs = _dotted_name(node.value)
            if rhs:
                resolved = self._resolve_symbol(rhs)
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.local_aliases[target.id] = resolved

        if self._is_expr_tainted(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.tainted_vars.add(target.id)

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        raw_name = _dotted_name(node.func)
        if raw_name:
            resolved = self._resolve_symbol(raw_name)
            arg_facts, tainted = self._extract_call_arg_facts(node, resolved, node.lineno)
            # If the function explicitly calls a known sanitizer on a variable, propagate sanitized guard
            short = resolved.split(".")[-1]
            self.edges.append(
                CallEdge(
                    caller_id=self.caller_id,
                    callee_id=None,
                    callee_symbol=resolved,
                    file_path=self.rel_path,
                    line=node.lineno,
                    guards=list(self.guard_stack),
                    arg_facts=arg_facts,
                    tainted=tainted,
                    snippet=self._snippet(node.lineno),
                )
            )
            # Post-call sanitizer effect if `sanitize_template(x)` etc. is invoked as statement
            if short in TEMPLATE_SANITIZER_NAMES:
                self.guard_stack.append(
                    ConstraintPredicate(
                        var="guard:template_sanitized",
                        op="is_true",
                        value=True,
                        source="code_guard",
                        label=f"{short}(...) applied",
                        file_path=self.rel_path,
                        line=node.lineno,
                    )
                )
        self.generic_visit(node)


def analyze_python_file(path: Path, repo_root: Path) -> PythonFileAnalysis:
    """Parse one Python file into FunctionNodes, Entrypoints, and CallEdges."""
    rel_path = path.relative_to(repo_root).as_posix()
    source = path.read_text(encoding="utf-8", errors="replace")
    source_lines = source.splitlines()
    result = PythonFileAnalysis(rel_path=rel_path)

    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return result

    module_parts = list(Path(rel_path).with_suffix("").parts)
    if module_parts and module_parts[-1] == "__init__":
        module_parts = module_parts[:-1]
    package_parts = module_parts[:-1]

    # Collect imports
    imports: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".")[0]
                imports[local_name] = alias.name if not alias.asname else alias.name
        elif isinstance(node, ast.ImportFrom):
            base_mod = node.module or ""
            if node.level > 0:
                anchor = package_parts[: max(0, len(package_parts) - (node.level - 1))]
                base_mod = ".".join([*anchor, base_mod]).strip(".")
            for alias in node.names:
                if alias.name == "*":
                    continue
                local_name = alias.asname or alias.name
                full = f"{base_mod}.{alias.name}" if base_mod else alias.name
                imports[local_name] = full

    result.imports = imports
    is_prod = _is_production_path(rel_path)
    has_dunder_main = any(
        isinstance(s, ast.If)
        and "__name__" in (ast.unparse(s.test) if hasattr(ast, "unparse") else "")
        and "__main__" in (ast.unparse(s.test) if hasattr(ast, "unparse") else "")
        for s in tree.body
    )

    def handle_function(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, class_name: Optional[str] = None) -> None:
        qualname = f"{class_name}.{fn_node.name}" if class_name else fn_node.name
        fn_id = f"py:{rel_path}:{qualname}"
        is_ep, route, ep_kind = _detect_decorator_entrypoint(fn_node, rel_path, is_prod)
        if has_dunder_main and route and route.startswith("SCRIPT "):
            is_ep, route = False, None
        end_line = getattr(fn_node, "end_lineno", fn_node.lineno) or fn_node.lineno
        excerpt = "\n".join(source_lines[max(0, fn_node.lineno - 1) : min(len(source_lines), end_line)])
        params = [a.arg for a in fn_node.args.args if a.arg not in {"self", "cls"}]

        fn_model = FunctionNode(
            id=fn_id,
            name=fn_node.name,
            qualname=qualname,
            file_path=rel_path,
            line=fn_node.lineno,
            end_line=end_line,
            language="python",
            is_entrypoint=is_ep,
            is_production=is_prod,
            route=route,
            params=params,
            source_excerpt=excerpt,
        )
        result.functions.append(fn_model)

        if is_ep:
            result.entrypoints.append(
                Entrypoint(
                    id=fn_id,
                    name=qualname,
                    kind=ep_kind,  # type: ignore[arg-type]
                    route=route,
                    file_path=rel_path,
                    line=fn_node.lineno,
                    language="python",
                    is_production=is_prod,
                )
            )

        visitor = _FunctionBodyVisitor(
            caller_id=fn_id,
            rel_path=rel_path,
            source_lines=source_lines,
            imports=imports,
            local_aliases={},
            params=params,
            is_entrypoint=is_ep,
        )
        visitor._visit_block(fn_node.body)
        result.edges.extend(visitor.edges)

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            handle_function(stmt)
        elif isinstance(stmt, ast.ClassDef):
            for sub in stmt.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    handle_function(sub, class_name=stmt.name)
        elif isinstance(stmt, ast.If):
            # Check `if __name__ == "__main__":`
            cond_txt = ast.unparse(stmt.test) if hasattr(ast, "unparse") else ""
            if "__name__" in cond_txt and "__main__" in cond_txt:
                main_id = f"py:{rel_path}:__main__"
                end_line = getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno
                excerpt = "\n".join(source_lines[max(0, stmt.lineno - 1) : min(len(source_lines), end_line)])
                result.functions.append(
                    FunctionNode(
                        id=main_id,
                        name="__main__",
                        qualname="__main__",
                        file_path=rel_path,
                        line=stmt.lineno,
                        end_line=end_line,
                        language="python",
                        is_entrypoint=True,
                        is_production=is_prod,
                        route=f"CLI {rel_path}",
                        params=[],
                        source_excerpt=excerpt,
                    )
                )
                result.entrypoints.append(
                    Entrypoint(
                        id=main_id,
                        name="__main__",
                        kind="cli",
                        route=f"CLI {rel_path}",
                        file_path=rel_path,
                        line=stmt.lineno,
                        language="python",
                        is_production=is_prod,
                    )
                )
                visitor = _FunctionBodyVisitor(
                    caller_id=main_id,
                    rel_path=rel_path,
                    source_lines=source_lines,
                    imports=imports,
                    local_aliases={},
                    params=[],
                    is_entrypoint=True,
                )
                visitor._visit_block(stmt.body)
                result.edges.extend(visitor.edges)

    return result
