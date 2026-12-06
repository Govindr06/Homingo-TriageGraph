"""Tests for TypeScript/JavaScript AST extractor via TypeScript Compiler API."""

from pathlib import Path
from triagegraph.analyzer.callgraph import build_call_graph


DEMO_FINPAY = Path(__file__).resolve().parent.parent / "demo_repos" / "finpay_core"


def test_typescript_express_routes_and_guards():
    cg = build_call_graph(DEMO_FINPAY)
    ts_routes = {ep.route for ep in cg.entrypoints if ep.language == "typescript"}
    assert "POST /gateway/reports/compile" in ts_routes
    assert "POST /gateway/config/merge" in ts_routes
    assert "POST /gateway/webhooks/proxy" in ts_routes

    # lodash.template should be directly reachable without sanitizer guard
    tpl_paths = cg.find_paths_to_symbols(["lodash.template", "_.template"], ecosystem="npm")
    assert len(tpl_paths) == 1
    assert tpl_paths[0].tainted is True
    assert any(af.var == "arg:template_compiled" for af in tpl_paths[0].arg_facts)

    # lodash.merge should carry early-return key sanitizer guard
    merge_paths = cg.find_paths_to_symbols(["lodash.merge", "_.merge"], ecosystem="npm")
    assert len(merge_paths) == 1
    assert any(g.var == "guard:input_sanitized" and g.op == "is_true" for g in merge_paths[0].guards)

    # axios.post should carry SSRF origin guard
    axios_paths = cg.find_paths_to_symbols(["axios.post"], ecosystem="npm")
    assert len(axios_paths) == 1
    assert any(g.var == "guard:ssrf_validated" and g.op == "is_true" for g in axios_paths[0].guards)
