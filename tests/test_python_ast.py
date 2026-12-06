"""Tests for Python AST call-graph, guard dominator, and argument fact extraction."""

from pathlib import Path
from triagegraph.analyzer.callgraph import build_call_graph


DEMO_FINPAY = Path(__file__).resolve().parent.parent / "demo_repos" / "finpay_core"


def test_finpay_python_entrypoints_and_non_prod_exclusion():
    cg = build_call_graph(DEMO_FINPAY)
    prod_routes = {ep.route for ep in cg.entrypoints if ep.is_production and ep.language == "python"}
    assert "POST /api/v1/invoices/preview" in prod_routes
    assert "POST /api/v1/partners/legacy-import" in prod_routes
    assert "POST /api/v1/webhooks/dispatch" in prod_routes

    # scripts/dev_seed.py must NOT yield production paths to PIL.ImageMath.eval
    pillow_prod_paths = cg.find_paths_to_symbols(["PIL.ImageMath.eval", "ImageMath.eval"], ecosystem="PyPI")
    assert pillow_prod_paths == []

    # When include_non_prod=True, dev_seed.py path IS discovered
    pillow_dev_paths = cg.find_paths_to_symbols(
        ["PIL.ImageMath.eval", "ImageMath.eval"], ecosystem="PyPI", include_non_prod=True
    )
    assert len(pillow_dev_paths) == 1
    assert pillow_dev_paths[0].sink_file == "scripts/dev_seed.py"


def test_python_early_return_guard_and_arg_facts():
    cg = build_call_graph(DEMO_FINPAY)
    yaml_paths = cg.find_paths_to_symbols(["yaml.load"], ecosystem="PyPI")
    assert len(yaml_paths) == 1
    yp = yaml_paths[0]
    assert any(g.var == "env:ENABLE_LEGACY_YAML_IMPORT" and g.op == "is_true" for g in yp.guards)
    assert any(af.var == "arg:loader_unsafe" and af.value is True for af in yp.arg_facts)

    jinja_paths = cg.find_paths_to_symbols(["jinja2.Template"], ecosystem="PyPI")
    assert len(jinja_paths) == 1
    jp = jinja_paths[0]
    assert jp.tainted is True
    assert any(af.var == "arg:autoescape" and af.value is False for af in jp.arg_facts)
