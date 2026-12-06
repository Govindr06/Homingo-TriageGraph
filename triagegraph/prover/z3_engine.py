"""Real Z3 SMT solver engine for CVE reachability proofs, SAT witnesses, and UNSAT cores."""

from __future__ import annotations

import time
from typing import Dict, List, Optional, Tuple, Union

import z3

from triagegraph.models import (
    CallPath,
    ConstraintPredicate,
    VulnerabilityContract,
    Z3ProofResult,
)


Scalar = Union[bool, str, int]


def _infer_var_sorts(predicates: List[ConstraintPredicate], env_config: Dict[str, Scalar]) -> Dict[str, str]:
    """Infer Z3 variable sort ('bool', 'int', 'str') consistently across all constraints."""
    sorts: Dict[str, str] = {}
    for k, v in env_config.items():
        var = f"env:{k.upper()}"
        if isinstance(v, bool):
            sorts[var] = "bool"
        elif isinstance(v, int):
            sorts[var] = "int"
        else:
            sorts[var] = "str"

    for p in predicates:
        if p.op in {"is_true", "is_false"} or isinstance(p.value, bool):
            sorts[p.var] = "bool"
        elif isinstance(p.value, int):
            sorts.setdefault(p.var, "int")
        elif isinstance(p.value, str):
            sorts.setdefault(p.var, "str")
        else:
            sorts.setdefault(p.var, "bool")
    return sorts


def _make_z3_var(var_name: str, sort: str) -> z3.ExprRef:
    if sort == "bool":
        return z3.Bool(var_name)
    if sort == "int":
        return z3.Int(var_name)
    return z3.String(var_name)


def _predicate_to_z3(pred: ConstraintPredicate, z3_vars: Dict[str, z3.ExprRef], sorts: Dict[str, str]) -> z3.BoolRef:
    sym = z3_vars[pred.var]
    sort = sorts[pred.var]

    if pred.op == "is_true":
        if sort == "bool":
            return sym == z3.BoolVal(True)
        if sort == "int":
            return sym != z3.IntVal(0)
        return sym != z3.StringVal("")

    if pred.op == "is_false":
        if sort == "bool":
            return sym == z3.BoolVal(False)
        if sort == "int":
            return sym == z3.IntVal(0)
        return sym == z3.StringVal("")

    val = pred.value
    if sort == "bool":
        bval = bool(val) if not isinstance(val, str) else val.lower() in {"true", "1", "yes"}
        lit = z3.BoolVal(bval)
    elif sort == "int":
        lit = z3.IntVal(int(val) if val is not None else 0)
    else:
        lit = z3.StringVal(str(val) if val is not None else "")

    return (sym == lit) if pred.op == "eq" else (sym != lit)


def _extract_model_dict(model: z3.ModelRef, z3_vars: Dict[str, z3.ExprRef]) -> Dict[str, Scalar]:
    out: Dict[str, Scalar] = {}
    for name, sym in sorted(z3_vars.items()):
        val = model.eval(sym, model_completion=True)
        if z3.is_true(val):
            out[name] = True
        elif z3.is_false(val):
            out[name] = False
        elif z3.is_int_value(val):
            out[name] = val.as_long()
        elif z3.is_string_value(val):
            out[name] = val.as_string()
        else:
            out[name] = str(val)
    return out


def prove_single_path(
    contract: VulnerabilityContract,
    path: CallPath,
    env_config: Dict[str, Scalar],
) -> Z3ProofResult:
    """Solve path guards + env config + call facts + CVE exploit preconditions using Z3."""
    t0 = time.perf_counter()

    # Combine all constraints acting on this path
    all_preds: List[Tuple[str, ConstraintPredicate]] = []

    # 1. Production environment constraints
    for k, v in sorted(env_config.items()):
        var = f"env:{k.upper()}"
        pred = ConstraintPredicate(
            var=var,
            op="eq",
            value=v,
            source="env_config",
            label=f"Deployment env {k}={v!r}",
        )
        all_preds.append((f"env:{k.upper()}={v!r}", pred))

    # 2. Enclosing code branch guards & early-return dominators
    for idx, g in enumerate(path.guards):
        loc = f"@{g.file_path}:{g.line}" if g.file_path and g.line else ""
        tag = f"guard[{idx}]{loc}:{g.label or g.var}"
        all_preds.append((tag, g))

    # 3. Call-site argument facts
    for idx, af in enumerate(path.arg_facts):
        loc = f"@{af.file_path}:{af.line}" if af.file_path and af.line else ""
        tag = f"call_arg[{idx}]{loc}:{af.label or af.var}"
        all_preds.append((tag, af))

    # If path never received untrusted input, explicitly assert taint:input_untrusted == False
    if not path.tainted and not any(af.var == "taint:input_untrusted" for af in path.arg_facts):
        all_preds.append(
            (
                "dataflow:no_untrusted_input",
                ConstraintPredicate(
                    var="taint:input_untrusted",
                    op="is_false",
                    value=False,
                    source="taint_flow",
                    label="Only constant/trusted data flows into sink",
                ),
            )
        )

    # 4. CVE exploit preconditions compiled from advisory
    for idx, pre in enumerate(contract.exploit_preconditions):
        tag = f"cve[{idx}]:{pre.label or pre.var}"
        all_preds.append((tag, pre))

    sorts = _infer_var_sorts([p for _, p in all_preds], env_config)
    z3_vars = {name: _make_z3_var(name, sort) for name, sort in sorts.items()}

    solver = z3.Solver()
    solver.set(unsat_core=True)

    # Deduplicate tracking labels safely
    used_labels: Dict[str, int] = {}
    label_descriptions: Dict[str, str] = {}

    for raw_tag, pred in all_preds:
        count = used_labels.get(raw_tag, 0)
        used_labels[raw_tag] = count + 1
        track_name = raw_tag if count == 0 else f"{raw_tag}#{count}"
        label_descriptions[track_name] = pred.label or track_name
        expr = _predicate_to_z3(pred, z3_vars, sorts)
        solver.assert_and_track(expr, z3.Bool(track_name))

    smt2_formula = solver.to_smt2()
    status = solver.check()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    if status == z3.sat:
        model = solver.model()
        witness = _extract_model_dict(model, z3_vars)
        if path.entrypoint.route:
            witness["entrypoint_route"] = path.entrypoint.route
        witness["sink_location"] = f"{path.sink_file}:{path.sink_line}"
        return Z3ProofResult(
            verdict="REACHABLE",
            solver_status="sat",
            solve_time_ms=elapsed_ms,
            smt2_formula=smt2_formula,
            sat_witness=witness,
            unsat_core=[],
            blocking_reasons=[],
            reachable_path=path,
            evaluated_paths_count=1,
        )

    core_syms = [str(c) for c in solver.unsat_core()]
    reasons = [label_descriptions.get(c, c) for c in core_syms]
    return Z3ProofResult(
        verdict="MITIGATED",
        solver_status="unsat",
        solve_time_ms=elapsed_ms,
        smt2_formula=smt2_formula,
        sat_witness={},
        unsat_core=core_syms,
        blocking_reasons=reasons,
        reachable_path=path,
        evaluated_paths_count=1,
    )


def prove_vulnerability_reachability(
    contract: VulnerabilityContract,
    paths: List[CallPath],
    env_config: Dict[str, Scalar],
) -> Z3ProofResult:
    """Prove whether a CVE is REACHABLE (SAT), MITIGATED (all paths UNSAT), or UNREACHABLE (no path)."""
    if not paths:
        smt2 = (
            f"; TriageGraph Formal Verdict: UNREACHABLE (NO_PATH)\n"
            f"; CVE: {contract.cve_id} ({contract.package})\n"
            f"; Vulnerable symbols: {', '.join(contract.vulnerable_symbols)}\n"
            f"; Call-graph enumeration found 0 paths from production entrypoints.\n"
            f"(declare-const path_exists Bool)\n"
            f"(assert (= path_exists false))\n"
            f"(check-sat)\n"
        )
        return Z3ProofResult(
            verdict="UNREACHABLE",
            solver_status="no_path",
            solve_time_ms=0.05,
            smt2_formula=smt2,
            sat_witness={},
            unsat_core=["callgraph:0_paths_from_prod_entrypoints"],
            blocking_reasons=[
                f"No call path exists from any production entrypoint to {', '.join(contract.vulnerable_symbols)}"
            ],
            reachable_path=None,
            evaluated_paths_count=0,
        )

    total_ms = 0.0
    unsat_proofs: List[Z3ProofResult] = []

    for path in paths:
        proof = prove_single_path(contract, path, env_config)
        total_ms += proof.solve_time_ms
        if proof.verdict == "REACHABLE":
            return proof.model_copy(
                update={
                    "solve_time_ms": round(total_ms, 3),
                    "evaluated_paths_count": len(unsat_proofs) + 1,
                }
            )
        unsat_proofs.append(proof)

    # All candidate call paths were mathematically proven UNSAT
    primary = unsat_proofs[0]
    merged_core: List[str] = []
    merged_reasons: List[str] = []
    for p in unsat_proofs:
        for c in p.unsat_core:
            if c not in merged_core:
                merged_core.append(c)
        for r in p.blocking_reasons:
            if r not in merged_reasons:
                merged_reasons.append(r)

    return primary.model_copy(
        update={
            "solve_time_ms": round(total_ms, 3),
            "unsat_core": merged_core,
            "blocking_reasons": merged_reasons,
            "evaluated_paths_count": len(paths),
        }
    )
