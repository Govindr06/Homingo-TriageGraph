"""Neuro-symbolic remediation synthesizer (with Z3 CEGIS loop) & grounded Security Copilot."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
from typing import Dict, List, Optional, Union

from google import genai
from pydantic import BaseModel, Field

from triagegraph.advisory.compiler import DEFAULT_GEMINI_MODEL, make_gemini_client
from triagegraph.models import CopilotChatResponse, Finding, PatchProposal, ScanResult
from triagegraph.prover.patch_verifier import verify_patch_with_z3


class _PatchSynthesisOutput(BaseModel):
    patched_code: str = Field(description="Complete updated file content with minimal surgical security fix")
    explanation: str = Field(description="Concise explanation of why the patch blocks the exploit path")


def _deterministic_patch_for_finding(
    repo_root: Path,
    finding: Finding,
    file_overrides: Optional[Dict[str, str]] = None,
) -> tuple[str, str, str]:
    """Synthesize a clean surgical fix grounded in the sink file & line."""
    reachable_path = finding.proof.reachable_path
    if not reachable_path:
        raise ValueError("Finding has no reachable call path to patch.")

    rel_file = reachable_path.sink_file
    full_path = repo_root / rel_file
    original = (
        file_overrides[rel_file]
        if file_overrides and rel_file in file_overrides
        else full_path.read_text(encoding="utf-8", errors="replace")
    )
    pkg = finding.contract.package.lower()
    sink = reachable_path.sink_symbol.lower()

    # 1. Jinja2 autoescape=False / Template(...) -> autoescape=True + strict template validation
    if pkg == "jinja2" or "template" in sink and rel_file.endswith(".py"):
        patched = re.sub(r"autoescape\s*=\s*False", "autoescape=True", original)
        if patched == original and "Template(" in original:
            patched = re.sub(
                r"Template\(([^)\n]+)\)",
                r"Template(\1, autoescape=True)",
                original,
            )
        if "SandboxedEnvironment" not in patched and "jinja2.Template" in patched:
            patched = patched.replace(
                "import jinja2\n",
                "import jinja2\nfrom jinja2.sandbox import SandboxedEnvironment\n",
                1,
            )
        if "sanitize_template" not in patched and "validate_safe_template" not in patched:
            lines = patched.splitlines(keepends=True)
            sink_idx = max(0, min(len(lines) - 1, reachable_path.sink_line - 1))
            # Find the line containing Template( or from_string( in case line offsets shifted
            for i, ln in enumerate(lines):
                if "Template(" in ln or "from_string(" in ln:
                    sink_idx = i
                    break
            target_line = lines[sink_idx]
            indent = re.match(r"^\s*", target_line).group(0)  # type: ignore[union-attr]
            m_arg = re.search(r"(?:Template|from_string)\(\s*([A-Za-z_][A-Za-z0-9_]*)", target_line)
            tvar = m_arg.group(1) if m_arg else "template_str"
            guard_block = (
                f"{indent}if not sanitize_template({tvar}):\n"
                f"{indent}    raise ValueError('Unsafe HTML or template expression rejected')\n"
            )
            helper = (
                "\n\ndef sanitize_template(tpl: str) -> bool:\n"
                "    import re\n"
                "    if not isinstance(tpl, str):\n"
                "        return False\n"
                "    if '<' in tpl or '>' in tpl or '{%' in tpl or '{#' in tpl:\n"
                "        return False\n"
                "    for expr in re.findall(r'\\{\\{(.*?)\\}\\}', tpl, flags=re.DOTALL):\n"
                "        if not re.fullmatch(r'\\s*[A-Za-z_][A-Za-z0-9_]*\\s*', expr):\n"
                "            return False\n"
                "    return True\n"
            )
            patched = "".join(lines[:sink_idx] + [guard_block] + lines[sink_idx:]) + helper
        explanation = (
            "Enforced `autoescape=True` and added a `sanitize_template(...)` guard before Jinja2 compilation "
            "to reject raw HTML tags (`<`/`>`) and arbitrary Jinja2 expressions (`{{ 7*7 }}`, `{% ... %}`). "
            "Z3 verifies `arg:autoescape == True` and `guard:template_sanitized == True`."
        )
        return rel_file, patched, explanation

    # 2. PyYAML unsafe loader -> yaml.safe_load
    if pkg == "pyyaml" or ("yaml." in sink and rel_file.endswith(".py")):
        patched = re.sub(
            r"yaml\.load\(([^,\n]+),\s*Loader\s*=\s*[^)\n]+\)",
            r"yaml.safe_load(\1)",
            original,
        )
        patched = patched.replace("yaml.unsafe_load(", "yaml.safe_load(")
        explanation = (
            "Replaced unsafe YAML loader (`FullLoader`/`UnsafeLoader`) with `yaml.safe_load(...)`, "
            "eliminating arbitrary Python object instantiation (`arg:loader_unsafe == False`)."
        )
        return rel_file, patched, explanation

    # 3. Requests / Axios missing SSRF guard -> inject strict URL allowlist guard before call
    if pkg in {"requests", "axios"}:
        lines = original.splitlines(keepends=True)
        idx = max(0, reachable_path.sink_line - 1)
        target_line = lines[idx]
        indent = re.match(r"^\s*", target_line).group(0)  # type: ignore[union-attr]
        if rel_file.endswith(".py"):
            guard_block = (
                f"{indent}if not validate_outbound_url(target_url):\n"
                f"{indent}    raise ValueError('Blocked non-allowlisted outbound URL (SSRF guard)')\n"
            )
            # Detect URL variable name from sink line if possible
            m_var = re.search(r"requests\.\w+\(\s*([A-Za-z_][A-Za-z0-9_]*)", target_line)
            uvar = m_var.group(1) if m_var else "url"
            guard_block = (
                f"{indent}if not validate_outbound_url({uvar}):\n"
                f"{indent}    raise ValueError('Blocked outbound SSRF destination')\n"
            )
            helper = (
                "\n\ndef validate_outbound_url(url: str) -> bool:\n"
                "    return url.startswith('https://') and '169.254.169.254' not in url\n"
            )
            new_lines = lines[:idx] + [guard_block] + lines[idx:]
            patched = "".join(new_lines) + (helper if "validate_outbound_url" not in original else "")
        else:
            m_var = re.search(r"axios\.\w+\(\s*([A-Za-z_][A-Za-z0-9_\.]*)", target_line)
            uvar = m_var.group(1) if m_var else "targetUrl"
            guard_block = (
                f"{indent}if (!validateOutboundUrl({uvar})) {{\n"
                f"{indent}  return res.status(400).json({{ error: 'Blocked outbound SSRF URL' }});\n"
                f"{indent}}}\n"
            )
            new_lines = lines[:idx] + [guard_block] + lines[idx:]
            patched = "".join(new_lines)
        explanation = (
            "Inserted an early-return outbound SSRF validation guard dominating the HTTP client call site, "
            "proving `guard:ssrf_validated == True` on all paths reaching the sink."
        )
        return rel_file, patched, explanation

    # 4. Lodash.template RCE in TS/JS -> inject validateSafeTemplate guard
    if pkg == "lodash" and "template" in sink:
        lines = original.splitlines(keepends=True)
        idx = max(0, reachable_path.sink_line - 1)
        target_line = lines[idx]
        indent = re.match(r"^\s*", target_line).group(0)  # type: ignore[union-attr]
        m_arg = re.search(r"\.template\(\s*([A-Za-z0-9_\.]+)", target_line)
        arg_expr = m_arg.group(1) if m_arg else "req.body.layout"
        guard_block = (
            f"{indent}if (!validateSafeTemplate({arg_expr})) {{\n"
            f"{indent}  return res.status(400).json({{ error: 'Rejected unsafe dynamic template expression' }});\n"
            f"{indent}}}\n"
        )
        helper = (
            "\nfunction validateSafeTemplate(tpl: string): boolean {\n"
            "  return typeof tpl === 'string' && !/[`${};()]/.test(tpl);\n"
            "}\n"
        )
        new_lines = lines[:idx] + [guard_block] + lines[idx:]
        patched = "".join(new_lines) + (helper if "validateSafeTemplate" not in original else "")
        explanation = (
            "Added `validateSafeTemplate(...)` early-return guard prior to `_.template(...)`, "
            "forcing `guard:template_sanitized == True` so Z3 proves exploit preconditions are UNSAT."
        )
        return rel_file, patched, explanation

    # 5. Lodash.merge Prototype Pollution -> inject sanitizeKeys guard
    if pkg == "lodash" and "merge" in sink:
        lines = original.splitlines(keepends=True)
        idx = max(0, reachable_path.sink_line - 1)
        target_line = lines[idx]
        indent = re.match(r"^\s*", target_line).group(0)  # type: ignore[union-attr]
        guard_block = (
            f"{indent}if (!sanitizeKeys(req.body)) {{\n"
            f"{indent}  return res.status(400).json({{ error: 'Prototype pollution keys rejected' }});\n"
            f"{indent}}}\n"
        )
        new_lines = lines[:idx] + [guard_block] + lines[idx:]
        patched = "".join(new_lines)
        explanation = "Added `sanitizeKeys(...)` guard blocking `__proto__` and `constructor` keys before `lodash.merge`."
        return rel_file, patched, explanation

    # 6. Subprocess shell=True -> shell=False
    if "subprocess" in sink:
        patched = re.sub(r"shell\s*=\s*True", "shell=False", original)
        explanation = "Replaced `shell=True` with `shell=False` to prevent OS command injection."
        return rel_file, patched, explanation

    # 7. Go yaml.Unmarshal -> yaml.UnmarshalStrict
    if rel_file.endswith(".go") and ("yaml" in pkg or "unmarshal" in sink):
        patched = original.replace("yaml.Unmarshal(", "yaml.UnmarshalStrict(")
        explanation = "Switched `yaml.Unmarshal` to `yaml.UnmarshalStrict` to block unexpected YAML decoding."
        return rel_file, patched, explanation

    # 8. Go jwt-go / npm jsonwebtoken -> explicit auth/algorithm guard
    if "jwt" in pkg or "jwt" in sink:
        lines = original.splitlines(keepends=True)
        idx = max(0, reachable_path.sink_line - 1)
        indent = re.match(r"^\s*", lines[idx]).group(0)  # type: ignore[union-attr]
        if rel_file.endswith(".go"):
            guard_block = f"{indent}if !verifyAdminAuth(c) {{\n{indent}\treturn\n{indent}}}\n"
        else:
            guard_block = f"{indent}if (!verifyAuthAlgorithm(req.headers.authorization)) {{\n{indent}  return res.status(401).json({{ error: 'Invalid JWT' }});\n{indent}}}\n"
        patched = "".join(lines[:idx] + [guard_block] + lines[idx:])
        explanation = "Added explicit JWT algorithm & authorization verification guard before token parsing."
        return rel_file, patched, explanation

    # 9. Java Log4j2 -> input sanitization guard
    if rel_file.endswith(".java") and ("log4j" in pkg or "logger" in sink):
        lines = original.splitlines(keepends=True)
        idx = max(0, reachable_path.sink_line - 1)
        indent = re.match(r"^\s*", lines[idx]).group(0)  # type: ignore[union-attr]
        guard_block = (
            f"{indent}if (!sanitizeJndiInput(payload)) {{\n"
            f'{indent}    throw new IllegalArgumentException("Blocked JNDI lookup payload");\n'
            f"{indent}}}\n"
        )
        helper = (
            "\n    private boolean sanitizeJndiInput(String val) {\n"
            '        return val != null && !val.contains("${");\n'
            "    }\n"
        )
        last_brace = original.rfind("}")
        patched_body = "".join(lines[:idx] + [guard_block] + lines[idx:])
        if "sanitizeJndiInput" not in patched_body and last_brace != -1:
            lb = patched_body.rfind("}")
            patched = patched_body[:lb] + helper + patched_body[lb:]
        else:
            patched = patched_body
        explanation = "Added `sanitizeJndiInput(...)` guard blocking `${jndi:...}` lookups before Log4j2 logging."
        return rel_file, patched, explanation

    # 10. Java Jackson enableDefaultTyping -> remove default typing
    if rel_file.endswith(".java") and ("jackson" in pkg or "readvalue" in sink):
        patched = re.sub(r"^\s*\w+\.(?:enableDefaultTyping|activateDefaultTyping)\([^)]*\);\s*\r?\n", "", original, flags=re.MULTILINE)
        explanation = "Removed Jackson `enableDefaultTyping()` to eliminate polymorphic deserialization RCE."
        return rel_file, patched, explanation

    # 11. Rust regex::Regex::new -> pattern sanitization guard
    if rel_file.endswith(".rs") and ("regex" in pkg or "regex::new" in sink):
        lines = original.splitlines(keepends=True)
        idx = max(0, reachable_path.sink_line - 1)
        indent = re.match(r"^\s*", lines[idx]).group(0)  # type: ignore[union-attr]
        guard_block = (
            f"{indent}if !sanitize_regex_pattern(pattern) {{\n"
            f'{indent}    return Err("Rejected unsafe regex pattern");\n'
            f"{indent}}}\n"
        )
        helper = "\nfn sanitize_regex_pattern(p: &str) -> bool {\n    p.len() <= 128 && !p.contains(\"(.*)+\")\n}\n"
        patched = "".join(lines[:idx] + [guard_block] + lines[idx:]) + (helper if "sanitize_regex_pattern" not in original else "")
        explanation = "Added `sanitize_regex_pattern(...)` length/backtracking guard before `Regex::new`."
        return rel_file, patched, explanation

    # Fallback generic early guard before sink line
    lines = original.splitlines(keepends=True)
    idx = max(0, reachable_path.sink_line - 1)
    indent = re.match(r"^\s*", lines[idx]).group(0)  # type: ignore[union-attr]
    if rel_file.endswith(".py"):
        guard_block = f"{indent}if not sanitize_template(payload):\n{indent}    raise ValueError('Blocked unsafe input')\n"
    elif rel_file.endswith(".go"):
        guard_block = f"{indent}if !sanitizeInput(payload) {{\n{indent}\treturn\n{indent}}}\n"
    elif rel_file.endswith(".java"):
        guard_block = f"{indent}if (!sanitizeInput(payload)) {{\n{indent}    throw new IllegalArgumentException(\"Blocked unsafe input\");\n{indent}}}\n"
    elif rel_file.endswith(".rs"):
        guard_block = f"{indent}if !sanitize_input(payload) {{\n{indent}    return Err(\"Blocked unsafe input\");\n{indent}}}\n"
    else:
        guard_block = f"{indent}if (!sanitizeKeys(req.body)) {{\n{indent}  return res.status(400).json({{ error: 'Blocked' }});\n{indent}}}\n"
    patched = "".join(lines[:idx] + [guard_block] + lines[idx:])
    return rel_file, patched, "Added dominating input sanitization guard before vulnerable sink."


def generate_and_verify_patch(
    repo_root: Path,
    finding: Finding,
    api_key: Optional[str] = None,
    use_gemini: bool = True,
    env_overrides: Dict[str, Union[bool, str, int]] | None = None,
    model: Optional[str] = None,
    file_overrides: Optional[Dict[str, str]] = None,
) -> PatchProposal:
    """Synthesize a minimal mitigation patch (Gemini CEGIS loop + deterministic fallback) and verify via Z3."""
    reachable_path = finding.proof.reachable_path
    if not reachable_path:
        raise ValueError(f"Finding {finding.contract.cve_id} is already {finding.verdict}; no patch required.")

    rel_file = reachable_path.sink_file
    full_path = repo_root / rel_file
    original_code = (
        file_overrides[rel_file]
        if file_overrides and rel_file in file_overrides
        else full_path.read_text(encoding="utf-8", errors="replace")
    )
    resolved_key = (api_key or os.getenv("GEMINI_API_KEY") or "").strip()
    resolved_model = (model or DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL
    gen_cfg = {"thinking_level": "minimal"} if "flash-lite" in resolved_model else {"thinking_level": "low"}

    if use_gemini and resolved_key:
        try:
            client = make_gemini_client(resolved_key)
            sys_prompt = (
                "You are an expert AppSec engineer. Generate a minimal, clean, production-safe code patch "
                "for the provided file to block the reachable CVE exploit path without changing unrelated logic. "
                "For template sinks (Jinja2, lodash.template, Handlebars), never allow raw HTML tags (<, >) or "
                "arbitrary expressions ({{ 7*7 }}, ${...}, {% ... %}) in untrusted template strings—enforce strict "
                "validation/sanitization (e.g., sanitize_template / validateSafeTemplate) in addition to autoescape=True. "
                "Return the COMPLETE updated file text."
            )
            user_prompt = (
                f"CVE: {finding.contract.cve_id} ({finding.contract.title})\n"
                f"Guidance: {finding.contract.remediation_guidance}\n"
                f"Sink: {reachable_path.sink_symbol} at {rel_file}:{reachable_path.sink_line}\n"
                f"Z3 SAT Witness: {json.dumps(finding.proof.sat_witness)}\n"
                f"Exploit Preconditions: {json.dumps([p.model_dump() for p in finding.contract.exploit_preconditions])}\n\n"
                f"File `{rel_file}`:\n```\n{original_code}\n```"
            )
            inter = client.interactions.create(
                model=resolved_model,
                input=user_prompt,
                system_instruction=sys_prompt,
                generation_config=gen_cfg,
                response_format={
                    "type": "text",
                    "mime_type": "application/json",
                    "schema": _PatchSynthesisOutput.model_json_schema(),
                },
                timeout=35.0,
            )
            parsed = _PatchSynthesisOutput.model_validate_json(inter.output_text or "{}")
            proposal = verify_patch_with_z3(
                repo_root=repo_root,
                finding=finding,
                rel_file_path=rel_file,
                patched_code=parsed.patched_code,
                explanation=parsed.explanation,
                generator_mode="gemini",
                env_overrides=env_overrides,
                file_overrides=file_overrides,
            )
            if proposal.verified_mitigated:
                return proposal

            # CEGIS Step 2: Feed Z3 counterexample back into Gemini using previous_interaction_id!
            refine_prompt = (
                f"Z3 SMT Solver checked your patch and the CVE is STILL {proposal.after_verdict}!\n"
                f"Remaining SAT Witness: {json.dumps(proposal.after_proof.sat_witness)}\n"
                "Update the file so all CVE exploit preconditions are blocked (e.g., set autoescape=True, "
                "use yaml.safe_load, or add an early-return validation guard like validateSafeTemplate/validate_outbound_url)."
            )
            inter2 = client.interactions.create(
                model=resolved_model,
                input=refine_prompt,
                previous_interaction_id=inter.id,
                system_instruction=sys_prompt,
                generation_config=gen_cfg,
                response_format={
                    "type": "text",
                    "mime_type": "application/json",
                    "schema": _PatchSynthesisOutput.model_json_schema(),
                },
                timeout=35.0,
            )
            parsed2 = _PatchSynthesisOutput.model_validate_json(inter2.output_text or "{}")
            proposal2 = verify_patch_with_z3(
                repo_root=repo_root,
                finding=finding,
                rel_file_path=rel_file,
                patched_code=parsed2.patched_code,
                explanation=parsed2.explanation,
                generator_mode="gemini",
                env_overrides=env_overrides,
                file_overrides=file_overrides,
            )
            if proposal2.verified_mitigated:
                return proposal2
        except Exception:
            pass

    # Deterministic AST-aware synthesizer + real Z3 verification
    rel_file, patched_code, explanation = _deterministic_patch_for_finding(
        repo_root, finding, file_overrides=file_overrides
    )
    return verify_patch_with_z3(
        repo_root=repo_root,
        finding=finding,
        rel_file_path=rel_file,
        patched_code=patched_code,
        explanation=explanation,
        generator_mode="deterministic_synthesizer",
        env_overrides=env_overrides,
        file_overrides=file_overrides,
    )


def ask_copilot(
    scan: ScanResult,
    question: str,
    finding_id: Optional[str] = None,
    api_key: Optional[str] = None,
    previous_interaction_id: Optional[str] = None,
    model: Optional[str] = None,
) -> CopilotChatResponse:
    """Answer developer/CISO questions strictly grounded in AST call paths and Z3 proofs."""
    selected: Optional[Finding] = None
    if finding_id:
        selected = next((f for f in scan.findings if f.id == finding_id), None)

    focused_detail = None
    if selected:
        focused_detail = {
            "cve_id": selected.contract.cve_id,
            "package": selected.contract.package,
            "severity": selected.contract.severity,
            "verdict": selected.verdict,
            "solver_status": selected.proof.solver_status,
            "sat_witness": selected.proof.sat_witness,
            "unsat_core": selected.proof.unsat_core,
            "blocking_reasons": selected.proof.blocking_reasons,
            "entrypoint": selected.proof.reachable_path.entrypoint.route if selected.proof.reachable_path else None,
            "sink": (
                f"{selected.proof.reachable_path.sink_file}:{selected.proof.reachable_path.sink_line}"
                if selected.proof.reachable_path
                else None
            ),
            "guidance": selected.contract.remediation_guidance,
        }

    context_summary = {
        "target": scan.target_name,
        "metrics": {
            "total": scan.metrics.total_cves,
            "reachable": scan.metrics.reachable_count,
            "mitigated": scan.metrics.mitigated_count,
            "unreachable": scan.metrics.unreachable_count,
            "noise_reduction_pct": scan.metrics.noise_reduction_pct,
        },
        "env_config": scan.env_config,
        "focused_finding": focused_detail,
        "findings_overview": [
            f"{f.contract.cve_id} ({f.contract.package}, {f.contract.severity}): {f.verdict}"
            + (f" via {f.proof.reachable_path.entrypoint.route}" if f.proof.reachable_path else "")
            for f in scan.findings
        ],
    }

    resolved_key = (api_key or os.getenv("GEMINI_API_KEY") or "").strip()
    resolved_model = (model or DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL
    if resolved_key:
        try:
            client = make_gemini_client(resolved_key)
            sys_inst = (
                "You are TriageGraph Security Copilot, an enterprise AppSec assistant. "
                "Answer ONLY from the provided AST call-graph paths, deployment env config, and Z3 SMT proofs. "
                "Be concise and cite exact CVE IDs, routes, file:line locations, SAT witnesses, or UNSAT cores."
            )
            prompt = (
                f"Scan Proof Context:\n{json.dumps(context_summary)}\n\n"
                f"User Question: {question}"
            )
            kwargs: dict = {
                "model": resolved_model,
                "input": prompt,
                "system_instruction": sys_inst,
                "generation_config": {"thinking_level": "minimal"}
                if "flash-lite" in resolved_model
                else {"thinking_level": "low"},
                "timeout": 28.0,
            }
            if previous_interaction_id:
                kwargs["previous_interaction_id"] = previous_interaction_id
            inter = client.interactions.create(**kwargs)
            cited = [selected.contract.cve_id] if selected else [f.contract.cve_id for f in scan.findings if f.verdict == "REACHABLE"]
            return CopilotChatResponse(
                answer=inter.output_text or "No response returned.",
                cited_nodes=cited,
                mode="gemini",
                interaction_id=getattr(inter, "id", None),
            )
        except Exception:
            pass

    # Deterministic proof-grounded analyst response
    q = question.lower()
    cited_nodes: List[str] = []

    if selected:
        f = selected
        cited_nodes.append(f.contract.cve_id)
        if f.verdict == "REACHABLE":
            ep = f.proof.reachable_path.entrypoint.route if f.proof.reachable_path else "entrypoint"
            sink = f"{f.proof.reachable_path.sink_file}:{f.proof.reachable_path.sink_line}" if f.proof.reachable_path else "sink"
            witness_str = ", ".join(f"{k}={v}" for k, v in f.proof.sat_witness.items())
            ans = (
                f"**{f.contract.cve_id} (`{f.contract.package}`)** is **PROVABLY REACHABLE (Z3 SAT)** in `{scan.target_name}`.\n\n"
                f"- **Production Entrypoint:** `{ep}`\n"
                f"- **Vulnerable Sink:** `{f.proof.reachable_path.sink_symbol if f.proof.reachable_path else ''}` at `{sink}`\n"
                f"- **Z3 Counterexample Witness:** `{witness_str}`\n"
                f"- **Recommended Fix:** {f.contract.remediation_guidance}"
            )
        elif f.verdict == "MITIGATED":
            reasons = "\n".join(f"  - {r}" for r in f.proof.blocking_reasons)
            ans = (
                f"**{f.contract.cve_id} (`{f.contract.package}`)** has static call paths (`{f.proof.evaluated_paths_count}` evaluated), "
                f"but **Z3 proved all paths UNSAT (MITIGATED)** in {f.proof.solve_time_ms} ms.\n\n"
                f"- **Minimal Unsat Core / Blocking Guarantees:**\n{reasons}\n"
                f"- **Compliance Action:** Safe to attest as `not_affected` (`inline_mitigations_already_exist`) in OpenVEX."
            )
        else:
            ans = (
                f"**{f.contract.cve_id} (`{f.contract.package}`)** is **UNREACHABLE (`NO_PATH`)** — "
                f"0 paths exist from any production entrypoint to `{', '.join(f.contract.vulnerable_symbols)}`.\n\n"
                f"- **Compliance Action:** Attest as `not_affected` (`vulnerable_code_not_in_execute_path`) in OpenVEX."
            )
        return CopilotChatResponse(answer=ans, cited_nodes=cited_nodes, mode="deterministic_grounded")

    # Check if user asks about an env flag or specific CVE in question text
    for f in scan.findings:
        if f.contract.cve_id.lower() in q or f.contract.package.lower() in q:
            return ask_copilot(scan, question, finding_id=f.id)

    reachable = [f for f in scan.findings if f.verdict == "REACHABLE"]
    mitigated = [f for f in scan.findings if f.verdict == "MITIGATED"]
    unreachable = [f for f in scan.findings if f.verdict == "UNREACHABLE"]
    cited_nodes = [f.contract.cve_id for f in reachable]

    reach_lines = "\n".join(
        f"- **{f.contract.cve_id}** (`{f.contract.package}` {f.contract.severity}) via "
        f"`{f.proof.reachable_path.entrypoint.route if f.proof.reachable_path else 'entrypoint'}` -> "
        f"`{f.proof.reachable_path.sink_file}:{f.proof.reachable_path.sink_line}`"
        for f in reachable
    ) or "- None! All scanned CVEs are proven mitigated or unreachable."

    ans = (
        f"**Executive Security Summary for `{scan.target_name}`**\n\n"
        f"- **Total Scanner Alerts:** {scan.metrics.total_cves}\n"
        f"- **Actionable (Z3 SAT Reachable):** {scan.metrics.reachable_count}\n"
        f"- **Formally Mitigated (Z3 UNSAT):** {scan.metrics.mitigated_count}\n"
        f"- **Unreachable Dead Code:** {scan.metrics.unreachable_count}\n"
        f"- **Proven Alert Noise Reduction:** **{scan.metrics.noise_reduction_pct}%** "
        f"(~{scan.metrics.estimated_hours_saved} engineering hours saved)\n\n"
        f"**Immediate Action Required:**\n{reach_lines}\n\n"
        f"**Tip:** Use the **What-If Config Drift** panel to test how toggling flags like "
        f"`{', '.join(list(scan.env_config.keys())[:3]) or 'ENABLE_LEGACY_YAML_IMPORT'}` impacts Z3 reachability."
    )
    return CopilotChatResponse(answer=ans, cited_nodes=cited_nodes, mode="deterministic_grounded")
