# TriageGraph

**Neuro-Symbolic CVE Reachability, Z3 Formal Proof & Verified Auto-Remediation Platform**

> Stop triaging false-positive dependency alerts. **TriageGraph** compiles unstructured CVE advisories into formal contracts, builds a multi-language Python + TypeScript/JavaScript AST call graph, and uses the **Z3 SMT Solver** to mathematically prove whether flagged dependency CVEs are **Reachable (`SAT` with concrete exploit witness)**, **Mitigated (`UNSAT` with formal guard/config proof)**, or **Unreachable (`NO_PATH`)** in production.

---

## Why Enterprises Adopt TriageGraph

Traditional SCA scanners (Dependabot, Snyk, Trivy, Grype) flag every vulnerable package in `requirements.txt` or `package.json`, flooding engineering teams with 80–95% non-reachable noise. Meanwhile, pure-LLM security bots hallucinate "looks safe" assessments that fail SOC2/ISO27001 audits.

TriageGraph solves both problems with a **4-stage Neuro-Symbolic Pipeline**:

1. **Stage 1 — Advisory-to-Contract Compiler (Gemini 4 Hydrogen + Deterministic Rule Engine)**
   - Translates unstructured CVE / GHSA / OSV advisory prose into a formal `VulnerabilityContract` (affected symbols, CWE, and formal exploit preconditions).
   - Uses `google-genai` Interactions API (`gemini-4-hydrogen`) with strict Pydantic JSON Schema output when `GEMINI_API_KEY` is provided, and falls back seamlessly to a deterministic compiler for zero-key / air-gapped CI execution.
2. **Stage 2 — Multi-Language AST Call Graph & Guard Extractor**
   - **Python**: Native `ast` analyzer tracking FastAPI/Flask routes, CLI/worker entrypoints, cross-file imports, keyword argument facts (`autoescape=False`, `Loader=yaml.FullLoader`, `verify=True`), taint flow, and **early-return/raise guard dominators** (`if not is_safe_public_url(u): raise`).
   - **TypeScript / JavaScript**: TypeScript Compiler API (`ts.createSourceFile`) bridge parsing Express/Next.js routes, ESM/CommonJS imports, branch guards, and call-site facts (`_.template`, `_.merge`, `axios.post`).
   - **Deployment Manifests**: Parses `.env`, `prod.env`, `config.yaml`, and Kubernetes manifests (`deployment.yaml`) so production feature flags constrain reachability directly.
3. **Stage 3 — Z3 SMT Formal Reachability Prover (`z3-solver`)**
   - Encodes path guards + deployment env config + call-site argument/taint facts + CVE exploit preconditions into **SMT-LIB2** constraints with `unsat_core` tracking:
     - **`REACHABLE` (`SAT`)**: Emits a concrete **SAT Exploit Witness** (entrypoint route, env state, and argument flags triggering the CVE).
     - **`MITIGATED` (`UNSAT`)**: Emits a machine-checkable **UNSAT Core** proving which code sanitizer or `prod.env` flag mathematically blocks exploitation.
     - **`UNREACHABLE` (`NO_PATH`)**: Proves 0 call paths exist from production entrypoints (e.g., unused functions or `scripts/` / `tests/` only).
4. **Stage 4 — CEGIS Verified Auto-Remediation & Enterprise Compliance**
   - Generates minimal mitigation patches (Gemini multi-turn CEGIS refinement + AST-aware synthesizer) and **re-parses + re-runs Z3** in an isolated workspace to prove the patch flips `REACHABLE (SAT) ➔ MITIGATED (UNSAT)`.
   - Exports audit-ready **OpenVEX v0.2.0**, **SARIF 2.1.0**, **PR Markdown**, and **GitHub Actions CI Gates**.

---

## Quick Start

### 1. Run CLI & CI/CD Gate on Any Repository

```bash
# Scan the included polyglot Fintech demo monorepo
.venv/bin/python -m triagegraph.cli scan ./demo_repos/finpay_core

# Simulate production configuration drift
.venv/bin/python -m triagegraph.cli scan ./demo_repos/finpay_core --env ENABLE_LEGACY_YAML_IMPORT=true

# Export OpenVEX v0.2.0 and SARIF 2.1.0 for GitHub Code Scanning / Wiz / Trivy
.venv/bin/python -m triagegraph.cli scan ./demo_repos/finpay_core --format openvex --out triagegraph.vex.json
.venv/bin/python -m triagegraph.cli scan ./demo_repos/finpay_core --format sarif --out triagegraph.sarif --fail-on-reachable
```

### 2. Launch the Interactive Security Workbench UI

```bash
# Optional: enable live Gemini 4 Hydrogen advisory compilation & CEGIS patching
export GEMINI_API_KEY="your-api-key"

# Start unified FastAPI + React Workbench on http://127.0.0.1:8000
.venv/bin/python -m triagegraph.cli serve --host 127.0.0.1 --port 8000
```

Then open **http://127.0.0.1:8000** in your browser to explore:
- **Interactive Call-Graph & Source Inspector**
- **Z3 SMT-LIB2 Proof & Counterexample Viewer**
- **Verified Auto-Fix & Live Edit Sandbox** (`SAT ➔ UNSAT` verification)
- **What-If Config Drift Simulator** (`prod.env` toggle switches)
- **Scan Any Local Repository / Custom Code + CVE**
- **Proof-Grounded Security Copilot**

---

## Running Tests

```bash
.venv/bin/pytest -v
```
