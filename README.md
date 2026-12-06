# TriageGraph

**Neuro-Symbolic CVE Reachability, Z3 Formal Proof & Verified Auto-Remediation Platform**

> Stop triaging false-positive dependency alerts. **TriageGraph** compiles unstructured CVE advisories into formal contracts, builds a multi-language AST call graph (**Python, TypeScript/JavaScript, Go, Java, and Rust**), and uses the **Z3 SMT Solver** to mathematically prove whether flagged dependency CVEs are **Reachable (`SAT` with concrete exploit witness)**, **Mitigated (`UNSAT` with formal guard/config proof)**, or **Unreachable (`NO_PATH`)** in production.

---

## Why Enterprises Adopt TriageGraph

Traditional SCA scanners (Dependabot, Snyk, Trivy, Grype) flag every vulnerable package in `requirements.txt`, `package.json`, `go.mod`, `pom.xml`, or `Cargo.toml`, flooding engineering teams with 80–95% non-reachable noise. Meanwhile, pure-LLM security bots hallucinate "looks safe" assessments that fail SOC2/ISO27001 audits.

TriageGraph solves both problems with a **4-stage Neuro-Symbolic Pipeline**:

1. **Stage 1 — Advisory-to-Contract Compiler (Gemini 4 Hydrogen + Deterministic Rule Engine)**
   - Translates unstructured CVE / GHSA / OSV advisory prose into a formal `VulnerabilityContract` (affected symbols, CWE, version range, and formal exploit preconditions).
   - Automatically loads `GEMINI_API_KEY` from `.env` (or session header) via `google-genai` Interactions API (`gemini-4-hydrogen`), and falls back seamlessly to deterministic rules for offline / air-gapped CI runs.
   - Includes built-in high-profile CVEs across **PyPI** (`jinja2`, `pyyaml`, `requests`, `pillow`, `urllib3`, `cryptography`, `werkzeug`, `aiohttp`, `sqlparse`), **npm** (`lodash`, `axios`, `handlebars`, `express`, `jsonwebtoken`), **Go** (`gopkg.in/yaml.v2`, `jwt-go`, `gin`), **Java Maven/Gradle** (`log4j-core` Log4Shell `CVE-2021-44228`, `jackson-databind`, `spring-webmvc` Spring4Shell `CVE-2022-22965`), and **Rust** (`regex` ReDoS `CVE-2022-24713`, `hyper`, `sqlx`), plus live **OSV.dev** lookup.
2. **Stage 2 — Polyglot AST Call Graph & Guard Extractor**
   - **Python**: Native `ast` analyzer tracking FastAPI/Flask routes, CLI/worker entrypoints, keyword argument facts (`autoescape=False`, `Loader=yaml.FullLoader`, `verify=True`), taint flow, and early-return/raise guard dominators.
   - **TypeScript / JavaScript**: TypeScript Compiler API (`ts.createSourceFile`) bridge parsing Express/Next.js routes, ESM/CommonJS imports, branch guards, and call-site facts.
   - **Go / Java / Rust**: Structured analyzers ([polyglot_ast.py](triagegraph/analyzer/polyglot_ast.py)) supporting Gin/Echo/`net/http`, Spring `@RestController` / `@PostMapping`, Actix/Axum routes, `go.mod`, `pom.xml`, `build.gradle`, and `Cargo.toml`.
   - **Deployment Manifests**: Parses `.env`, `prod.env`, `config.yaml`, and Kubernetes manifests (`deployment.yaml`) so production feature flags constrain reachability directly.
3. **Stage 3 — Z3 SMT Formal Reachability Prover & Live Threat Scoring (`z3-solver`)**
   - Encodes path guards + deployment env config + call-site argument/taint facts + CVE exploit preconditions into **SMT-LIB2** constraints with `unsat_core` tracking.
   - Computes dynamic **Repository Threat Level (`CRITICAL` → `SECURE`)** and **Risk Score (`0–100`)** plus per-CVE effective threat that updates live as fixes are verified or Config Drift flags change.
4. **Stage 4 — CEGIS Auto-Remediation, Persistent Save & Enterprise Compliance**
   - Generates minimal mitigation patches (Gemini CEGIS loop + AST-aware synthesizer), verifies `SAT ➔ UNSAT` in an isolated workspace, and lets you **Save Changes** directly to disk with instant re-verification.
   - Exports audit-ready **Fix Plan JSON (`remediation-json`)**, **OpenVEX v0.2.0**, **SARIF 2.1.0**, **PR Markdown**, and **GitHub Actions CI Gates**.

---

## Included Demo Repositories

1. **`demo_repos/finpay_core`** — Polyglot **Python FastAPI + TypeScript Express** billing & webhook service (`CVE-2024-34064`, `CVE-2021-23337`, `CVE-2020-14343`, `CVE-2024-35195`, `CVE-2020-8203`).
2. **`demo_repos/cloudops_gateway`** — **Python FastAPI** Kubernetes manifest & webhook service (`CVE-2020-14343`, `CVE-2024-35195`).
3. **`demo_repos/payments_go_service`** — **Go (Gin) + Rust** microservice (`CVE-2022-28948` Go YAML, `CVE-2020-26160` Go `jwt-go`, `CVE-2022-24713` Rust `regex` ReDoS).
4. **`demo_repos/enterprise_java_portal`** — **Java Spring Boot (Maven)** portal (`CVE-2021-44228` Log4Shell, `CVE-2019-12384` Jackson polymorphic RCE, `CVE-2022-22965` Spring4Shell).

---

## Quick Start

### 1. Run CLI & CI/CD Gate on Any Repository

```bash
# Scan FinPay Core (Python + TypeScript)
.venv/bin/python -m triagegraph.cli scan ./demo_repos/finpay_core

# Scan Go + Rust or Java Spring Boot demo repos
.venv/bin/python -m triagegraph.cli scan ./demo_repos/payments_go_service
.venv/bin/python -m triagegraph.cli scan ./demo_repos/enterprise_java_portal

# Simulate production configuration drift
.venv/bin/python -m triagegraph.cli scan ./demo_repos/finpay_core --env ENABLE_LEGACY_YAML_IMPORT=true

# Export JSON Fix Recommendations, OpenVEX v0.2.0, and SARIF 2.1.0
.venv/bin/python -m triagegraph.cli scan ./demo_repos/enterprise_java_portal --format remediation-json --out remediation.json
.venv/bin/python -m triagegraph.cli scan ./demo_repos/finpay_core --format openvex --out triagegraph.vex.json
.venv/bin/python -m triagegraph.cli scan ./demo_repos/finpay_core --format sarif --out triagegraph.sarif --fail-on-reachable
```

### 2. Build Frontend & Launch the Interactive Security Workbench UI

```bash
# Install & build React UI (also installs TypeScript compiler for JS/TS AST analysis)
cd frontend && npm ci && npm run build && cd ..

# Optional: configure Gemini 4 Hydrogen in .env (auto-loaded by TriageGraph)
echo 'GEMINI_API_KEY="your-api-key"' > .env

# Start unified FastAPI + React Workbench on http://127.0.0.1:8000
.venv/bin/python -m triagegraph.cli serve --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** in your browser to explore:
- **Live Threat Level Gauge & Attack-Surface Call Graph** (`Active CVE` / `Full Repo` toggle + inline source viewer)
- **Z3 SMT-LIB2 Proof & Benign Bash/PowerShell Verification Probes**
- **Auto-Fix, Sandbox Editor & Save Changes** (`SAT ➔ UNSAT` persistence across CVE switches & re-verification)
- **What-If Config Drift Simulator** (`prod.env` feature-flag toggles)
- **Scan Public Git Repo URL / Local Repo / Custom Polyglot Snippet**
- **Proof-Grounded Security Copilot (`gemini-4-hydrogen`)** & **Fix Plan JSON / OpenVEX / SARIF Export**

---

## Running Tests

```bash
.venv/bin/pytest -v
# Windows:
.\.venv\Scripts\pytest.exe -v
```

See the full step-by-step verification manual in [TESTING.md](TESTING.md) (covering all 4 demo repos, Config Drift, Web Workbench workflows, live HTTP `curl` verification, and troubleshooting).

---

## AI Tools, APIs & Open-Source Stack

* **LLM & Agent APIs:** Google Gemini Interactions API (`google-genai`, models `gemini-4-hydrogen` and `gemini-3.5-flash-lite`) for advisory-to-contract compilation, CEGIS patch synthesis, and proof-grounded Security Copilot Q&A.
* **Formal Verification & Security:** `z3-solver` (SMT-LIB2 solver with `unsat_core` proofs), OSV.dev Batch API (`https://api.osv.dev/v1/querybatch`), OpenVEX v0.2.0, and SARIF 2.1.0.
* **Backend & AST Analyzers:** Python 3 (`ast`, `FastAPI`, `Uvicorn`, `Pydantic`, `httpx`, `PyYAML`), TypeScript Compiler API (`typescript` via Node.js bridge), and custom Go / Java / Rust analyzers.
* **Frontend:** React 19, TypeScript, Vite, Tailwind CSS v4, and Lucide React icons.
* **AI Coding Tools:** Built with Google Antigravity AI coding assistant.
