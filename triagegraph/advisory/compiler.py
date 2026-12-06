"""Neuro-Symbolic Advisory-to-Contract Compiler (Gemini 4 Hydrogen + deterministic fallback)."""

from __future__ import annotations

import os
import re
from typing import List, Optional

from google import genai
from pydantic import BaseModel, Field

from triagegraph.advisory.osv_client import RawAdvisory
from triagegraph.models import ConstraintPredicate, VulnerabilityContract


DEFAULT_GEMINI_MODEL = os.getenv("TRIAGEGRAPH_GEMINI_MODEL", "gemini-4-hydrogen")
_CONTRACT_CACHE: dict[tuple[str, str, str], VulnerabilityContract] = {}


def make_gemini_client(api_key: str) -> genai.Client:
    """Create a Gemini client with SDK auto-retries disabled so UI calls never hang."""
    client = genai.Client(api_key=api_key)
    if hasattr(client, "interactions") and hasattr(client.interactions, "sdk_configuration"):
        client.interactions.sdk_configuration.retry_config = None
    return client


class _CompiledContractLLM(BaseModel):
    """Structured output schema enforced via Gemini Interactions API."""

    cve_id: str = Field(default="", description="CVE identifier")
    vulnerable_symbols: List[str] = Field(
        description="Qualified library function/class symbols that trigger the vulnerability, e.g. ['jinja2.Template', 'Template']"
    )
    exploit_preconditions: List[ConstraintPredicate] = Field(
        description="Formal symbolic constraints required for exploitation using canonical var prefixes: arg:*, taint:*, guard:*, env:*"
    )
    cwe_id: str = Field(description="CWE identifier, e.g. CWE-502")
    remediation_guidance: str = Field(description="Concise remediation engineering rule")
    rationale: str = Field(description="Why these symbols and preconditions govern CVE reachability")


class _BatchCompiledContractsLLM(BaseModel):
    """Batched structured output compiling multiple CVE advisories in one Gemini request."""

    contracts: List[_CompiledContractLLM]


def compile_advisory_deterministic(advisory: RawAdvisory) -> VulnerabilityContract:
    """Deterministic zero-key rule compiler translating advisory prose into formal predicates."""
    text = f"{advisory.title}\n{advisory.advisory_text}".lower()
    pkg = advisory.package.lower()

    symbols: List[str] = []
    preconditions: List[ConstraintPredicate] = []
    guidance = "Upgrade dependency or add explicit input validation & guard checks."
    rationale = "Compiled deterministically from CVE advisory semantics."

    if pkg == "jinja2" or "jinja2" in text or "autoescape" in text:
        symbols = ["jinja2.Template", "jinja2.Environment.from_string", "jinja2.sandbox.SandboxedEnvironment.from_string"]
        preconditions = [
            ConstraintPredicate(
                var="arg:autoescape",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires autoescape=False on Jinja2 Template",
            ),
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted user input reaching template",
            ),
            ConstraintPredicate(
                var="guard:template_sanitized",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires no template sanitization guard",
            ),
        ]
        guidance = "Enable autoescape=True or use jinja2.sandbox.SandboxedEnvironment with template validation."
        rationale = "Jinja2 template injection/XSS requires autoescape=False and untrusted input without sanitization."

    elif pkg == "pyyaml" or "yaml.load" in text or "fullloader" in text:
        symbols = ["yaml.load", "yaml.unsafe_load", "yaml.full_load", "yaml.safe_load"]
        preconditions = [
            ConstraintPredicate(
                var="arg:loader_unsafe",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires unsafe YAML Loader (FullLoader / Loader / UnsafeLoader)",
            ),
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted YAML payload",
            ),
        ]
        guidance = "Replace yaml.load(..., Loader=FullLoader) with yaml.safe_load(...) or Loader=yaml.SafeLoader."
        rationale = "PyYAML RCE only triggers when an unsafe loader deserializes untrusted YAML."

    elif pkg in {"requests", "axios"} or "ssrf" in text or "verify=false" in text:
        if pkg == "requests":
            symbols = ["requests.get", "requests.post", "requests.request", "requests.Session.request"]
        else:
            symbols = ["axios.get", "axios.post", "axios.request"]
        preconditions = [
            ConstraintPredicate(
                var="guard:ssrf_validated",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires missing outbound SSRF / origin allowlist validation",
            ),
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires user-controlled URL reaching outbound HTTP call",
            ),
        ]
        if "verify=false" in text or "tls" in text or "certificate" in text:
            preconditions.append(
                ConstraintPredicate(
                    var="arg:verify_tls",
                    op="is_false",
                    value=False,
                    source="cve_precondition",
                    label="Exploitable when TLS verification is disabled (verify=False)",
                )
            )
            # Keep SSRF + TLS check practical: drop verify_tls constraint unless explicitly TLS-only
            if "ssrf" in text:
                preconditions = preconditions[:2]
        guidance = "Enforce strict outbound URL allowlist (is_safe_public_url) and verify=True before HTTP dispatch."
        rationale = "Outbound HTTP SSRF / credential exposure requires unvalidated user URLs reaching client calls."

    elif pkg == "lodash" and ("template" in text or advisory.cve_id == "CVE-2021-23337"):
        symbols = ["lodash.template", "_.template"]
        preconditions = [
            ConstraintPredicate(
                var="arg:template_compiled",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires invoking lodash.template()",
            ),
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted request data reaching template input",
            ),
            ConstraintPredicate(
                var="guard:template_sanitized",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires absence of template sanitizer guard",
            ),
        ]
        guidance = "Avoid lodash.template on untrusted input or enforce validateSafeTemplate() / feature flag gating."
        rationale = "CVE-2021-23337 allows command injection when untrusted data enters lodash.template unsanitized."

    elif pkg == "lodash" and ("merge" in text or "prototype pollution" in text):
        symbols = ["lodash.merge", "_.merge", "lodash.mergeWith", "_.mergeWith"]
        preconditions = [
            ConstraintPredicate(
                var="arg:deep_merge",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires deep recursive merge via lodash.merge",
            ),
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted object payload",
            ),
            ConstraintPredicate(
                var="guard:input_sanitized",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires missing __proto__/constructor key sanitization",
            ),
        ]
        guidance = "Strip __proto__, constructor, and prototype keys via sanitizeKeys() before merging objects."
        rationale = "Prototype pollution requires unsanitized untrusted keys entering lodash.merge."

    elif pkg == "pillow" or "imagemath" in text:
        symbols = ["PIL.ImageMath.eval", "ImageMath.eval"]
        preconditions = [
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted expression passed to ImageMath.eval",
            )
        ]
        guidance = "Upgrade Pillow >= 10.2.0 and never call PIL.ImageMath.eval outside dev scripts."
        rationale = "CVE-2023-50447 is strictly scoped to PIL.ImageMath.eval."

    elif pkg == "urllib3":
        symbols = ["urllib3.PoolManager.request", "urllib3.request"]
        preconditions = [
            ConstraintPredicate(
                var="arg:allow_redirects",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires cross-origin redirects enabled",
            )
        ]
        guidance = "Upgrade urllib3 >= 2.0.7 or disable automatic redirects on sensitive requests."
        rationale = "Body leak only affects redirect-enabled urllib3 requests."

    elif pkg == "cryptography":
        symbols = ["cryptography.hazmat.primitives.serialization.pkcs12.serialize_key_and_certificates", "serialize_key_and_certificates"]
        preconditions = [
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted PKCS12 certificate input",
            )
        ]
        guidance = "Upgrade cryptography >= 42.0.4."
        rationale = "NULL pointer crash only reachable through pkcs12.serialize_key_and_certificates."

    elif pkg == "werkzeug":
        symbols = ["werkzeug.debug.DebuggedApplication", "DebuggedApplication"]
        preconditions = [
            ConstraintPredicate(
                var="env:WERKZEUG_DEBUG",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires debug mode enabled in deployment environment",
            )
        ]
        guidance = "Never run Werkzeug DebuggedApplication in production."
        rationale = "Exploitable only when DebuggedApplication is instantiated and enabled."

    elif pkg == "handlebars":
        symbols = ["handlebars.compile", "Handlebars.compile", "handlebars.precompile"]
        preconditions = [
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted template string",
            )
        ]
        guidance = "Upgrade handlebars >= 4.7.7 and disallow untrusted template compilation."
        rationale = "RCE requires compiling untrusted Handlebars templates."

    elif pkg == "express":
        symbols = ["res.redirect", "res.location", "express.redirect"]
        preconditions = [
            ConstraintPredicate(
                var="guard:ssrf_validated",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires missing redirect origin allowlist guard",
            ),
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted URL passed to res.redirect",
            ),
        ]
        guidance = "Upgrade express >= 4.19.2 and validate redirect destinations against an allowlist."
        rationale = "Open redirect requires untrusted redirect target without origin validation."

    elif pkg in {"jsonwebtoken", "github.com/dgrijalva/jwt-go"}:
        symbols = ["jwt.verify", "jsonwebtoken.verify", "jwt.Parse", "jwt.ParseWithClaims"]
        preconditions = [
            ConstraintPredicate(
                var="guard:auth_verified",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires missing explicit JWT algorithm/audience verification guard",
            ),
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted JWT token/key input",
            ),
        ]
        guidance = "Enforce strict algorithm/audience validation and upgrade JWT library."
        rationale = "JWT verification flaw is reachable only when tokens are verified without algorithm/claim guards."

    elif pkg == "aiohttp":
        symbols = ["router.add_static", "app.router.add_static", "web.static"]
        preconditions = [
            ConstraintPredicate(
                var="arg:follow_symlinks",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires follow_symlinks=True on static route",
            ),
            ConstraintPredicate(
                var="guard:input_sanitized",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires missing path traversal guard",
            ),
        ]
        guidance = "Upgrade aiohttp >= 3.9.2 and set follow_symlinks=False."
        rationale = "Path traversal requires follow_symlinks=True on static file serving."

    elif pkg == "sqlparse":
        symbols = ["sqlparse.parse", "sqlparse.format"]
        preconditions = [
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted SQL input reaching sqlparse",
            ),
            ConstraintPredicate(
                var="guard:input_sanitized",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires missing length/depth sanitization guard",
            ),
        ]
        guidance = "Upgrade sqlparse >= 0.5.0 or enforce strict input length & depth validation."
        rationale = "Recursion DoS triggers when deeply nested untrusted SQL reaches sqlparse.parse."

    elif pkg == "gopkg.in/yaml.v2":
        symbols = ["yaml.Unmarshal", "yaml.NewDecoder"]
        preconditions = [
            ConstraintPredicate(
                var="arg:loader_unsafe",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires non-strict yaml.Unmarshal decoding",
            ),
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted YAML bytes",
            ),
        ]
        guidance = "Use yaml.UnmarshalStrict / input size guard or upgrade gopkg.in/yaml.v2 >= v2.4.1 / yaml.v3."
        rationale = "Unsafe YAML parsing requires untrusted YAML reaching yaml.Unmarshal without validation."

    elif pkg == "github.com/gin-gonic/gin":
        symbols = ["c.HTML", "template.HTML"]
        preconditions = [
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted input rendered in Gin HTML template",
            ),
            ConstraintPredicate(
                var="guard:template_sanitized",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires missing HTML/template sanitization guard",
            ),
        ]
        guidance = "Upgrade gin >= v1.9.1 and sanitize untrusted template inputs."
        rationale = "XSS/injection triggers when untrusted input reaches HTML rendering unsanitized."

    elif pkg == "org.apache.logging.log4j:log4j-core":
        symbols = ["logger.info", "logger.error", "logger.warn", "logger.debug", "LogManager.getLogger"]
        preconditions = [
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted input logged by Log4j2",
            ),
            ConstraintPredicate(
                var="guard:input_sanitized",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires missing JNDI / ${} lookup sanitization guard",
            ),
            ConstraintPredicate(
                var="env:LOG4J_FORMAT_MSG_NO_LOOKUPS",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires LOG4J_FORMAT_MSG_NO_LOOKUPS=false in production env",
            ),
        ]
        guidance = "Upgrade log4j-core >= 2.17.1, set LOG4J_FORMAT_MSG_NO_LOOKUPS=true, and sanitize ${jndi:} patterns."
        rationale = "Log4Shell requires untrusted input reaching logger calls with JNDI lookups enabled."

    elif pkg == "com.fasterxml.jackson.core:jackson-databind":
        symbols = ["mapper.readValue", "objectMapper.readValue", "ObjectMapper.readValue", "enableDefaultTyping"]
        preconditions = [
            ConstraintPredicate(
                var="arg:default_typing",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires Jackson polymorphic default typing enabled",
            ),
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted JSON payload",
            ),
        ]
        guidance = "Remove enableDefaultTyping() / activateDefaultTyping and upgrade jackson-databind >= 2.13.4."
        rationale = "Jackson polymorphic RCE requires default typing enabled when deserializing untrusted JSON."

    elif pkg == "org.springframework:spring-webmvc":
        symbols = ["WebDataBinder", "DataBinder.bind", "modelAttribute"]
        preconditions = [
            ConstraintPredicate(
                var="guard:input_sanitized",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires missing WebDataBinder.setDisallowedFields guard",
            ),
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted request parameter binding",
            ),
        ]
        guidance = "Upgrade Spring Framework >= 5.3.18 or configure binder.setDisallowedFields('class.*', 'Class.*')."
        rationale = "Spring4Shell requires unrestricted POJO data binding on untrusted request inputs."

    elif pkg == "regex":
        symbols = ["Regex::new", "RegexSet::new", "regex::Regex::new"]
        preconditions = [
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted regex pattern passed to Regex::new",
            ),
            ConstraintPredicate(
                var="guard:input_sanitized",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires missing pattern length / complexity guard",
            ),
        ]
        guidance = "Upgrade regex crate >= 1.5.5 and validate/limit untrusted regex patterns."
        rationale = "CVE-2022-24713 ReDoS triggers when untrusted patterns reach Regex::new unsanitized."

    elif pkg == "hyper":
        symbols = ["hyper::Server", "Server::bind", "hyper::server::conn"]
        preconditions = [
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted HTTP/1 traffic reaching hyper::Server",
            )
        ]
        guidance = "Upgrade hyper >= 0.14.25 and enforce strict HTTP header size limits."
        rationale = "HTTP/1 request smuggling affects exposed hyper::Server listeners."

    elif pkg == "sqlx":
        symbols = ["sqlx::query", "sqlx::raw_sql"]
        preconditions = [
            ConstraintPredicate(
                var="taint:input_untrusted",
                op="is_true",
                value=True,
                source="cve_precondition",
                label="Requires untrusted input formatted into SQL query",
            ),
            ConstraintPredicate(
                var="guard:sql_parameterized",
                op="is_false",
                value=False,
                source="cve_precondition",
                label="Requires missing parameterized query binding guard",
            ),
        ]
        guidance = "Upgrade sqlx >= 0.8.1 and use parameterized .bind(...) queries exclusively."
        rationale = "SQL injection/truncation requires unparameterized untrusted input reaching sqlx queries."

    else:
        # Generic advisory prose extractor for arbitrary custom CVEs!
        found_syms = re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_\.]*)\b", advisory.advisory_text)
        symbols = list(dict.fromkeys(found_syms)) or [f"{pkg}.execute", f"{pkg}.eval", f"{pkg}.load", pkg]
        if "shell=true" in text or "command injection" in text or "os.system" in text:
            if "subprocess" in text:
                symbols = ["subprocess.run", "subprocess.Popen", "subprocess.call"]
            preconditions = [
                ConstraintPredicate(
                    var="arg:shell_true",
                    op="is_true",
                    value=True,
                    source="cve_precondition",
                    label="Requires shell=True command execution",
                ),
                ConstraintPredicate(
                    var="taint:input_untrusted",
                    op="is_true",
                    value=True,
                    source="cve_precondition",
                    label="Requires untrusted input reaching command",
                ),
            ]
        else:
            preconditions = [
                ConstraintPredicate(
                    var="taint:input_untrusted",
                    op="is_true",
                    value=True,
                    source="cve_precondition",
                    label="Requires untrusted input reaching vulnerable symbol",
                )
            ]

    return VulnerabilityContract(
        cve_id=advisory.cve_id,
        package=advisory.package,
        ecosystem=advisory.ecosystem,  # type: ignore[arg-type]
        affected_versions=advisory.affected_versions,
        severity=advisory.severity,  # type: ignore[arg-type]
        cvss_score=advisory.cvss_score,
        cwe_id=advisory.cwe_id,
        title=advisory.title,
        advisory_text=advisory.advisory_text,
        vulnerable_symbols=symbols,
        exploit_preconditions=preconditions,
        remediation_guidance=guidance,
        compiler_mode="deterministic_rules",
        compiler_confidence=0.96,
        compiler_rationale=rationale,
    )


def compile_advisory_to_contract(
    advisory: RawAdvisory,
    api_key: Optional[str] = None,
    use_gemini: bool = True,
    model: Optional[str] = None,
) -> VulnerabilityContract:
    """Compile raw CVE prose into a formal Z3-ready VulnerabilityContract using Gemini or deterministic rules."""
    resolved_key = (api_key or os.getenv("GEMINI_API_KEY") or "").strip()
    if not use_gemini or not resolved_key:
        return compile_advisory_deterministic(advisory)

    resolved_model = (model or DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL
    cache_key = (advisory.cve_id, advisory.advisory_text, resolved_model)
    if cache_key in _CONTRACT_CACHE:
        return _CONTRACT_CACHE[cache_key]

    system_instruction = (
        "You are an AppSec formal methods compiler. Translate a CVE advisory into a strict JSON "
        "VulnerabilityContract for a Z3 SMT reachability solver. Use canonical variable prefixes:\n"
        "- arg:autoescape, arg:loader_unsafe, arg:verify_tls, arg:shell_true, arg:template_compiled, arg:deep_merge, arg:allow_redirects\n"
        "- taint:input_untrusted\n"
        "- guard:ssrf_validated, guard:template_sanitized, guard:input_sanitized, guard:auth_verified\n"
        "- env:<UPPER_FLAG>\n"
        "Only emit preconditions actually necessary for exploitation."
    )
    prompt = (
        f"CVE: {advisory.cve_id}\n"
        f"Package: {advisory.package} ({advisory.ecosystem}) {advisory.affected_versions}\n"
        f"Title: {advisory.title}\n"
        f"Advisory Text: {advisory.advisory_text}\n"
        "Extract vulnerable_symbols and formal exploit_preconditions."
    )

    try:
        client = make_gemini_client(resolved_key)
        gen_cfg = {"thinking_level": "minimal"} if "flash-lite" in resolved_model else {"thinking_level": "low"}
        interaction = client.interactions.create(
            model=resolved_model,
            input=prompt,
            system_instruction=system_instruction,
            generation_config=gen_cfg,
            response_format={
                "type": "text",
                "mime_type": "application/json",
                "schema": _CompiledContractLLM.model_json_schema(),
            },
            store=False,
            timeout=25.0,
        )
        compiled = _CompiledContractLLM.model_validate_json(interaction.output_text or "{}")
        if not compiled.vulnerable_symbols:
            return compile_advisory_deterministic(advisory)

        contract = VulnerabilityContract(
            cve_id=advisory.cve_id,
            package=advisory.package,
            ecosystem=advisory.ecosystem,  # type: ignore[arg-type]
            affected_versions=advisory.affected_versions,
            severity=advisory.severity,  # type: ignore[arg-type]
            cvss_score=advisory.cvss_score,
            cwe_id=compiled.cwe_id or advisory.cwe_id,
            title=advisory.title,
            advisory_text=advisory.advisory_text,
            vulnerable_symbols=compiled.vulnerable_symbols,
            exploit_preconditions=compiled.exploit_preconditions,
            remediation_guidance=compiled.remediation_guidance,
            compiler_mode="gemini",
            compiler_confidence=0.93,
            compiler_rationale=compiled.rationale,
        )
        _CONTRACT_CACHE[cache_key] = contract
        return contract
    except Exception:
        # Resilient fallback to deterministic compiler if network/quota/API error occurs
        return compile_advisory_deterministic(advisory)


def compile_advisories_batch(
    advisories: List[RawAdvisory],
    api_key: Optional[str] = None,
    use_gemini: bool = True,
    model: Optional[str] = None,
) -> List[VulnerabilityContract]:
    """Compile multiple CVE advisories in ONE batched Gemini call (with cache & deterministic fallback)."""
    if not advisories:
        return []
    if len(advisories) == 1:
        return [compile_advisory_to_contract(advisories[0], api_key=api_key, use_gemini=use_gemini, model=model)]

    resolved_key = (api_key or os.getenv("GEMINI_API_KEY") or "").strip()
    if not use_gemini or not resolved_key:
        return [compile_advisory_deterministic(a) for a in advisories]

    resolved_model = (model or DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL
    results: dict[int, VulnerabilityContract] = {}
    uncached: list[tuple[int, RawAdvisory]] = []

    for idx, adv in enumerate(advisories):
        ck = (adv.cve_id, adv.advisory_text, resolved_model)
        if ck in _CONTRACT_CACHE:
            results[idx] = _CONTRACT_CACHE[ck]
        else:
            uncached.append((idx, adv))

    if uncached:
        system_instruction = (
            "You are an AppSec formal methods compiler. Translate each CVE advisory into a strict JSON "
            "VulnerabilityContract for a Z3 SMT reachability solver. Use canonical variable prefixes:\n"
            "- arg:autoescape, arg:loader_unsafe, arg:verify_tls, arg:shell_true, arg:template_compiled, arg:deep_merge, arg:allow_redirects\n"
            "- taint:input_untrusted\n"
            "- guard:ssrf_validated, guard:template_sanitized, guard:input_sanitized, guard:auth_verified\n"
            "- env:<UPPER_FLAG>\n"
            "Return one item per CVE in the exact order requested."
        )
        items_txt = "\n\n".join(
            f"[{i + 1}] CVE: {adv.cve_id} | Package: {adv.package} ({adv.ecosystem}) {adv.affected_versions}\n"
            f"Title: {adv.title}\nAdvisory: {adv.advisory_text}"
            for i, (_, adv) in enumerate(uncached)
        )
        prompt = f"Compile these {len(uncached)} CVE advisories into formal contracts:\n\n{items_txt}"

        try:
            client = make_gemini_client(resolved_key)
            gen_cfg = {"thinking_level": "minimal"} if "flash-lite" in resolved_model else {"thinking_level": "low"}
            interaction = client.interactions.create(
                model=resolved_model,
                input=prompt,
                system_instruction=system_instruction,
                generation_config=gen_cfg,
                response_format={
                    "type": "text",
                    "mime_type": "application/json",
                    "schema": _BatchCompiledContractsLLM.model_json_schema(),
                },
                store=False,
                timeout=35.0,
            )
            batch_out = _BatchCompiledContractsLLM.model_validate_json(interaction.output_text or '{"contracts": []}')
            by_cve = {c.cve_id.upper(): c for c in batch_out.contracts if c.cve_id}

            for pos, (orig_idx, adv) in enumerate(uncached):
                compiled = by_cve.get(adv.cve_id.upper()) or (
                    batch_out.contracts[pos] if pos < len(batch_out.contracts) else None
                )
                if compiled and compiled.vulnerable_symbols:
                    contract = VulnerabilityContract(
                        cve_id=adv.cve_id,
                        package=adv.package,
                        ecosystem=adv.ecosystem,  # type: ignore[arg-type]
                        affected_versions=adv.affected_versions,
                        severity=adv.severity,  # type: ignore[arg-type]
                        cvss_score=adv.cvss_score,
                        cwe_id=compiled.cwe_id or adv.cwe_id,
                        title=adv.title,
                        advisory_text=adv.advisory_text,
                        vulnerable_symbols=compiled.vulnerable_symbols,
                        exploit_preconditions=compiled.exploit_preconditions,
                        remediation_guidance=compiled.remediation_guidance,
                        compiler_mode="gemini",
                        compiler_confidence=0.93,
                        compiler_rationale=compiled.rationale,
                    )
                    _CONTRACT_CACHE[(adv.cve_id, adv.advisory_text, resolved_model)] = contract
                    results[orig_idx] = contract
                else:
                    results[orig_idx] = compile_advisory_deterministic(adv)
        except Exception:
            for orig_idx, adv in uncached:
                results[orig_idx] = compile_advisory_deterministic(adv)

    return [results[i] for i in range(len(advisories))]
