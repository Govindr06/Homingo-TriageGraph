"""CVE advisory database (curated enterprise catalog + optional live OSV.dev lookup)."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Dict, List, Optional, Tuple
import httpx

from triagegraph.models import DependencyItem


@dataclass
class RawAdvisory:
    """Unstructured CVE/GHSA advisory record prior to LLM contract compilation."""

    cve_id: str
    package: str
    ecosystem: str
    affected_versions: str
    severity: str
    cvss_score: float
    cwe_id: str
    title: str
    advisory_text: str


CURATED_ADVISORIES: Dict[str, List[RawAdvisory]] = {
    "jinja2": [
        RawAdvisory(
            cve_id="CVE-2024-34064",
            package="jinja2",
            ecosystem="PyPI",
            affected_versions="<3.1.4",
            severity="HIGH",
            cvss_score=7.5,
            cwe_id="CWE-79",
            title="Jinja2 HTML Attribute Injection / XSS & SSTI in unescaped Templates",
            advisory_text=(
                "In Jinja2 prior to 3.1.4, rendering untrusted user templates via jinja2.Template "
                "or Environment.from_string without autoescape=True or SandboxedEnvironment allows "
                "arbitrary HTML/script injection and template expression evaluation when user-controlled "
                "input reaches template rendering unsanitized."
            ),
        ),
    ],
    "pyyaml": [
        RawAdvisory(
            cve_id="CVE-2020-14343",
            package="pyyaml",
            ecosystem="PyPI",
            affected_versions="<5.4",
            severity="CRITICAL",
            cvss_score=9.8,
            cwe_id="CWE-502",
            title="PyYAML Arbitrary Code Execution via FullLoader / UnsafeLoader",
            advisory_text=(
                "PyYAML before 5.4 is vulnerable to arbitrary code execution when processing untrusted "
                "YAML inputs through yaml.load with FullLoader, Loader, or UnsafeLoader, or yaml.unsafe_load. "
                "Calling yaml.safe_load or using SafeLoader prevents arbitrary Python object deserialization."
            ),
        ),
    ],
    "requests": [
        RawAdvisory(
            cve_id="CVE-2024-35195",
            package="requests",
            ecosystem="PyPI",
            affected_versions="<2.32.0",
            severity="HIGH",
            cvss_score=7.8,
            cwe_id="CWE-295",
            title="Requests TLS Certificate Verification Bypass / Outbound SSRF Risk",
            advisory_text=(
                "When requests.get, requests.post, or requests.request is called with user-controlled "
                "URLs without outbound SSRF host validation or with verify=False, attackers can pivot "
                "to internal metadata services or intercept TLS sessions."
            ),
        ),
    ],
    "pillow": [
        RawAdvisory(
            cve_id="CVE-2023-50447",
            package="pillow",
            ecosystem="PyPI",
            affected_versions="<10.2.0",
            severity="CRITICAL",
            cvss_score=9.8,
            cwe_id="CWE-94",
            title="Pillow Arbitrary Code Execution via PIL.ImageMath.eval",
            advisory_text=(
                "Pillow before 10.2.0 allows arbitrary code execution via the environment parameter "
                "of PIL.ImageMath.eval when user-controlled expressions are passed to ImageMath.eval."
            ),
        ),
    ],
    "urllib3": [
        RawAdvisory(
            cve_id="CVE-2023-45803",
            package="urllib3",
            ecosystem="PyPI",
            affected_versions="<2.0.7",
            severity="MEDIUM",
            cvss_score=5.9,
            cwe_id="CWE-200",
            title="urllib3 Request Body Not Stripped on Cross-Origin 303 Redirect",
            advisory_text=(
                "urllib3 PoolManager.request or request() preserves sensitive request bodies across "
                "cross-origin redirects when allow_redirects=True and redirects are followed."
            ),
        ),
    ],
    "cryptography": [
        RawAdvisory(
            cve_id="CVE-2024-26130",
            package="cryptography",
            ecosystem="PyPI",
            affected_versions="<42.0.4",
            severity="HIGH",
            cvss_score=7.5,
            cwe_id="CWE-476",
            title="cryptography NULL Pointer Dereference in pkcs12.serialize_key_and_certificates",
            advisory_text=(
                "In cryptography before 42.0.4, calling pkcs12.serialize_key_and_certificates with "
                "an untrusted certificate whose public key mismatches the private key causes a NULL pointer crash."
            ),
        ),
    ],
    "werkzeug": [
        RawAdvisory(
            cve_id="CVE-2024-34069",
            package="werkzeug",
            ecosystem="PyPI",
            affected_versions="<3.0.3",
            severity="HIGH",
            cvss_score=7.5,
            cwe_id="CWE-94",
            title="Werkzeug Interactive Debugger RCE when evalex is Exposed",
            advisory_text=(
                "Werkzeug DebuggedApplication enables interactive code evaluation via evalex when "
                "exposed in production environments without disabling debugger mode."
            ),
        ),
    ],
    "lodash": [
        RawAdvisory(
            cve_id="CVE-2021-23337",
            package="lodash",
            ecosystem="npm",
            affected_versions="<4.17.21",
            severity="HIGH",
            cvss_score=7.2,
            cwe_id="CWE-94",
            title="Lodash Command Injection via lodash.template",
            advisory_text=(
                "Lodash versions prior to 4.17.21 are vulnerable to Command Injection via the "
                "lodash.template function when untrusted user input controls the template string or variable option."
            ),
        ),
        RawAdvisory(
            cve_id="CVE-2020-8203",
            package="lodash",
            ecosystem="npm",
            affected_versions="<4.17.20",
            severity="HIGH",
            cvss_score=7.4,
            cwe_id="CWE-1321",
            title="Lodash Prototype Pollution via lodash.merge",
            advisory_text=(
                "Lodash prior to 4.17.20 allows Prototype Pollution when untrusted object payloads "
                "containing __proto__ or constructor keys are passed into lodash.merge without key sanitization."
            ),
        ),
    ],
    "axios": [
        RawAdvisory(
            cve_id="CVE-2023-45857",
            package="axios",
            ecosystem="npm",
            affected_versions="<1.6.0",
            severity="MEDIUM",
            cvss_score=6.5,
            cwe_id="CWE-352",
            title="Axios SSRF / Sensitive Header Exposure in Outbound Requests",
            advisory_text=(
                "Axios prior to 1.6.0 can leak sensitive credentials or reach internal endpoints when "
                "axios.get or axios.post receives untrusted URLs without origin/host validation."
            ),
        ),
    ],
    "handlebars": [
        RawAdvisory(
            cve_id="CVE-2021-23369",
            package="handlebars",
            ecosystem="npm",
            affected_versions="<4.7.7",
            severity="CRITICAL",
            cvss_score=9.8,
            cwe_id="CWE-94",
            title="Handlebars Remote Code Execution via Handlebars.compile",
            advisory_text=(
                "Handlebars before 4.7.7 allows Remote Code Execution when untrusted templates "
                "are compiled via Handlebars.compile or Handlebars.precompile."
            ),
        ),
    ],
    "express": [
        RawAdvisory(
            cve_id="CVE-2024-29041",
            package="express",
            ecosystem="npm",
            affected_versions="<4.19.2",
            severity="MEDIUM",
            cvss_score=6.1,
            cwe_id="CWE-601",
            title="Express.js Open Redirect via res.redirect() on Untrusted URL",
            advisory_text=(
                "Express before 4.19.2 allows open redirect and phishing pivots when untrusted user "
                "URLs are passed to res.redirect or res.location without origin allowlist validation."
            ),
        ),
    ],
    "jsonwebtoken": [
        RawAdvisory(
            cve_id="CVE-2022-23529",
            package="jsonwebtoken",
            ecosystem="npm",
            affected_versions="<9.0.0",
            severity="HIGH",
            cvss_score=7.6,
            cwe_id="CWE-347",
            title="jsonwebtoken Arbitrary Code Execution / Key Confusion in jwt.verify",
            advisory_text=(
                "jsonwebtoken before 9.0.0 allows signature bypass or malicious secretOrPublicKey "
                "object execution when jwt.verify is invoked on untrusted tokens without algorithm allowlisting."
            ),
        ),
    ],
    "aiohttp": [
        RawAdvisory(
            cve_id="CVE-2024-23334",
            package="aiohttp",
            ecosystem="PyPI",
            affected_versions="<3.9.2",
            severity="HIGH",
            cvss_score=7.5,
            cwe_id="CWE-22",
            title="aiohttp Directory / Path Traversal via Static Routes (follow_symlinks=True)",
            advisory_text=(
                "aiohttp before 3.9.2 allows arbitrary file read via path traversal when router.add_static "
                "is configured with follow_symlinks=True without path sanitization."
            ),
        ),
    ],
    "sqlparse": [
        RawAdvisory(
            cve_id="CVE-2024-4340",
            package="sqlparse",
            ecosystem="PyPI",
            affected_versions="<0.5.0",
            severity="HIGH",
            cvss_score=7.5,
            cwe_id="CWE-674",
            title="sqlparse Unbounded Recursion Denial of Service via sqlparse.parse",
            advisory_text=(
                "sqlparse before 0.5.0 allows Denial of Service via RecursionError when deeply nested "
                "untrusted SQL strings are passed into sqlparse.parse or sqlparse.format."
            ),
        ),
    ],
    # --- Go (Go modules) ---
    "gopkg.in/yaml.v2": [
        RawAdvisory(
            cve_id="CVE-2022-28948",
            package="gopkg.in/yaml.v2",
            ecosystem="Go",
            affected_versions="<2.4.1",
            severity="HIGH",
            cvss_score=7.5,
            cwe_id="CWE-502",
            title="Go yaml.v2 Unhandled Panic / Unsafe Deserialization in yaml.Unmarshal",
            advisory_text=(
                "gopkg.in/yaml.v2 allows panic/DoS and unsafe parsing when untrusted YAML payloads "
                "are decoded via yaml.Unmarshal without input validation or yaml.UnmarshalStrict."
            ),
        ),
    ],
    "github.com/dgrijalva/jwt-go": [
        RawAdvisory(
            cve_id="CVE-2020-26160",
            package="github.com/dgrijalva/jwt-go",
            ecosystem="Go",
            affected_versions="<=3.2.0",
            severity="HIGH",
            cvss_score=7.5,
            cwe_id="CWE-347",
            title="dgrijalva/jwt-go Audience Validation Bypass in jwt.ParseWithClaims",
            advisory_text=(
                "github.com/dgrijalva/jwt-go <= 3.2.0 allows attackers to bypass audience verification "
                "when jwt.Parse or jwt.ParseWithClaims processes untrusted tokens without explicit claim/auth verification."
            ),
        ),
    ],
    "github.com/gin-gonic/gin": [
        RawAdvisory(
            cve_id="CVE-2023-29401",
            package="github.com/gin-gonic/gin",
            ecosystem="Go",
            affected_versions="<1.9.1",
            severity="HIGH",
            cvss_score=7.5,
            cwe_id="CWE-79",
            title="Gin Framework Unsafe HTML / Header Injection via c.HTML / template.HTML",
            advisory_text=(
                "Gin before 1.9.1 can expose XSS or filename injection when untrusted user data reaches "
                "c.HTML or template.HTML without sanitization."
            ),
        ),
    ],
    # --- Java (Maven) ---
    "org.apache.logging.log4j:log4j-core": [
        RawAdvisory(
            cve_id="CVE-2021-44228",
            package="org.apache.logging.log4j:log4j-core",
            ecosystem="Maven",
            affected_versions="<2.15.0",
            severity="CRITICAL",
            cvss_score=10.0,
            cwe_id="CWE-917",
            title="Apache Log4j2 (Log4Shell) Remote Code Execution via JNDI Lookup Injection",
            advisory_text=(
                "Log4j2 before 2.15.0 allows unauthenticated Remote Code Execution when untrusted user "
                "input containing ${jndi:...} expressions reaches logger.info or logger.error while "
                "LOG4J_FORMAT_MSG_NO_LOOKUPS is not enabled."
            ),
        ),
    ],
    "com.fasterxml.jackson.core:jackson-databind": [
        RawAdvisory(
            cve_id="CVE-2019-12384",
            package="com.fasterxml.jackson.core:jackson-databind",
            ecosystem="Maven",
            affected_versions="<2.12.6",
            severity="CRITICAL",
            cvss_score=9.8,
            cwe_id="CWE-502",
            title="Jackson-databind Polymorphic Deserialization RCE via enableDefaultTyping",
            advisory_text=(
                "Jackson-databind before 2.12.6 allows arbitrary code execution when untrusted JSON "
                "payloads are deserialized via ObjectMapper.readValue after enableDefaultTyping() is enabled."
            ),
        ),
    ],
    "org.springframework:spring-webmvc": [
        RawAdvisory(
            cve_id="CVE-2022-22965",
            package="org.springframework:spring-webmvc",
            ecosystem="Maven",
            affected_versions="<5.3.18",
            severity="CRITICAL",
            cvss_score=9.8,
            cwe_id="CWE-94",
            title="Spring Framework (Spring4Shell) ClassLoader RCE via DataBinder",
            advisory_text=(
                "Spring WebMVC before 5.3.18 allows Remote Code Execution via parameter binding to "
                "ClassLoader properties in @RequestMapping/@PostMapping handlers unless WebDataBinder.setDisallowedFields is enforced."
            ),
        ),
    ],
    # --- Rust (crates.io) ---
    "regex": [
        RawAdvisory(
            cve_id="CVE-2022-24713",
            package="regex",
            ecosystem="crates.io",
            affected_versions="<1.5.5",
            severity="HIGH",
            cvss_score=7.5,
            cwe_id="CWE-1333",
            title="Rust regex Crate Denial of Service (ReDoS) via Untrusted Regex::new",
            advisory_text=(
                "Rust regex crate before 1.5.5 allows exponential CPU consumption / Denial of Service "
                "when untrusted pattern strings are compiled via Regex::new or RegexSet::new without size limits."
            ),
        ),
    ],
    "hyper": [
        RawAdvisory(
            cve_id="CVE-2023-26964",
            package="hyper",
            ecosystem="crates.io",
            affected_versions="<0.14.25",
            severity="HIGH",
            cvss_score=7.5,
            cwe_id="CWE-444",
            title="Rust hyper HTTP/1 Request Smuggling / Unbounded Header Parsing",
            advisory_text=(
                "hyper before 0.14.25 can allow HTTP request smuggling or excessive memory allocation "
                "when hyper::Server serves untrusted HTTP/1 traffic without strict header bounds."
            ),
        ),
    ],
    "sqlx": [
        RawAdvisory(
            cve_id="CVE-2024-32650",
            package="sqlx",
            ecosystem="crates.io",
            affected_versions="<0.8.1",
            severity="HIGH",
            cvss_score=7.5,
            cwe_id="CWE-89",
            title="Rust sqlx SQL Injection / Binary Protocol Truncation on Raw Queries",
            advisory_text=(
                "sqlx before 0.8.1 risks SQL injection or binary protocol truncation when untrusted "
                "input is formatted into sqlx::query without parameterized bindings."
            ),
        ),
    ],
}


def _parse_ver_tuple(ver: str) -> Optional[Tuple[int, ...]]:
    nums = re.findall(r"\d+", ver or "")
    if not nums:
        return None
    return tuple(int(n) for n in nums[:4])


def _version_is_affected(installed: str, affected_spec: str) -> bool:
    if not installed or installed == "*" or not affected_spec or affected_spec == "*":
        return True
    inst_t = _parse_ver_tuple(installed)
    if inst_t is None:
        return True
    m = re.match(r"^(<=|<|>=|>|==)\s*([0-9][0-9A-Za-z.\-_]*)$", affected_spec.strip())
    if not m:
        return True
    op, bound_str = m.groups()
    bound_t = _parse_ver_tuple(bound_str)
    if bound_t is None:
        return True
    width = max(len(inst_t), len(bound_t))
    a = inst_t + (0,) * (width - len(inst_t))
    b = bound_t + (0,) * (width - len(bound_t))
    if op == "<":
        return a < b
    if op == "<=":
        return a <= b
    if op == ">":
        return a > b
    if op == ">=":
        return a >= b
    return a == b


def _fetch_live_osv_advisories(deps: List[DependencyItem]) -> List[RawAdvisory]:
    """Best-effort live OSV.dev batch query; returns empty list if offline or unreachable."""
    if not deps:
        return []
    queries = [
        {"package": {"name": d.package, "ecosystem": d.ecosystem}, "version": d.version}
        for d in deps
        if d.version and d.version != "*"
    ]
    if not queries:
        return []

    try:
        with httpx.Client(timeout=4.0) as client:
            resp = client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
            if resp.status_code != 200:
                return []
            results = resp.json().get("results", [])
    except Exception:
        return []

    out: List[RawAdvisory] = []
    matched_deps = [d for d in deps if d.version and d.version != "*"]
    for dep, entry in zip(matched_deps, results):
        for vuln in (entry.get("vulns") or [])[:2]:
            vid = vuln.get("id", "")
            aliases = vuln.get("aliases") or []
            cve_id = next((a for a in aliases if a.startswith("CVE-")), vid)
            summary = vuln.get("summary") or vuln.get("details") or f"Advisory {cve_id} affecting {dep.package}"
            out.append(
                RawAdvisory(
                    cve_id=cve_id,
                    package=dep.package,
                    ecosystem=dep.ecosystem,
                    affected_versions=f"<={dep.version}",
                    severity="HIGH",
                    cvss_score=7.5,
                    cwe_id="CWE-94",
                    title=summary[:110],
                    advisory_text=str(vuln.get("details") or summary)[:1200],
                )
            )
    return out


def lookup_advisories_for_dependencies(
    deps: List[DependencyItem],
    enable_live_osv: bool = False,
) -> List[tuple[DependencyItem, RawAdvisory]]:
    """Match repository dependencies to curated CVE advisories (and optional live OSV)."""
    matched: List[tuple[DependencyItem, RawAdvisory]] = []
    seen_cves: set[tuple[str, str]] = set()

    for dep in deps:
        pkg_key = dep.package.lower()
        for adv in CURATED_ADVISORIES.get(pkg_key, []):
            if adv.ecosystem != dep.ecosystem:
                continue
            if not _version_is_affected(dep.version, adv.affected_versions):
                continue
            key = (pkg_key, adv.cve_id)
            if key not in seen_cves:
                seen_cves.add(key)
                matched.append((dep, adv))

    if enable_live_osv:
        live_list = _fetch_live_osv_advisories(deps)
        dep_map = {d.package.lower(): d for d in deps}
        for adv in live_list:
            key = (adv.package.lower(), adv.cve_id)
            if key not in seen_cves and adv.package.lower() in dep_map:
                seen_cves.add(key)
                matched.append((dep_map[adv.package.lower()], adv))

    return matched
