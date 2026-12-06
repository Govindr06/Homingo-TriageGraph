"""CVE advisory database (curated enterprise catalog + optional live OSV.dev lookup)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional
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
}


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
