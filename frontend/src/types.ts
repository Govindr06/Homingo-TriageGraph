export type Verdict = "REACHABLE" | "MITIGATED" | "UNREACHABLE";
export type ThreatLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE";

export interface ConstraintPredicate {
  var: string;
  op: "eq" | "neq" | "is_true" | "is_false";
  value: boolean | string | number | null;
  source: string;
  label: string;
  file_path?: string | null;
  line?: number | null;
}

export interface VulnerabilityContract {
  cve_id: string;
  package: string;
  ecosystem: "PyPI" | "npm" | "Go" | "Maven" | "crates.io";
  affected_versions: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  cvss_score: number;
  cwe_id: string;
  title: string;
  advisory_text: string;
  vulnerable_symbols: string[];
  exploit_preconditions: ConstraintPredicate[];
  remediation_guidance: string;
  compiler_mode: "gemini" | "deterministic_rules";
  compiler_confidence: number;
  compiler_rationale: string;
}

export interface Entrypoint {
  id: string;
  name: string;
  kind: string;
  route?: string | null;
  file_path: string;
  line: number;
  language: string;
  is_production: boolean;
}

export interface CallEdge {
  caller_id: string;
  callee_id?: string | null;
  callee_symbol: string;
  file_path: string;
  line: number;
  guards: ConstraintPredicate[];
  arg_facts: ConstraintPredicate[];
  tainted: boolean;
  snippet: string;
}

export interface CallPath {
  entrypoint: Entrypoint;
  node_ids: string[];
  edges: CallEdge[];
  sink_symbol: string;
  sink_file: string;
  sink_line: number;
  guards: ConstraintPredicate[];
  arg_facts: ConstraintPredicate[];
  tainted: boolean;
}

export interface Z3ProofResult {
  verdict: Verdict;
  solver_status: "sat" | "unsat" | "no_path";
  solve_time_ms: number;
  smt2_formula: string;
  sat_witness: Record<string, boolean | string | number>;
  unsat_core: string[];
  blocking_reasons: string[];
  reachable_path?: CallPath | null;
  evaluated_paths_count: number;
}

export interface Finding {
  id: string;
  contract: VulnerabilityContract;
  installed_version?: string | null;
  verdict: Verdict;
  effective_threat: ThreatLevel;
  proof: Z3ProofResult;
  all_paths: CallPath[];
  impact_summary: string;
}

export interface GraphNodeDTO {
  id: string;
  label: string;
  kind: "entrypoint" | "function" | "guard" | "sink";
  file_path?: string | null;
  line?: number | null;
  language?: string | null;
  verdict?: Verdict | null;
  meta: Record<string, unknown>;
}

export interface GraphEdgeDTO {
  id: string;
  source: string;
  target: string;
  label: string;
  status: "reachable" | "mitigated" | "neutral";
  guards: string[];
  line?: number | null;
}

export interface ScanMetrics {
  total_cves: number;
  reachable_count: number;
  mitigated_count: number;
  unreachable_count: number;
  noise_reduction_pct: number;
  estimated_hours_saved: number;
  z3_total_ms: number;
  total_functions: number;
  total_entrypoints: number;
  total_call_edges: number;
  threat_level: ThreatLevel;
  risk_score: number;
}

export interface DependencyItem {
  package: string;
  version: string;
  ecosystem: "PyPI" | "npm" | "Go" | "Maven" | "crates.io";
  manifest_path: string;
  dev_only: boolean;
}

export interface ScanResult {
  scan_id: string;
  target_name: string;
  target_path: string;
  scanned_at: string;
  languages: string[];
  dependencies: DependencyItem[];
  env_config: Record<string, boolean | string | number>;
  entrypoints: Entrypoint[];
  findings: Finding[];
  graph_nodes: GraphNodeDTO[];
  graph_edges: GraphEdgeDTO[];
  metrics: ScanMetrics;
  llm_mode: string;
}

export interface TargetInfo {
  id: string;
  name: string;
  description: string;
  path: string;
}

export interface PatchProposal {
  finding_id: string;
  cve_id: string;
  file_path: string;
  original_code: string;
  patched_code: string;
  unified_diff: string;
  explanation: string;
  generator_mode: "gemini" | "deterministic_synthesizer";
  before_verdict: Verdict;
  after_verdict: Verdict;
  verified_mitigated: boolean;
  after_proof: Z3ProofResult;
  before_proof: Z3ProofResult;
}

export interface CopilotChatResponse {
  answer: string;
  cited_nodes: string[];
  mode: "gemini" | "deterministic_grounded";
  interaction_id?: string | null;
}

export interface PRFindingDelta {
  cve_id: string;
  package: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  before_verdict: Verdict;
  after_verdict: Verdict;
  change: "introduced_reachable" | "resolved_reachable" | "changed_other" | "unchanged";
  summary: string;
}

export interface PRGateResult {
  pr_title: string;
  decision: "BLOCK" | "PASS";
  exit_code: number;
  before_reachable: number;
  after_reachable: number;
  before_mitigated: number;
  after_mitigated: number;
  unified_diffs: Record<string, string>;
  deltas: PRFindingDelta[];
  pr_comment_markdown: string;
  after_scan: ScanResult;
}

export interface PRPreset {
  id: string;
  title: string;
  description: string;
  file_edits: Record<string, string>;
  file_path: string;
  patched_code: string;
  env_overrides: Record<string, boolean | string | number>;
}
