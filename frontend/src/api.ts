import type {
  CopilotChatResponse,
  PRGateResult,
  PRPreset,
  PatchProposal,
  ScanResult,
  TargetInfo,
} from "./types";

function buildHeaders(apiKey?: string, model?: string): Record<string, string> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (apiKey && apiKey.trim()) {
    headers["X-Gemini-Api-Key"] = apiKey.trim();
  }
  if (model && model.trim()) {
    headers["X-Gemini-Model"] = model.trim();
  }
  return headers;
}

async function fetchWithTimeout(
  url: string,
  options: RequestInit = {},
  timeoutMs = 28000
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new Error("Request timed out — try switching Model to gemini-3.5-flash-lite or re-verifying.");
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchHealth(): Promise<{
  status: string;
  gemini_env_configured: boolean;
}> {
  const res = await fetch("/api/health");
  if (!res.ok) throw new Error("Failed to check API health");
  return res.json();
}

export async function fetchTargets(): Promise<TargetInfo[]> {
  const res = await fetch("/api/targets");
  if (!res.ok) throw new Error("Failed to fetch targets");
  const data = await res.json();
  return data.targets || [];
}

export async function runScan(params: {
  targetId?: string;
  targetPath?: string;
  liveOsv?: boolean;
  useGemini?: boolean;
  apiKey?: string;
  model?: string;
}): Promise<ScanResult> {
  const qs = new URLSearchParams();
  if (params.targetId) qs.set("target_id", params.targetId);
  if (params.targetPath) qs.set("target_path", params.targetPath);
  if (params.liveOsv) qs.set("live_osv", "true");
  qs.set("use_gemini", params.useGemini === false ? "false" : "true");

  const res = await fetchWithTimeout(`/api/scan?${qs.toString()}`, {
    headers: buildHeaders(params.apiKey, params.model),
  }, 30000);
  if (!res.ok) {
    const msg = await res.text();
    throw new Error(msg || "Scan failed");
  }
  return res.json();
}

export async function simulateEnv(params: {
  targetId: string;
  targetPath?: string;
  envOverrides: Record<string, boolean | string | number>;
  fileOverrides?: Record<string, string>;
}): Promise<ScanResult> {
  const res = await fetchWithTimeout("/api/simulate-env", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      target_id: params.targetId,
      target_path: params.targetPath || null,
      env_overrides: params.envOverrides,
      file_overrides: params.fileOverrides || {},
    }),
  }, 20000);
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function saveFileAndRescan(params: {
  targetId: string;
  targetPath?: string;
  filePath: string;
  content: string;
  envOverrides: Record<string, boolean | string | number>;
  fileOverrides?: Record<string, string>;
  useGemini?: boolean;
  apiKey?: string;
  model?: string;
}): Promise<ScanResult> {
  const res = await fetchWithTimeout("/api/files/save", {
    method: "POST",
    headers: buildHeaders(params.apiKey, params.model),
    body: JSON.stringify({
      target_id: params.targetId,
      target_path: params.targetPath || null,
      file_path: params.filePath,
      content: params.content,
      env_overrides: params.envOverrides,
      file_overrides: params.fileOverrides || {},
      use_gemini: params.useGemini === true,
    }),
  }, 25000);
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function scanCustomCode(params: {
  project_name: string;
  language: "python" | "typescript" | "javascript" | "go" | "java" | "rust";
  filename: string;
  code: string;
  package: string;
  version: string;
  cve_id: string;
  advisory_text: string;
  env_text: string;
  use_gemini: boolean;
  apiKey?: string;
  model?: string;
}): Promise<ScanResult> {
  const { apiKey, model, ...body } = params;
  const res = await fetchWithTimeout("/api/scan-custom", {
    method: "POST",
    headers: buildHeaders(apiKey, model),
    body: JSON.stringify(body),
  }, 30000);
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function scanPublicRepoUrl(params: {
  repo_url: string;
  branch?: string;
  use_gemini?: boolean;
  enable_live_osv?: boolean;
  apiKey?: string;
  model?: string;
}): Promise<ScanResult> {
  const { apiKey, model, ...body } = params;
  const res = await fetchWithTimeout(
    "/api/scan-repo-url",
    {
      method: "POST",
      headers: buildHeaders(apiKey, model),
      body: JSON.stringify(body),
    },
    50000
  );
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function generateAndVerifyPatch(params: {
  findingId: string;
  targetId: string;
  targetPath?: string;
  envOverrides: Record<string, boolean | string | number>;
  fileOverrides?: Record<string, string>;
  useGemini?: boolean;
  apiKey?: string;
  model?: string;
}): Promise<PatchProposal> {
  const res = await fetchWithTimeout(`/api/findings/${encodeURIComponent(params.findingId)}/patch`, {
    method: "POST",
    headers: buildHeaders(params.apiKey, params.model),
    body: JSON.stringify({
      target_id: params.targetId,
      target_path: params.targetPath || null,
      env_overrides: params.envOverrides,
      file_overrides: params.fileOverrides || {},
      use_gemini: params.useGemini !== false,
    }),
  }, 30000);
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function verifyCustomPatch(params: {
  findingId: string;
  targetId: string;
  targetPath?: string;
  filePath: string;
  patchedCode: string;
  envOverrides: Record<string, boolean | string | number>;
  fileOverrides?: Record<string, string>;
}): Promise<PatchProposal> {
  const res = await fetchWithTimeout(
    `/api/findings/${encodeURIComponent(params.findingId)}/verify-custom-patch`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target_id: params.targetId,
        target_path: params.targetPath || null,
        file_path: params.filePath,
        patched_code: params.patchedCode,
        env_overrides: params.envOverrides,
        file_overrides: params.fileOverrides || {},
      }),
    },
    20000
  );
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function askSecurityCopilot(params: {
  targetId: string;
  targetPath?: string;
  findingId?: string;
  question: string;
  envOverrides: Record<string, boolean | string | number>;
  fileOverrides?: Record<string, string>;
  previousInteractionId?: string | null;
  apiKey?: string;
  model?: string;
}): Promise<CopilotChatResponse> {
  const res = await fetchWithTimeout("/api/copilot/chat", {
    method: "POST",
    headers: buildHeaders(params.apiKey, params.model),
    body: JSON.stringify({
      target_id: params.targetId,
      target_path: params.targetPath || null,
      finding_id: params.findingId || null,
      question: params.question,
      env_overrides: params.envOverrides,
      file_overrides: params.fileOverrides || {},
      previous_interaction_id: params.previousInteractionId || null,
    }),
  }, 30000);
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function fetchSourceFile(params: {
  targetId: string;
  targetPath?: string;
  filePath: string;
}): Promise<{ file_path: string; content: string }> {
  const qs = new URLSearchParams({
    target_id: params.targetId,
    file_path: params.filePath,
  });
  if (params.targetPath) qs.set("target_path", params.targetPath);
  const res = await fetch(`/api/source?${qs.toString()}`);
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function fetchExport(params: {
  fmt: "openvex" | "sarif" | "markdown" | "github-action" | "remediation-json";
  targetId: string;
  targetPath?: string;
}): Promise<string> {
  const qs = new URLSearchParams({ target_id: params.targetId });
  if (params.targetPath) qs.set("target_path", params.targetPath);
  const res = await fetch(`/api/export/${params.fmt}?${qs.toString()}`);
  if (!res.ok) throw new Error(await res.text());
  const text = await res.text();
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}

export async function fetchPRPresets(params: {
  targetId: string;
  targetPath?: string;
}): Promise<PRPreset[]> {
  const qs = new URLSearchParams({ target_id: params.targetId });
  if (params.targetPath) qs.set("target_path", params.targetPath);
  const res = await fetchWithTimeout(`/api/pr-gate/presets?${qs.toString()}`, {}, 10000);
  if (!res.ok) throw new Error(await res.text());
  const data = await res.json();
  return data.presets || [];
}

export async function runPRGate(params: {
  targetId: string;
  targetPath?: string;
  prTitle: string;
  fileEdits: Record<string, string>;
  envOverrides: Record<string, boolean | string | number>;
}): Promise<PRGateResult> {
  const res = await fetchWithTimeout(
    "/api/pr-gate",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target_id: params.targetId,
        target_path: params.targetPath || null,
        pr_title: params.prTitle,
        file_edits: params.fileEdits,
        env_overrides: params.envOverrides,
      }),
    },
    25000
  );
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}
