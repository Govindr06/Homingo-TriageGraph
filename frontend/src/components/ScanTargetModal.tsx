import React, { useState } from "react";
import { Code2, FolderSearch, GitBranch, Play, X } from "lucide-react";
import { runScan, scanCustomCode, scanPublicRepoUrl } from "../api";
import type { ScanResult } from "../types";

interface ScanTargetModalProps {
  open: boolean;
  geminiKey: string;
  geminiModel: string;
  onClose: () => void;
  onScanComplete: (result: ScanResult, customPath: string) => void;
}

const DEFAULT_PY_CODE = `from fastapi import FastAPI, HTTPException
import yaml

app = FastAPI()

@app.post("/api/v1/import")
def import_config(payload: str, enable_legacy: bool = False):
    if not enable_legacy:
        raise HTTPException(status_code=403, detail="Disabled")
    return yaml.load(payload, Loader=yaml.FullLoader)
`;

const DEFAULT_TS_CODE = `import express from "express";
import _ from "lodash";

const app = express();

app.post("/api/reports/render", (req: any, res: any) => {
  const fn = _.template(req.body.layout);
  return res.json({ html: fn(req.body.data) });
});
`;

const DEFAULT_GO_CODE = `package main

import (
	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v2"
)

func importHandler(c *gin.Context) {
	raw := c.PostForm("yaml_payload")
	var cfg map[string]interface{}
	_ = yaml.Unmarshal([]byte(raw), &cfg)
	c.JSON(200, cfg)
}

func main() {
	r := gin.Default()
	r.POST("/go/yaml", importHandler)
}
`;

const DEFAULT_JAVA_CODE = `package com.acme;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AuditController {
    private static final Logger logger = LogManager.getLogger(AuditController.class);

    @PostMapping("/audit")
    public String logEvent(String userInput) {
        logger.info(userInput);
        return "ok";
    }
}
`;

const DEFAULT_RUST_CODE = `use regex::Regex;

#[post("/rust/match")]
pub fn check_pattern(pattern: &str) -> Result<bool, &'static str> {
    let re = Regex::new(pattern).map_err(|_| "bad")?;
    Ok(re.is_match("payload"))
}
`;

export const ScanTargetModal: React.FC<ScanTargetModalProps> = ({
  open,
  geminiKey,
  geminiModel,
  onClose,
  onScanComplete,
}) => {
  const [tab, setTab] = useState<"git" | "local" | "custom">("git");
  const [repoUrl, setRepoUrl] = useState("");
  const [repoBranch, setRepoBranch] = useState("");
  const [localPath, setLocalPath] = useState("");
  const [liveOsv, setLiveOsv] = useState(true);

  const [projectName, setProjectName] = useState("Custom Payment Worker");
  const [language, setLanguage] = useState<
    "python" | "typescript" | "go" | "java" | "rust"
  >("python");
  const [filename, setFilename] = useState("service.py");
  const [pkg, setPkg] = useState("pyyaml");
  const [version, setVersion] = useState("5.3.1");
  const [cveId, setCveId] = useState("CVE-2020-14343");
  const [advisory, setAdvisory] = useState(
    "PyYAML before 5.4 allows arbitrary code execution via yaml.load with FullLoader when untrusted YAML input is parsed."
  );
  const [envText, setEnvText] = useState("ENABLE_LEGACY=false");
  const [code, setCode] = useState(DEFAULT_PY_CODE);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  const handleScanGitUrl = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!repoUrl.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await scanPublicRepoUrl({
        repo_url: repoUrl.trim(),
        branch: repoBranch.trim() || undefined,
        use_gemini: true,
        enable_live_osv: liveOsv,
        apiKey: geminiKey,
        model: geminiModel,
      });
      onScanComplete(res, "");
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to clone & scan repository");
    } finally {
      setLoading(false);
    }
  };

  const handleScanLocal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!localPath.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await runScan({
        targetPath: localPath.trim(),
        liveOsv,
        apiKey: geminiKey,
        model: geminiModel,
      });
      onScanComplete(res, localPath.trim());
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to scan local path");
    } finally {
      setLoading(false);
    }
  };

  const handleScanCustom = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await scanCustomCode({
        project_name: projectName,
        language,
        filename,
        code,
        package: pkg,
        version,
        cve_id: cveId,
        advisory_text: advisory,
        env_text: envText,
        use_gemini: true,
        apiKey: geminiKey,
        model: geminiModel,
      });
      onScanComplete(res, "");
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Custom scan failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-[#0b1120] border border-slate-700 rounded-2xl w-full max-w-3xl max-h-[90vh] overflow-hidden flex flex-col shadow-2xl">
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <FolderSearch className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">
              Scan Any Repository or Custom Code + CVE
            </h2>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="px-5 pt-3 flex gap-2 border-b border-slate-800 overflow-x-auto whitespace-nowrap">
          <button
            onClick={() => setTab("git")}
            className={`px-3 py-2 text-xs font-semibold border-b-2 transition cursor-pointer ${
              tab === "git"
                ? "border-cyan-400 text-cyan-300"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <GitBranch className="h-3.5 w-3.5 inline mr-1.5" aria-hidden="true" />
            Public Git Repository (URL)
          </button>
          <button
            onClick={() => setTab("local")}
            className={`px-3 py-2 text-xs font-semibold border-b-2 transition cursor-pointer ${
              tab === "local"
                ? "border-cyan-400 text-cyan-300"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <FolderSearch className="h-3.5 w-3.5 inline mr-1.5" aria-hidden="true" />
            Local Filesystem
          </button>
          <button
            onClick={() => setTab("custom")}
            className={`px-3 py-2 text-xs font-semibold border-b-2 transition cursor-pointer ${
              tab === "custom"
                ? "border-cyan-400 text-cyan-300"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <Code2 className="h-3.5 w-3.5 inline mr-1.5" aria-hidden="true" />
            Inline Code + CVE Sandbox
          </button>
        </div>

        <div className="p-5 overflow-y-auto">
          {error && (
            <div className="mb-4 p-3 rounded-xl bg-rose-950/30 border border-rose-500/40 text-xs text-rose-300">
              {error}
            </div>
          )}

          {tab === "git" ? (
            <form onSubmit={handleScanGitUrl} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Public Git Repository HTTPS URL
                </label>
                <input
                  type="url"
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                  placeholder="https://github.com/owner/repository"
                  className="w-full px-3 py-2 text-xs font-mono bg-slate-950 border border-slate-700 rounded-xl text-white focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Branch (Optional)
                </label>
                <input
                  type="text"
                  value={repoBranch}
                  onChange={(e) => setRepoBranch(e.target.value)}
                  placeholder="main"
                  className="w-full px-3 py-2 text-xs font-mono bg-slate-950 border border-slate-700 rounded-xl text-white focus:border-cyan-500"
                />
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={liveOsv}
                  onChange={(e) => setLiveOsv(e.target.checked)}
                  className="rounded border-slate-700"
                />
                Query live OSV.dev CVE database in addition to built-in rules
              </label>
              <button
                type="submit"
                disabled={loading || !repoUrl.trim()}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 disabled:opacity-50 cursor-pointer"
              >
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                {loading ? "Cloning + Scanning AST & Z3..." : "Clone & Run Formal Scan"}
              </button>
            </form>
          ) : tab === "local" ? (
            <form onSubmit={handleScanLocal} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Absolute Repository Directory Path
                </label>
                <input
                  type="text"
                  value={localPath}
                  onChange={(e) => setLocalPath(e.target.value)}
                  placeholder="/home/user/projects/my-backend-service"
                  className="w-full px-3 py-2 text-xs font-mono bg-slate-950 border border-slate-700 rounded-xl text-white focus:outline-none focus:border-cyan-500"
                />
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={liveOsv}
                  onChange={(e) => setLiveOsv(e.target.checked)}
                  className="rounded border-slate-700"
                />
                Query live OSV.dev CVE database in addition to built-in rules
              </label>
              <button
                type="submit"
                disabled={loading || !localPath.trim()}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 disabled:opacity-50 cursor-pointer"
              >
                <Play className="h-3.5 w-3.5" />
                {loading ? "Scanning AST + Solving Z3..." : "Run Formal Scan"}
              </button>
            </form>
          ) : (
            <form onSubmit={handleScanCustom} className="space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    Project Name
                  </label>
                  <input
                    value={projectName}
                    onChange={(e) => setProjectName(e.target.value)}
                    className="w-full px-2.5 py-1.5 text-xs bg-slate-950 border border-slate-700 rounded-lg text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    Language
                  </label>
                  <select
                    value={language}
                    onChange={(e) => {
                      const next = e.target.value as
                        | "python"
                        | "typescript"
                        | "go"
                        | "java"
                        | "rust";
                      setLanguage(next);
                      if (next === "python") {
                        setFilename("service.py");
                        setCode(DEFAULT_PY_CODE);
                        setPkg("pyyaml");
                        setVersion("5.3.1");
                        setCveId("CVE-2020-14343");
                        setAdvisory(
                          "PyYAML before 5.4 allows arbitrary code execution via yaml.load with FullLoader when untrusted YAML input is parsed."
                        );
                        setEnvText("ENABLE_LEGACY=false");
                      } else if (next === "typescript") {
                        setFilename("server.ts");
                        setCode(DEFAULT_TS_CODE);
                        setPkg("lodash");
                        setVersion("4.17.19");
                        setCveId("CVE-2021-23337");
                        setAdvisory(
                          "Lodash versions prior to 4.17.21 are vulnerable to Command Injection via lodash.template when untrusted user input controls the template string."
                        );
                        setEnvText("");
                      } else if (next === "go") {
                        setFilename("main.go");
                        setCode(DEFAULT_GO_CODE);
                        setPkg("gopkg.in/yaml.v2");
                        setVersion("2.4.0");
                        setCveId("CVE-2022-28948");
                        setAdvisory("gopkg.in/yaml.v2 panics or unsafely unmarshals untrusted YAML in yaml.Unmarshal.");
                        setEnvText("");
                      } else if (next === "java") {
                        setFilename("AuditController.java");
                        setCode(DEFAULT_JAVA_CODE);
                        setPkg("org.apache.logging.log4j:log4j-core");
                        setVersion("2.14.1");
                        setCveId("CVE-2021-44228");
                        setAdvisory("Apache Log4j2 before 2.15.0 allows JNDI RCE via logger.info on untrusted input.");
                        setEnvText("LOG4J_FORMAT_MSG_NO_LOOKUPS=false");
                      } else {
                        setFilename("src/lib.rs");
                        setCode(DEFAULT_RUST_CODE);
                        setPkg("regex");
                        setVersion("1.5.4");
                        setCveId("CVE-2022-24713");
                        setAdvisory("Rust regex crate before 1.5.5 allows ReDoS via Regex::new on untrusted patterns.");
                        setEnvText("");
                      }
                    }}
                    className="w-full px-2.5 py-1.5 text-xs bg-slate-950 border border-slate-700 rounded-lg text-white"
                  >
                    <option value="python">Python</option>
                    <option value="typescript">TypeScript</option>
                    <option value="go">Go</option>
                    <option value="java">Java</option>
                    <option value="rust">Rust</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    File Name
                  </label>
                  <input
                    value={filename}
                    onChange={(e) => setFilename(e.target.value)}
                    className="w-full px-2.5 py-1.5 text-xs font-mono bg-slate-950 border border-slate-700 rounded-lg text-white"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    Package Name
                  </label>
                  <input
                    value={pkg}
                    onChange={(e) => setPkg(e.target.value)}
                    className="w-full px-2.5 py-1.5 text-xs font-mono bg-slate-950 border border-slate-700 rounded-lg text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    Version
                  </label>
                  <input
                    value={version}
                    onChange={(e) => setVersion(e.target.value)}
                    className="w-full px-2.5 py-1.5 text-xs font-mono bg-slate-950 border border-slate-700 rounded-lg text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    CVE ID
                  </label>
                  <input
                    value={cveId}
                    onChange={(e) => setCveId(e.target.value)}
                    className="w-full px-2.5 py-1.5 text-xs font-mono bg-slate-950 border border-slate-700 rounded-lg text-white"
                  />
                </div>
              </div>

              <div>
                <label className="block text-[11px] text-slate-400 mb-1">
                  Unstructured CVE Advisory Prose (Compiled to Z3 Contract)
                </label>
                <textarea
                  rows={2}
                  value={advisory}
                  onChange={(e) => setAdvisory(e.target.value)}
                  className="w-full px-2.5 py-1.5 text-xs bg-slate-950 border border-slate-700 rounded-lg text-white"
                />
              </div>

              <div>
                <label className="block text-[11px] text-slate-400 mb-1">
                  Production Env Flags (.env format)
                </label>
                <input
                  value={envText}
                  onChange={(e) => setEnvText(e.target.value)}
                  className="w-full px-2.5 py-1.5 text-xs font-mono bg-slate-950 border border-slate-700 rounded-lg text-white"
                />
              </div>

              <div>
                <label className="block text-[11px] text-slate-400 mb-1">
                  Source Code
                </label>
                <textarea
                  rows={7}
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  spellCheck={false}
                  className="w-full px-2.5 py-2 text-xs font-mono bg-[#050811] border border-slate-700 rounded-lg text-slate-100"
                />
              </div>

              <button
                type="submit"
                disabled={loading}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 disabled:opacity-50 cursor-pointer"
              >
                <Play className="h-3.5 w-3.5" />
                {loading
                  ? "Compiling Advisory + Solving Z3..."
                  : "Analyze Custom Snippet with Z3"}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
};
