import React, { useEffect, useState } from "react";
import { Check, Copy, Download, FileJson, X } from "lucide-react";
import { fetchExport } from "../api";

interface ExportModalProps {
  open: boolean;
  targetId: string;
  customTargetPath?: string;
  onClose: () => void;
}

const FORMATS = [
  { id: "remediation-json", label: "Fix Plan JSON", ext: "triagegraph-remediation.json" },
  { id: "openvex", label: "OpenVEX v0.2.0", ext: "triagegraph.vex.json" },
  { id: "sarif", label: "SARIF 2.1.0", ext: "triagegraph.sarif" },
  { id: "markdown", label: "PR Audit Markdown", ext: "triagegraph-report.md" },
  { id: "github-action", label: "GitHub Actions Gate", ext: "triagegraph-gate.yml" },
] as const;

export const ExportModal: React.FC<ExportModalProps> = ({
  open,
  targetId,
  customTargetPath,
  onClose,
}) => {
  const [fmt, setFmt] = useState<(typeof FORMATS)[number]["id"]>("openvex");
  const [content, setContent] = useState("");
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open) return;
    setLoading(true);
    fetchExport({ fmt, targetId, targetPath: customTargetPath || undefined })
      .then((txt) => setContent(txt))
      .catch((e) => setContent(String(e)))
      .finally(() => setLoading(false));
  }, [open, fmt, targetId, customTargetPath]);

  if (!open) return null;

  const activeMeta = FORMATS.find((f) => f.id === fmt)!;

  const handleDownload = () => {
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = activeMeta.ext;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopy = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(content);
      } else {
        const ta = document.createElement("textarea");
        ta.value = content;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // ignore clipboard error
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-[#0b1120] border border-slate-700 rounded-2xl w-full max-w-4xl max-h-[88vh] overflow-hidden flex flex-col shadow-2xl">
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <FileJson className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-white">
              Enterprise Compliance &amp; CI/CD Artifacts
            </h2>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-white cursor-pointer">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="px-5 pt-3 flex flex-wrap items-center justify-between gap-2 border-b border-slate-800">
          <div className="flex gap-1">
            {FORMATS.map((f) => (
              <button
                key={f.id}
                onClick={() => setFmt(f.id)}
                className={`px-3 py-2 text-xs font-semibold border-b-2 transition cursor-pointer ${
                  fmt === f.id
                    ? "border-emerald-400 text-emerald-300"
                    : "border-transparent text-slate-400 hover:text-slate-200"
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2 pb-2">
            <button
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copied ? "Copied" : "Copy"}
            </button>
            <button
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 cursor-pointer"
            >
              <Download className="h-3.5 w-3.5" />
              Download {activeMeta.ext}
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-auto p-4 bg-[#050811]">
          {loading ? (
            <div className="text-xs font-mono text-slate-400">Generating artifact...</div>
          ) : (
            <pre className="text-[11px] font-mono text-slate-200 whitespace-pre-wrap leading-relaxed">
              {content}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
};
