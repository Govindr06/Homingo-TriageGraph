import React, { useEffect, useState } from "react";
import { Bot, Send, Sparkles, User, X } from "lucide-react";
import { askSecurityCopilot } from "../api";
import type { Finding } from "../types";

interface Message {
  id: string;
  role: "user" | "assistant";
  text: string;
  mode?: string;
  cited?: string[];
}

interface CopilotChatProps {
  targetId: string;
  customTargetPath?: string;
  selectedFinding: Finding | null;
  envOverrides: Record<string, boolean | string | number>;
  fileOverrides?: Record<string, string>;
  geminiKey: string;
  geminiEnvConfigured?: boolean;
  geminiModel: string;
  onClose?: () => void;
}

function renderInlineMarkdown(line: string): React.ReactNode[] {
  const tokens = line.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return tokens.map((tok, i) => {
    if (tok.startsWith("**") && tok.endsWith("**")) {
      return (
        <strong key={i} className="font-semibold text-white">
          {tok.slice(2, -2)}
        </strong>
      );
    }
    if (tok.startsWith("`") && tok.endsWith("`")) {
      return (
        <code
          key={i}
          className="px-1 py-0.5 rounded bg-slate-950 text-cyan-300 font-mono text-[11px] border border-slate-800"
        >
          {tok.slice(1, -1)}
        </code>
      );
    }
    return <React.Fragment key={i}>{tok}</React.Fragment>;
  });
}

function FormattedAnswer({ text }: { text: string }) {
  const lines = text.split("\n");
  return (
    <div className="space-y-1.5">
      {lines.map((raw, idx) => {
        const trimmed = raw.trim();
        if (!trimmed) return <div key={idx} className="h-1" />;
        if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
          return (
            <div key={idx} className="flex items-start gap-1.5 pl-1">
              <span className="text-cyan-400 font-mono mt-0.5">•</span>
              <span className="flex-1">{renderInlineMarkdown(trimmed.slice(2))}</span>
            </div>
          );
        }
        return <div key={idx}>{renderInlineMarkdown(raw)}</div>;
      })}
    </div>
  );
}

export const CopilotChat: React.FC<CopilotChatProps> = ({
  targetId,
  customTargetPath,
  selectedFinding,
  envOverrides,
  fileOverrides,
  geminiKey,
  geminiEnvConfigured = false,
  geminiModel,
  onClose,
}) => {
  const [messages, setMessages] = useState<Message[]>([
    {
      id: "msg-welcome",
      role: "assistant",
      text: "I am **TriageGraph Security Copilot**. Ask me why any CVE is **Exploitable (SAT)** or **Blocked (UNSAT)**, or how `prod.env` flags protect your services.",
      mode: "grounded",
    },
  ]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [interactionId, setInteractionId] = useState<string | null>(null);

  useEffect(() => {
    setInteractionId(null);
  }, [targetId, customTargetPath, geminiKey, geminiModel]);

  const sendQuestion = async (q: string) => {
    const trimmed = q.trim();
    if (!trimmed || loading) return;
    setMessages((prev) => [
      ...prev,
      { id: `u-${Date.now()}-${prev.length}`, role: "user", text: trimmed },
    ]);
    setInput("");
    setLoading(true);
    try {
      const res = await askSecurityCopilot({
        targetId,
        targetPath: customTargetPath || undefined,
        findingId: selectedFinding?.id,
        question: trimmed,
        envOverrides,
        fileOverrides,
        previousInteractionId: interactionId,
        apiKey: geminiKey,
        model: geminiModel,
      });
      if (res.interaction_id) setInteractionId(res.interaction_id);
      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}-${prev.length}`,
          role: "assistant",
          text: res.answer,
          mode: res.mode,
          cited: res.cited_nodes,
        },
      ]);
    } catch (e) {
      setMessages((prev) => [
        ...prev,
        {
          id: `e-${Date.now()}-${prev.length}`,
          role: "assistant",
          text: e instanceof Error ? e.message : "Failed to query Copilot.",
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  const quickPrompts = [
    selectedFinding
      ? `Why is ${selectedFinding.contract.cve_id} ${selectedFinding.verdict}?`
      : "Summarize critical reachable risks",
    "Which CVEs are safe to suppress for SOC2?",
    "What happens if prod env flags drift?",
  ];

  return (
    <aside className="flex flex-col bg-[#0a1020] border border-slate-800/80 rounded-2xl overflow-hidden h-full">
      <div className="px-4 py-3 border-b border-slate-800/80 flex items-center justify-between bg-slate-900/60">
        <div className="flex items-center gap-2">
          <Sparkles className="h-4 w-4 text-violet-400" />
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
            Proof-Grounded Copilot
          </h2>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-[10px] font-mono text-slate-400">
            {geminiKey || geminiEnvConfigured ? geminiModel : "Grounded Local"}
          </span>
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close Security Copilot"
              className="p-1 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          )}
        </div>
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-3">
        {messages.map((m) => (
          <div
            key={m.id}
            className={`rounded-xl p-3 text-xs leading-relaxed border ${
              m.role === "user"
                ? "bg-cyan-500/10 border-cyan-500/30 text-slate-100 ml-4"
                : "bg-slate-900/70 border-slate-800 text-slate-200 mr-2"
            }`}
          >
            <div className="flex items-center justify-between mb-1.5 text-[10px] font-mono text-slate-400">
              <span className="flex items-center gap-1">
                {m.role === "user" ? (
                  <User className="h-3 w-3 text-cyan-400" />
                ) : (
                  <Bot className="h-3 w-3 text-violet-400" />
                )}
                {m.role === "user" ? "Engineer" : "TriageGraph Copilot"}
              </span>
              {m.mode && <span>{m.mode}</span>}
            </div>
            <FormattedAnswer text={m.text} />
            {m.cited && m.cited.length > 0 && (
              <div className="mt-2 flex flex-wrap gap-1">
                {m.cited.map((c) => (
                  <span
                    key={c}
                    className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-950 text-cyan-300 border border-slate-700"
                  >
                    {c}
                  </span>
                ))}
              </div>
            )}
          </div>
        ))}
        {loading && (
          <div className="text-xs font-mono text-slate-400 px-2">
            Inspecting Z3 proofs &amp; AST call paths...
          </div>
        )}
      </div>

      <div className="p-2.5 border-t border-slate-800/80 space-y-2 bg-slate-950/60">
        <div className="flex flex-wrap gap-1.5">
          {quickPrompts.map((qp) => (
            <button
              key={qp}
              onClick={() => sendQuestion(qp)}
              className="text-[10px] px-2 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 transition cursor-pointer text-left"
            >
              {qp}
            </button>
          ))}
        </div>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            sendQuestion(input);
          }}
          className="flex gap-1.5"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            aria-label="Ask Security Copilot"
            placeholder="Ask about any CVE, route, or guard..."
            className="flex-1 px-3 py-1.5 text-xs bg-slate-900 border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-400 focus:border-cyan-500"
          />
          <button
            type="submit"
            aria-label="Send question"
            disabled={loading || !input.trim()}
            className="px-2.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition disabled:opacity-50 cursor-pointer"
          >
            <Send className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </form>
      </div>
    </aside>
  );
};
