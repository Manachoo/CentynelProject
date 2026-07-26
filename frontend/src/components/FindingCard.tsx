"use client";

/**
 * Shared finding rendering — used by the scan detail report and the scan
 * diff comparison view so both display AuditFinding records with the same
 * schema-aligned presentation (issue_title, evidence, file_path, start_line/
 * end_line, suggested_fix, proof_of_concept, data_flow_trace).
 */

import { useTranslations } from "next-intl";
import type {
  AuditFinding,
  Severity,
  BlastRadius,
  Origin,
  Agent,
} from "@/lib/api";

// ── Style maps ──────────────────────────────────────────────────────────

export const SEVERITY_STYLES: Record<Severity, string> = {
  Critical: "bg-destructive/10 text-destructive border-destructive/20",
  Warning: "bg-amber-500/10 text-amber-400 border-amber-500/20",
  Suggestion: "bg-blue-500/10 text-blue-400 border-blue-500/20",
};

export const BLAST_STYLES: Record<NonNullable<BlastRadius>, string> = {
  Systemic: "bg-destructive/10 text-destructive border-destructive/20",
  Modular: "bg-amber-500/10 text-amber-400 border-amber-500/20",
  Isolated: "bg-blue-500/10 text-blue-400 border-blue-500/20",
};

export const ORIGIN_STYLES: Record<NonNullable<Origin>, string> = {
  semgrep: "bg-purple-500/10 text-purple-400 border-purple-500/20",
  gitleaks: "bg-amber-500/10 text-amber-400 border-amber-500/20",
  trivy: "bg-cyan-500/10 text-cyan-400 border-cyan-500/20",
};

// Per-agent badge colors (SDD finding-output-unification): each specialist
// gets a distinct hue so a glance identifies who emitted the finding.
// guardian=emerald, hunter=amber, inquisitor=violet, sast_summarizer=slate.
export const AGENT_STYLES: Record<Agent, string> = {
  guardian: "bg-emerald-500/10 text-emerald-400 border-emerald-500/20",
  hunter: "bg-amber-500/10 text-amber-400 border-amber-500/20",
  inquisitor: "bg-violet-500/10 text-violet-400 border-violet-500/20",
  sast_summarizer: "bg-slate-500/10 text-slate-400 border-slate-500/20",
};

// Sort ranks — higher = more severe, rendered first.
export const SEVERITY_RANK: Record<Severity, number> = {
  Critical: 3,
  Warning: 2,
  Suggestion: 1,
};

export const BLAST_RANK: Record<string, number> = {
  Systemic: 3,
  Modular: 2,
  Isolated: 1,
};

// ── Helpers ─────────────────────────────────────────────────────────────

export function lineRange(f: AuditFinding): string {
  return f.start_line === f.end_line
    ? `L${f.start_line}`
    : `L${f.start_line}-L${f.end_line}`;
}

export function sortFindings(list: AuditFinding[]): AuditFinding[] {
  return [...list].sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return (
      (BLAST_RANK[b.blast_radius || ""] || 0) -
      (BLAST_RANK[a.blast_radius || ""] || 0)
    );
  });
}

export function groupByCategory(list: AuditFinding[]): Map<string, AuditFinding[]> {
  const sorted = sortFindings(list);
  const groups = new Map<string, AuditFinding[]>();
  for (const f of sorted) {
    const arr = groups.get(f.category) || [];
    arr.push(f);
    groups.set(f.category, arr);
  }
  return groups;
}

// ── Component ───────────────────────────────────────────────────────────

export function FindingCard({
  f,
  index,
}: {
  f: AuditFinding;
  index: number;
}) {
  const t = useTranslations("FindingCard");
  const tSeverity = useTranslations("Severity");
  const tBlast = useTranslations("Blast");
  const tOrigin = useTranslations("Origin");
  const tAgent = useTranslations("Agent");

  return (
    <div className="bg-card border border-border rounded-xl p-6 shadow-lg">
      <div className="flex flex-wrap justify-between items-start gap-3 mb-4">
        <h4 className="text-base font-bold text-red-400">
          <span className="text-gray-600 mr-2">#{index + 1}</span>
          {f.issue_title}
        </h4>
        <div className="flex flex-wrap gap-2">
          <span
            className={`border px-2 py-1 rounded text-xs font-bold uppercase ${SEVERITY_STYLES[f.severity] || ""}`}
          >
            {tSeverity(f.severity)}
          </span>
          {f.blast_radius && (
            <span
              className={`border px-2 py-1 rounded text-xs font-bold uppercase ${BLAST_STYLES[f.blast_radius]}`}
            >
              {tBlast(f.blast_radius)}
            </span>
          )}
          {f.origin && (
            <span
              className={`border px-2 py-1 rounded text-xs font-bold uppercase ${ORIGIN_STYLES[f.origin]}`}
            >
              {tOrigin(f.origin)}
            </span>
          )}
          {f.agent ? (
            <span
              className={`border px-2 py-1 rounded text-xs font-bold uppercase ${AGENT_STYLES[f.agent]}`}
            >
              {tAgent(f.agent)}
            </span>
          ) : (
            <span className="border px-2 py-1 rounded text-xs font-bold uppercase bg-gray-500/10 text-gray-400 border-gray-500/20">
              {tAgent("unknown")}
            </span>
          )}
        </div>
      </div>

      <p className="text-gray-300 mb-4 leading-relaxed">{f.evidence}</p>

      <div className="bg-black/50 p-4 rounded-lg font-mono text-sm border border-border overflow-x-auto">
        <div className="text-gray-500 mb-2 border-b border-border/50 pb-2">
          {t("target", { path: f.file_path, range: lineRange(f) })}
        </div>
        <pre className="text-green-300 mt-2 whitespace-pre-wrap">
          <code>{f.suggested_fix}</code>
        </pre>
      </div>

      {f.data_flow_trace && (
        <div className="mt-4">
          <h5 className="text-sm font-bold text-primary mb-1">{t("dataFlow")}</h5>
          <p className="text-sm text-gray-400 font-mono bg-black/30 p-3 rounded border border-border/50 whitespace-pre-wrap">
            {f.data_flow_trace}
          </p>
        </div>
      )}

      <div className="mt-4">
        <h5 className="text-sm font-bold text-amber-400 mb-1">{t("proof")}</h5>
        <p className="text-sm text-gray-400">{f.proof_of_concept}</p>
      </div>
    </div>
  );
}
