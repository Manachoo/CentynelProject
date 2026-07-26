"use client";

/**
 * Shared report body — extracts the summary cards grid and category-grouped
 * findings rendering from `scans/[id]/page.tsx` so both the scan detail page
 * and the upcoming repo detail page (`/scans/repo/[slug]`, PR #3) render the
 * latest scan report identically.
 *
 * Pure presentational component: takes already-fetched findings + summary.
 * Download buttons and the page title ("Audit Report") stay in the calling
 * page so each surface keeps its own navigation header.
 */

import { useMemo } from "react";
import { useTranslations } from "next-intl";
import type {
  AgentDiagnostics,
  AuditFinding,
  ScanSummary,
  SASTVerdictRecord,
  ValidationDrop,
} from "@/lib/api";
import { FindingCard, groupByCategory } from "@/components/FindingCard";

// Agent id → display label. Identifiers come from the backend node names; for
// unknown agents we fall back to the raw id (capitalized).
const AGENT_LABELS: Record<string, string> = {
  guardian: "Guardián",
  hunter: "Cazador",
  inquisitor: "Inquisidor",
  sast_summarizer: "Resumidor SAST",
  threat_modeling: "Modelado de Amenazas",
};
const agentLabel = (id?: string) =>
  (id && AGENT_LABELS[id]) || (id ? id.charAt(0).toUpperCase() + id.slice(1) : "Agente");

function SummaryCard({
  label,
  value,
  accent,
}: {
  label: string;
  value: number | string;
  accent?: string;
}) {
  return (
    <div className="bg-card border border-border p-4 rounded-xl text-center">
      <div className="text-sm text-gray-400 mb-1">{label}</div>
      <div className={`text-3xl font-bold ${accent || ""}`}>{value}</div>
    </div>
  );
}

export function ReportBody({
  findings,
  summary,
  repoUrl,
  diagnostics,
}: {
  findings: AuditFinding[];
  summary: ScanSummary | null;
  repoUrl: string;
  diagnostics?: AgentDiagnostics[] | null;
}) {
  const t = useTranslations("ReportBody");
  const td = useTranslations("ReportBody.diagnostics");
  const grouped = useMemo(() => groupByCategory(findings), [findings]);
  const hasDiagnostics = !!diagnostics && diagnostics.length > 0;

  const sastSources = useMemo(() => {
    const origins = new Set<string>();
    findings.forEach((f) => {
      if (f.origin) origins.add(f.origin);
    });
    return Array.from(origins);
  }, [findings]);

  const sev = summary?.by_severity;
  const criticalCount =
    sev?.critical || findings.filter((f) => f.severity === "Critical").length;
  const warningCount =
    sev?.warning || findings.filter((f) => f.severity === "Warning").length;
  const suggestionCount =
    sev?.suggestion || findings.filter((f) => f.severity === "Suggestion").length;
  const total = summary?.total || findings.length;

  return (
    <div className="space-y-8">
      {/* Repo URL sub-header */}
      <p className="text-gray-400 font-mono text-sm">{repoUrl}</p>

      {/* Summary cards */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-4">
        <SummaryCard label={t("total")} value={total} />
        <SummaryCard
          label={t("critical")}
          value={criticalCount}
          accent={criticalCount > 0 ? "text-destructive" : ""}
        />
        <SummaryCard
          label={t("warning")}
          value={warningCount}
          accent={warningCount > 0 ? "text-amber-400" : ""}
        />
        <SummaryCard
          label={t("suggestion")}
          value={suggestionCount}
          accent={suggestionCount > 0 ? "text-blue-400" : ""}
        />
        <SummaryCard
          label={t("sastSources")}
          value={sastSources.length > 0 ? sastSources.join(", ") : "—"}
        />
      </div>

      {/* Findings grouped by category */}
      <div className="space-y-4">
        <h2 className="text-xl font-bold border-b border-border pb-2">
          {t("detailsHeading", { count: findings.length })}
        </h2>
        {findings.length === 0 ? (
          <p className="text-gray-500 py-8">{t("empty")}</p>
        ) : (
          Array.from(grouped.entries()).map(([category, items]) => (
            <details
              key={category}
              open
              className="border border-border rounded-xl overflow-hidden"
            >
              <summary className="bg-black/20 px-6 py-3 cursor-pointer hover:bg-black/30 transition-colors flex items-center gap-3">
                <span className="bg-primary/10 text-primary border border-primary/20 px-2 py-0.5 rounded text-xs font-medium">
                  {t(`category.${category}`)}
                </span>
                <span className="font-bold">{items.length}</span>
                <span className="text-sm text-gray-500">
                  {t("findingsNoun", { count: items.length })}
                </span>
              </summary>
              <div className="p-4 space-y-4">
                {items.map((f, i) => (
                  <FindingCard key={i} f={f} index={i} />
                ))}
              </div>
            </details>
          ))
        )}
      </div>

      {/* Per-agent LLM diagnostics (SDD llm-finding-gap, REQ-6).
          Collapsed by default; hidden entirely for legacy scans that
          have no diagnostics key (the backend computed_field reads it as
          None, so `hasDiagnostics` is false). */}
      {hasDiagnostics && (
        <details
          className="border border-border rounded-xl overflow-hidden"
          data-testid="agent-diagnostics"
        >
          <summary className="bg-black/20 px-6 py-3 cursor-pointer hover:bg-black/30 transition-colors flex items-center gap-3">
            <span className="text-lg font-bold">{td("heading")}</span>
            <span className="text-sm text-gray-500">
              {td("agentCount", { count: diagnostics!.length })}
            </span>
          </summary>
          <div className="p-4 space-y-4">
            {diagnostics!.map((d, i) => (
              <div
                key={d.agent ?? `agent-${i}`}
                className="border border-border rounded-lg p-4 space-y-2"
                data-testid="agent-diagnostics-card"
              >
                {/* Agent name + model + provider */}
                <div className="flex flex-wrap items-center gap-3">
                  <span className="font-bold">{agentLabel(d.agent)}</span>
                  {d.model && (
                    <span className="text-sm text-gray-400">
                      {td("model", { value: d.model })}
                    </span>
                  )}
                  {d.provider && (
                    <span className="text-sm text-gray-400">
                      {td("provider", { value: d.provider })}
                    </span>
                  )}
                </div>

                {/* Crash / parse-error badges (a documented 0-finding cause) */}
                {d.error && (
                  <div className="text-destructive text-sm">
                    {"⚠ "}
                    <span>{td("error")}</span>
                    {" — "}
                    {d.error}
                  </div>
                )}
                {d.parse_error && (
                  <div className="text-amber-400 text-sm">
                    <span>{td("parseError", { value: d.parse_error })}</span>
                  </div>
                )}

                {/* Input-state snapshot */}
                {d.input_state && (
                  <div className="text-sm text-gray-400 space-y-0.5">
                    <div className="text-gray-300 font-semibold">{td("input")}</div>
                    <div>
                      {td("inputChars", {
                        count: d.input_state.code_context_chars ?? 0,
                      })}
                      {d.input_state.code_context_empty
                        ? ` · ${td("inputEmpty")}`
                        : ""}
                    </div>
                    <div>
                      {td("inputHeatmap", {
                        count: d.input_state.heatmap_findings ?? 0,
                      })}
                    </div>
                    <div>
                      {td("inputFiles", {
                        count: d.input_state.valid_files ?? 0,
                      })}
                    </div>
                  </div>
                )}

                {/* Emit / validated counts */}
                <div className="flex gap-6 text-sm">
                  <span>
                    <span className="text-gray-500">{td("emitted")}</span>{" "}
                    <span className="font-bold">
                      {td("emittedCount", { count: d.findings_emitted ?? 0 })}
                    </span>
                  </span>
                  <span>
                    <span className="text-gray-500">{td("validated")}</span>{" "}
                    <span className="font-bold">
                      {td("validatedCount", { count: d.findings_validated ?? 0 })}
                    </span>
                  </span>
                </div>

                {/* Validation drops (capped at 20 + "+N more" counter) */}
                {(d.validation_drops?.length ?? 0) > 0 && (
                  <div>
                    <div className="text-sm font-bold">{td("drops")}</div>
                    <table className="w-full text-sm">
                      <thead className="text-left text-gray-500">
                        <tr>
                          <th className="pr-3 py-1">{td("dropValidator")}</th>
                          <th className="pr-3 py-1">{td("dropField")}</th>
                          <th className="pr-3 py-1">{td("dropValue")}</th>
                          <th className="pr-3 py-1">{td("dropPreview")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.validation_drops!.map((drop: ValidationDrop, j: number) => (
                          <tr key={j} className="border-t border-border">
                            <td className="pr-3 py-1 font-mono text-xs">
                              {drop.validator ?? "—"}
                            </td>
                            <td className="pr-3 py-1 font-mono text-xs">
                              {drop.field ?? "—"}
                            </td>
                            <td className="pr-3 py-1 font-mono text-xs">
                              {drop.value_preview ?? "—"}
                            </td>
                            <td className="pr-3 py-1 font-mono text-xs">
                              {drop.finding_preview ?? "—"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    {d.validation_drops_overflow &&
                      d.validation_drops_overflow > 0 && (
                        <div className="text-xs text-gray-500 mt-1">
                          {td("overflow", { count: d.validation_drops_overflow })}
                        </div>
                      )}
                  </div>
                )}

                {/* SAST verdicts (sast_summarizer only) */}
                {d.sast_verdicts && d.sast_verdicts.length > 0 && (
                  <div>
                    <div className="text-sm font-bold">{td("verdicts")}</div>
                    <table className="w-full text-sm">
                      <thead className="text-left text-gray-500">
                        <tr>
                          <th className="pr-3 py-1">{td("verdictIndex")}</th>
                          <th className="pr-3 py-1">{td("verdictVerdict")}</th>
                          <th className="pr-3 py-1">{td("verdictReasoning")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.sast_verdicts.map((v: SASTVerdictRecord, j: number) => (
                          <tr key={j} className="border-t border-border">
                            <td className="pr-3 py-1">{v.finding_index ?? j}</td>
                            <td className="pr-3 py-1 font-mono text-xs">
                              {v.verdict ?? "—"}
                            </td>
                            <td className="pr-3 py-1">{v.reasoning ?? "—"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {/* Raw response preview (500-char cap) */}
                {d.raw_response_preview && (
                  <div>
                    <div className="text-sm text-gray-500">{td("rawPreview")}</div>
                    <pre className="bg-black/20 p-2 rounded text-xs overflow-x-auto mt-1 font-mono">
                      {d.raw_response_preview}
                    </pre>
                  </div>
                )}
              </div>
            ))}
          </div>
        </details>
      )}
    </div>
  );
}