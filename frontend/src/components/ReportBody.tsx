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
import type { AuditFinding, ScanSummary } from "@/lib/api";
import { FindingCard, groupByCategory } from "@/components/FindingCard";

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
}: {
  findings: AuditFinding[];
  summary: ScanSummary | null;
  repoUrl: string;
}) {
  const t = useTranslations("ReportBody");
  const grouped = useMemo(() => groupByCategory(findings), [findings]);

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
    </div>
  );
}