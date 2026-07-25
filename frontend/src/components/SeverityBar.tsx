"use client";

/**
 * Shared severity bar — a horizontal stacked indicator showing the relative
 * proportion of critical (red), warning (amber), and suggestion (blue)
 * findings, plus an optional total label.
 *
 * Promoted from the inline `SeverityMiniBar` in `scans/page.tsx` so repo
 * cards, the scan timeline, and report bodies share one presentation.
 * Unlike `SeverityMiniBar` (which takes a full `ScanResponse`), this
 * component takes raw counts so callers can feed aggregated repo summaries,
 * individual scan summaries, or computed values without re-shaping.
 */

import { useTranslations } from "next-intl";

export interface SeverityCounts {
  critical: number;
  warning: number;
  suggestion: number;
}

export function SeverityBar({
  counts,
  total,
}: {
  counts: SeverityCounts;
  total?: number;
}) {
  const t = useTranslations("SeverityBar");
  const critical = counts.critical || 0;
  const warning = counts.warning || 0;
  const suggestion = counts.suggestion || 0;
  const computedTotal = critical + warning + suggestion;
  const label = total ?? computedTotal;

  if (computedTotal === 0) {
    return <span className="text-gray-500">{label}</span>;
  }

  return (
    <div className="flex items-center gap-2">
      <div className="flex h-2 w-24 overflow-hidden rounded-full bg-border">
        {critical > 0 && (
          <div
            className="bg-destructive"
            style={{ width: `${(critical / computedTotal) * 100}%` }}
          />
        )}
        {warning > 0 && (
          <div
            className="bg-amber-500"
            style={{ width: `${(warning / computedTotal) * 100}%` }}
          />
        )}
        {suggestion > 0 && (
          <div
            className="bg-blue-500"
            style={{ width: `${(suggestion / computedTotal) * 100}%` }}
          />
        )}
      </div>
      <span className="font-bold text-sm">{label}</span>
      {critical > 0 && (
        <span className="text-xs text-destructive">
          {critical}
          {t("criticalShort")}
        </span>
      )}
    </div>
  );
}