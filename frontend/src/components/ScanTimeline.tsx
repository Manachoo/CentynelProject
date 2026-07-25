"use client";

/**
 * Scan timeline — a vertical list of scan entries for a single repository,
 * newest first. Each entry shows the date, a status badge, a severity bar,
 * the model used, and per-row download buttons (JSON, MD, PDF). Clicking an
 * entry navigates to that scan's detail page (`/scans/[id]`).
 *
 * Used by the repo detail page (`/scans/repo/[slug]`, PR #3).
 */

import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { SeverityBar, type SeverityCounts } from "@/components/SeverityBar";
import { StatusBadge } from "@/components/StatusBadge";
import { DownloadButtons } from "@/components/DownloadButtons";
import type { ScanStatus } from "@/lib/api";

export interface TimelineScan {
  id: string;
  status: ScanStatus;
  created_at: string;
  severityCounts: SeverityCounts;
  modelUsed: string | null;
}

export function ScanTimeline({ scans }: { scans: TimelineScan[] }) {
  const router = useRouter();
  const t = useTranslations("ScanTimeline");

  if (scans.length === 0) {
    return (
      <p className="text-gray-500 py-8">{t("empty")}</p>
    );
  }

  // Sort newest first (defensive — caller should already pass sorted data).
  const ordered = [...scans].sort(
    (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
  );

  const total = (s: TimelineScan) =>
    s.severityCounts.critical +
    s.severityCounts.warning +
    s.severityCounts.suggestion;

  return (
    <div className="space-y-3">
      {ordered.map((scan) => (
        <div
          key={scan.id}
          className="bg-card border border-border rounded-xl p-4 shadow-lg flex flex-wrap items-center gap-4 cursor-pointer hover:bg-white/5 transition-colors"
          onClick={() => router.push(`/scans/${scan.id}`)}
        >
          <div className="flex-1 min-w-[180px]">
            <div className="flex items-center gap-3 mb-1">
              <StatusBadge status={scan.status} />
              <span className="text-sm text-gray-400">
                {new Date(scan.created_at).toLocaleString()}
              </span>
            </div>
            <SeverityBar
              counts={scan.severityCounts}
              total={total(scan)}
            />
            {scan.modelUsed && (
              <span className="inline-flex items-center mt-2 bg-primary/10 text-primary border border-primary/20 px-2 py-0.5 rounded text-xs font-medium">
                {scan.modelUsed}
              </span>
            )}
          </div>

          {scan.status === "completed" && (
            <div onClick={(e) => e.stopPropagation()}>
              <DownloadButtons scanId={scan.id} />
            </div>
          )}
        </div>
      ))}
    </div>
  );
}