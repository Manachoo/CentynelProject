"use client";

/**
 * Repo summary card — a responsive grid item showing aggregated scan data for
 * a single repository. Renders repo name, last scan date, total findings
 * with a severity bar, a scan-count badge, model tags, and a status badge.
 * The card is clickable; the `onClick` prop lets the containing page navigate
 * to the repo detail route (`/scans/repo/[slug]`) with the right slug.
 */

import { SeverityBar, type SeverityCounts } from "@/components/SeverityBar";
import { StatusBadge } from "@/components/StatusBadge";
import { useTranslations } from "next-intl";
import type { ScanStatus } from "@/lib/api";

export interface RepoCardProps {
  repoUrl: string;
  name: string;
  lastScanDate: string;
  totalFindings: number;
  severityCounts: SeverityCounts;
  scanCount: number;
  modelsUsed: string[];
  status: ScanStatus;
  onClick: () => void;
}

export function RepoCard({
  name,
  lastScanDate,
  totalFindings,
  severityCounts,
  scanCount,
  modelsUsed,
  status,
  onClick,
}: RepoCardProps) {
  const t = useTranslations("RepoCard");
  return (
    <button
      type="button"
      onClick={onClick}
      className="bg-card border border-border rounded-xl p-5 shadow-lg text-left hover:bg-white/5 transition-colors cursor-pointer w-full"
    >
      <div className="flex justify-between items-start gap-3 mb-3">
        <h3 className="font-mono font-bold text-sm truncate">{name}</h3>
        <StatusBadge status={status} />
      </div>

      <p className="text-xs text-gray-500 mb-4">
        {new Date(lastScanDate).toLocaleString()}
      </p>

      <div className="mb-4">
        <SeverityBar counts={severityCounts} total={totalFindings} />
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <span className="inline-flex items-center bg-black/30 border border-border px-2 py-1 rounded text-xs font-medium">
          {t("scans", { count: scanCount })}
        </span>
        {modelsUsed.map((model) => (
          <span
            key={model}
            className="inline-flex items-center bg-primary/10 text-primary border border-primary/20 px-2 py-1 rounded text-xs font-medium"
          >
            {model}
          </span>
        ))}
      </div>
    </button>
  );
}