"use client";

/**
 * Shared status badge — renders a colour-coded pill for a scan's lifecycle
 * state. Extracted from `frontend/src/app/scans/page.tsx` so the scan list,
 * the repo detail timeline, and any future surface use the same presentation.
 */

import { useTranslations } from "next-intl";
import type { ScanStatus } from "@/lib/api";

const STATUS_STYLES: Record<ScanStatus, string> = {
  completed: "bg-primary/10 text-primary border-primary/20",
  failed: "bg-destructive/10 text-destructive border-destructive/20",
  running: "bg-blue-500/10 text-blue-400 border-blue-500/20 animate-pulse",
  pending: "bg-amber-500/10 text-amber-400 border-amber-500/20",
};

export function StatusBadge({ status }: { status: ScanStatus }) {
  const t = useTranslations("StatusBadge");
  return (
    <span
      className={`inline-flex items-center px-2 py-1 rounded text-xs font-medium border ${STATUS_STYLES[status]}`}
    >
      {t(`label.${status}`)}
    </span>
  );
}