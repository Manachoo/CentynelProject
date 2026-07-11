/**
 * Reusable download action row — renders JSON / Markdown / PDF download
 * anchors for a single scan. Used by ReportBody (scan detail header) and
 * ScanTimeline (per-row entry) so both surfaces share one set of links.
 *
 * `downloadScanUrl` already supports `format=pdf` (the backend branch landed
 * in PR #1); only completed scans produce a downloadable file, so callers
 * gate the component on scan status.
 */

import { downloadScanUrl } from "@/lib/api";

export function DownloadButtons({
  scanId,
  className = "",
}: {
  scanId: string;
  className?: string;
}) {
  const baseClass =
    "bg-card border border-border hover:bg-white/5 px-4 py-2 rounded text-sm font-medium transition-colors";
  return (
    <div className={`flex flex-wrap gap-3 ${className}`}>
      <a
        href={downloadScanUrl(scanId, "json")}
        target="_blank"
        rel="noreferrer"
        className={baseClass}
      >
        Download JSON
      </a>
      <a
        href={downloadScanUrl(scanId, "markdown")}
        target="_blank"
        rel="noreferrer"
        className={baseClass}
      >
        Download MD
      </a>
      <a
        href={downloadScanUrl(scanId, "pdf")}
        target="_blank"
        rel="noreferrer"
        className={baseClass}
      >
        Download PDF
      </a>
    </div>
  );
}