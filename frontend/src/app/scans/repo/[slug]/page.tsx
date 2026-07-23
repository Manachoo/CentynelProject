"use client";

/**
 * Repository detail page — shows the latest scan's full report at the top
 * (rendered via the shared `ReportBody` component) and a `ScanTimeline` of
 * all scans for that repository below. Download buttons (JSON, MD, PDF)
 * appear on the latest scan header and on each timeline entry.
 *
 * The `slug` path segment is a base64url-encoded repo URL (RFC 4648, see
 * `repoUrlToSlug` in api.ts). An invalid slug or a repo with zero scans
 * renders an inline 404-style message with a back link to `/scans`.
 */

import { useEffect, useState, use } from "react";
import Link from "next/link";
import {
  listScansByRepo,
  slugToRepoUrl,
  type ScanResponse,
} from "@/lib/api";
import { ReportBody } from "@/components/ReportBody";
import { ScanTimeline, type TimelineScan } from "@/components/ScanTimeline";
import { DownloadButtons } from "@/components/DownloadButtons";

/**
 * Convert raw `ScanResponse[]` into the `TimelineScan[]` shape expected by
 * `ScanTimeline`. Extracts severity counts from `summary.by_severity` with
 * safe fallbacks to zero. `modelUsed` is null because `ScanResponse` does
 * not carry model metadata — it lives on the config profile, not the scan.
 */
function toTimelineScans(scans: ScanResponse[]): TimelineScan[] {
  return scans.map((scan) => ({
    id: scan.id,
    status: scan.status,
    created_at: scan.created_at,
    severityCounts: {
      critical: scan.summary?.by_severity?.critical ?? 0,
      warning: scan.summary?.by_severity?.warning ?? 0,
      suggestion: scan.summary?.by_severity?.suggestion ?? 0,
    },
    modelUsed: null,
  }));
}

export default function RepoDetailPage({
  params,
}: {
  params: Promise<{ slug: string }>;
}) {
  const resolvedParams = use(params);
  const slug = resolvedParams.slug;

  const [scans, setScans] = useState<ScanResponse[] | null>(null);
  const [repoUrl, setRepoUrl] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    async function fetchData() {
      if (!slug || !slug.trim()) {
        console.warn("Repo detail page received empty or whitespace-only slug:", slug);
        setError("Invalid repository identifier. Return to the scans page and select a repository.");
        setLoading(false);
        return;
      }

      let decoded: string;
      try {
        decoded = slugToRepoUrl(slug);
      } catch {
        console.warn("Failed to decode slug:", slug);
        setError("Invalid repository identifier. Return to the scans page and select a repository.");
        setLoading(false);
        return;
      }
      setRepoUrl(decoded);

      try {
        const data = await listScansByRepo(decoded);
        setScans(data);
      } catch (err) {
        console.error(err);
        setError("Failed to load scans for this repository.");
      } finally {
        setLoading(false);
      }
    }
    fetchData();
  }, [slug]);

  if (loading) {
    return (
      <div className="text-center py-12 text-gray-500">
        Loading repository...
      </div>
    );
  }

  if (error || !scans) {
    return (
      <div className="max-w-5xl mx-auto space-y-4">
        <Link
          href="/scans"
          className="text-primary hover:underline text-sm"
        >
          &larr; Back to scans
        </Link>
        <div className="text-center py-12 text-destructive">
          {error || "Repository not found."}
        </div>
      </div>
    );
  }

  // No scans for this repo → 404-style inline message.
  if (scans.length === 0) {
    return (
      <div className="max-w-5xl mx-auto space-y-4">
        <Link
          href="/scans"
          className="text-primary hover:underline text-sm"
        >
          &larr; Back to scans
        </Link>
        <div className="text-center py-12 text-gray-500">
          No scans found for this repository.
        </div>
      </div>
    );
  }

  // Sort newest first (defensive — backend already returns DESC, but local
  // ordering protects against scan-by-id fetches that aren't sorted).
  const sortedScans = [...scans].sort(
    (a, b) =>
      new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
  );

  const latestScan = sortedScans[0];
  const findings = latestScan.findings?.findings || [];

  return (
    <div className="max-w-5xl mx-auto space-y-8">
      {/* Header */}
      <div className="flex flex-wrap justify-between items-start gap-4">
        <div>
          <h1 className="text-2xl font-bold mb-1">Repository History</h1>
          <p className="text-gray-400 font-mono text-sm">{repoUrl}</p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          {latestScan.status === "completed" && (
            <DownloadButtons scanId={latestScan.id} />
          )}
          <Link
            href="/scans"
            className="bg-primary/20 text-primary px-4 py-2 rounded text-sm font-medium hover:bg-primary/30 transition-colors"
          >
            &larr; Back
          </Link>
        </div>
      </div>

      {/* Latest scan report (shared component) */}
      <div className="space-y-4">
        <div className="flex items-center gap-3">
          <h2 className="text-xl font-bold">Latest Scan</h2>
          <span className="text-gray-400 text-sm">
            {new Date(latestScan.created_at).toLocaleString()}
          </span>
        </div>
        <ReportBody
          findings={findings}
          summary={latestScan.summary}
          repoUrl={repoUrl}
        />
      </div>

      {/* Scan timeline (all scans, newest first) */}
      <div className="space-y-4">
        <h2 className="text-xl font-bold border-b border-border pb-2">
          Scan History ({scans.length})
        </h2>
        <ScanTimeline scans={toTimelineScans(sortedScans)} />
      </div>
    </div>
  );
}