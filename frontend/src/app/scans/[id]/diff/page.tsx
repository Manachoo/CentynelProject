"use client";

import { useEffect, useState, use, Suspense } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  getScan,
  getScanDiff,
  type ScanDetailResponse,
  type ScanDiff,
  type AuditFinding,
} from "@/lib/api";
import { FindingCard } from "@/components/FindingCard";

function DiffView({ params }: { params: Promise<{ id: string }> }) {
  const resolvedParams = use(params);
  const searchParams = useSearchParams();
  const compareId = searchParams.get("compare") || "";

  const [baseScan, setBaseScan] = useState<ScanDetailResponse | null>(null);
  const [compareScan, setCompareScan] = useState<ScanDetailResponse | null>(
    null,
  );
  const [diff, setDiff] = useState<ScanDiff | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    async function load() {
      if (!compareId) {
        setError("Missing ?compare= scan id in the URL.");
        setLoading(false);
        return;
      }
      try {
        const [base, compare, diffData] = await Promise.all([
          getScan(resolvedParams.id),
          getScan(compareId),
          getScanDiff(resolvedParams.id, compareId),
        ]);
        setBaseScan(base);
        setCompareScan(compare);
        setDiff(diffData);
      } catch (err) {
        setError(
          err instanceof Error ? err.message : "Failed to load scan diff",
        );
      } finally {
        setLoading(false);
      }
    }
    load();
  }, [resolvedParams.id, compareId]);

  const repoMismatch =
    !!baseScan && !!compareScan && baseScan.repo_url !== compareScan.repo_url;
  const hasData = !!diff && (diff.new.length + diff.resolved.length + diff.persisted.length > 0);

  if (loading) {
    return <div className="text-center text-gray-500 py-12">Loading diff…</div>;
  }

  return (
    <div className="max-w-5xl mx-auto space-y-8">
      {/* Header */}
      <div className="flex flex-wrap justify-between items-start gap-4">
        <div>
          <h1 className="text-3xl font-bold mb-2">Scan Diff</h1>
          {baseScan && (
            <p className="text-gray-400 font-mono text-sm">
              {baseScan.repo_url}
            </p>
          )}
          {compareScan && (
            <p className="text-xs text-gray-500 mt-1">
              Comparing scan {resolvedParams.id.slice(0, 8)} (newer) vs{" "}
              {compareId.slice(0, 8)} (baseline)
            </p>
          )}
        </div>
        <Link
          href={`/scans/${resolvedParams.id}`}
          className="bg-card border border-border hover:bg-white/5 px-4 py-2 rounded text-sm font-medium transition-colors"
        >
          &larr; Back to scan
        </Link>
      </div>

      {error && (
        <div className="p-4 bg-destructive/10 border border-destructive text-destructive rounded-lg text-sm">
          {error}
        </div>
      )}

      {repoMismatch && !error && (
        <div className="p-4 bg-amber-500/10 border border-amber-500/30 text-amber-400 rounded-lg text-sm">
          ⚠️ The two scans target different repositories. The diff is
          fingerprint-based and may not be meaningful across repos.
        </div>
      )}

      {diff && !error && (
        <>
          {/* Summary stats */}
          <div className="grid grid-cols-3 gap-4">
            <StatCard
              label="New"
              icon="🆕"
              value={diff.new.length}
              accent="text-destructive"
            />
            <StatCard
              label="Resolved"
              icon="✅"
              value={diff.resolved.length}
              accent="text-primary"
            />
            <StatCard
              label="Persisted"
              icon="🔁"
              value={diff.persisted.length}
              accent="text-gray-300"
            />
          </div>

          {!hasData ? (
            <div className="bg-card border border-border rounded-xl p-12 text-center text-gray-500">
              No fingerprint data available for comparison. Both scans may
              predate fingerprint storage, or the scans share no findings.
            </div>
          ) : (
            <div className="space-y-4">
              <DiffSection
                title="New findings"
                icon="🆕"
                findings={diff.new}
                accent="text-destructive"
                empty="No new findings — nothing introduced since the baseline."
              />
              <DiffSection
                title="Resolved findings"
                icon="✅"
                findings={diff.resolved}
                accent="text-primary"
                empty="No resolved findings — nothing disappeared since the baseline."
              />
              <DiffSection
                title="Persisted findings"
                icon="🔁"
                findings={diff.persisted}
                accent="text-gray-300"
                empty="No persisted findings — no findings share fingerprints across both scans."
              />
            </div>
          )}
        </>
      )}
    </div>
  );
}

export default function ScanDiffPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  return (
    <Suspense
      fallback={<div className="text-center text-gray-500 py-12">Loading diff…</div>}
    >
      <DiffView params={params} />
    </Suspense>
  );
}

function StatCard({
  label,
  icon,
  value,
  accent,
}: {
  label: string;
  icon: string;
  value: number;
  accent: string;
}) {
  return (
    <div className="bg-card border border-border p-4 rounded-xl text-center">
      <div className="text-2xl mb-1">{icon}</div>
      <div className={`text-3xl font-bold ${accent}`}>{value}</div>
      <div className="text-sm text-gray-400 mt-1">{label}</div>
    </div>
  );
}

function DiffSection({
  title,
  icon,
  findings,
  accent,
  empty,
}: {
  title: string;
  icon: string;
  findings: AuditFinding[];
  accent: string;
  empty: string;
}) {
  return (
    <details open className="border border-border rounded-xl overflow-hidden">
      <summary className="bg-black/20 px-6 py-3 cursor-pointer hover:bg-black/30 transition-colors flex items-center gap-3">
        <span className="text-lg">{icon}</span>
        <span className={`font-bold ${accent}`}>{title}</span>
        <span className="bg-card border border-border px-2 py-0.5 rounded text-xs font-medium">
          {findings.length}
        </span>
      </summary>
      <div className="p-4 space-y-4">
        {findings.length === 0 ? (
          <p className="text-gray-500 py-4 text-sm">{empty}</p>
        ) : (
          findings.map((f, i) => <FindingCard key={i} f={f} index={i} />)
        )}
      </div>
    </details>
  );
}
