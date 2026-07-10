"use client";

import { useEffect, useState, use, useMemo } from "react";
import Link from "next/link";
import {
  getScan,
  downloadScanUrl,
  type ScanDetailResponse,
} from "@/lib/api";
import {
  FindingCard,
  groupByCategory,
} from "@/components/FindingCard";

function SummaryCard({ label, value, accent }: { label: string; value: number | string; accent?: string }) {
  return (
    <div className="bg-card border border-border p-4 rounded-xl text-center">
      <div className="text-sm text-gray-400 mb-1">{label}</div>
      <div className={`text-3xl font-bold ${accent || ""}`}>{value}</div>
    </div>
  );
}

export default function ReportView({ params }: { params: Promise<{ id: string }> }) {
  const resolvedParams = use(params);
  const [scan, setScan] = useState<ScanDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function fetchScan() {
      try {
        const data = await getScan(resolvedParams.id);
        setScan(data);
      } catch (err) {
        console.error(err);
      } finally {
        setLoading(false);
      }
    }
    fetchScan();
  }, [resolvedParams.id]);

  const findings = useMemo(() => scan?.findings?.findings || [], [scan]);
  const grouped = useMemo(() => groupByCategory(findings), [findings]);
  const sastSources = useMemo(() => {
    const origins = new Set<string>();
    findings.forEach((f) => { if (f.origin) origins.add(f.origin); });
    return Array.from(origins);
  }, [findings]);

  if (loading) return <div className="text-center py-12">Loading report...</div>;
  if (!scan) return <div className="text-center py-12 text-destructive">Report not found</div>;

  const sev = scan.summary?.by_severity;
  const criticalCount = sev?.critical || findings.filter((f) => f.severity === "Critical").length;
  const warningCount = sev?.warning || findings.filter((f) => f.severity === "Warning").length;
  const suggestionCount = sev?.suggestion || findings.filter((f) => f.severity === "Suggestion").length;
  const total = scan.summary?.total || findings.length;

  return (
    <div className="max-w-5xl mx-auto space-y-8">
      {/* Header */}
      <div className="flex flex-wrap justify-between items-start gap-4">
        <div>
          <h1 className="text-3xl font-bold mb-2">Audit Report</h1>
          <p className="text-gray-400 font-mono text-sm">{scan.repo_url}</p>
        </div>
        <div className="flex flex-wrap gap-3">
          <a
            href={downloadScanUrl(scan.id, "json")}
            target="_blank"
            rel="noreferrer"
            className="bg-card border border-border hover:bg-white/5 px-4 py-2 rounded text-sm font-medium transition-colors"
          >
            Download JSON
          </a>
          <a
            href={downloadScanUrl(scan.id, "markdown")}
            target="_blank"
            rel="noreferrer"
            className="bg-card border border-border hover:bg-white/5 px-4 py-2 rounded text-sm font-medium transition-colors"
          >
            Download MD
          </a>
          <Link href="/scans" className="bg-primary/20 text-primary px-4 py-2 rounded text-sm font-medium hover:bg-primary/30 transition-colors">
            &larr; Back
          </Link>
        </div>
      </div>

      {/* Summary cards */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-4">
        <SummaryCard label="Total Findings" value={total} />
        <SummaryCard label="Critical" value={criticalCount} accent={criticalCount > 0 ? "text-destructive" : ""} />
        <SummaryCard label="Warning" value={warningCount} accent={warningCount > 0 ? "text-amber-400" : ""} />
        <SummaryCard label="Suggestion" value={suggestionCount} accent={suggestionCount > 0 ? "text-blue-400" : ""} />
        <SummaryCard
          label="SAST Sources"
          value={sastSources.length > 0 ? sastSources.join(", ") : "—"}
        />
      </div>

      {/* Findings grouped by category */}
      <div className="space-y-4">
        <h2 className="text-xl font-bold border-b border-border pb-2">
          Findings Detail ({findings.length})
        </h2>
        {findings.length === 0 ? (
          <p className="text-gray-500 py-8">No vulnerabilities detected. 🎉</p>
        ) : (
          Array.from(grouped.entries()).map(([category, items]) => (
            <details key={category} open className="border border-border rounded-xl overflow-hidden">
              <summary className="bg-black/20 px-6 py-3 cursor-pointer hover:bg-black/30 transition-colors flex items-center gap-3">
                <span className="bg-primary/10 text-primary border border-primary/20 px-2 py-0.5 rounded text-xs font-medium">
                  {category}
                </span>
                <span className="font-bold">{items.length}</span>
                <span className="text-sm text-gray-500">finding{items.length !== 1 ? "s" : ""}</span>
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