"use client";

import { useEffect, useState, use, useMemo } from "react";
import Link from "next/link";
import {
  getScan,
  downloadScanUrl,
  type ScanDetailResponse,
  type AuditFinding,
  type Severity,
  type BlastRadius,
  type Origin,
} from "@/lib/api";

// ── Style maps ──────────────────────────────────────────────────────────

const SEVERITY_STYLES: Record<Severity, string> = {
  Critical: "bg-destructive/10 text-destructive border-destructive/20",
  Warning: "bg-amber-500/10 text-amber-400 border-amber-500/20",
  Suggestion: "bg-blue-500/10 text-blue-400 border-blue-500/20",
};

const BLAST_STYLES: Record<NonNullable<BlastRadius>, string> = {
  Systemic: "bg-destructive/10 text-destructive border-destructive/20",
  Modular: "bg-amber-500/10 text-amber-400 border-amber-500/20",
  Isolated: "bg-blue-500/10 text-blue-400 border-blue-500/20",
};

const ORIGIN_STYLES: Record<NonNullable<Origin>, string> = {
  semgrep: "bg-purple-500/10 text-purple-400 border-purple-500/20",
  gitleaks: "bg-amber-500/10 text-amber-400 border-amber-500/20",
  trivy: "bg-cyan-500/10 text-cyan-400 border-cyan-500/20",
};

// Sort ranks — higher = more severe, rendered first.
const SEVERITY_RANK: Record<Severity, number> = {
  Critical: 3,
  Warning: 2,
  Suggestion: 1,
};

const BLAST_RANK: Record<string, number> = {
  Systemic: 3,
  Modular: 2,
  Isolated: 1,
};

// ── Helpers ─────────────────────────────────────────────────────────────

function lineRange(f: AuditFinding): string {
  return f.start_line === f.end_line
    ? `L${f.start_line}`
    : `L${f.start_line}-L${f.end_line}`;
}

function sortFindings(list: AuditFinding[]): AuditFinding[] {
  return [...list].sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return (BLAST_RANK[b.blast_radius || ""] || 0) - (BLAST_RANK[a.blast_radius || ""] || 0);
  });
}

function groupByCategory(list: AuditFinding[]): Map<string, AuditFinding[]> {
  const sorted = sortFindings(list);
  const groups = new Map<string, AuditFinding[]>();
  for (const f of sorted) {
    const arr = groups.get(f.category) || [];
    arr.push(f);
    groups.set(f.category, arr);
  }
  return groups;
}

function FindingCard({ f, index }: { f: AuditFinding; index: number }) {
  return (
    <div className="bg-card border border-border rounded-xl p-6 shadow-lg">
      <div className="flex flex-wrap justify-between items-start gap-3 mb-4">
        <h4 className="text-base font-bold text-red-400">
          <span className="text-gray-600 mr-2">#{index + 1}</span>
          {f.issue_title}
        </h4>
        <div className="flex flex-wrap gap-2">
          <span className={`border px-2 py-1 rounded text-xs font-bold uppercase ${SEVERITY_STYLES[f.severity] || ""}`}>
            {f.severity}
          </span>
          {f.blast_radius && (
            <span className={`border px-2 py-1 rounded text-xs font-bold uppercase ${BLAST_STYLES[f.blast_radius]}`}>
              {f.blast_radius}
            </span>
          )}
          {f.origin && (
            <span className={`border px-2 py-1 rounded text-xs font-bold uppercase ${ORIGIN_STYLES[f.origin]}`}>
              {f.origin}
            </span>
          )}
        </div>
      </div>

      <p className="text-gray-300 mb-4 leading-relaxed">{f.evidence}</p>

      <div className="bg-black/50 p-4 rounded-lg font-mono text-sm border border-border overflow-x-auto">
        <div className="text-gray-500 mb-2 border-b border-border/50 pb-2">
          Target: {f.file_path} ({lineRange(f)})
        </div>
        <pre className="text-green-300 mt-2 whitespace-pre-wrap">
          <code>{f.suggested_fix}</code>
        </pre>
      </div>

      {f.data_flow_trace && (
        <div className="mt-4">
          <h5 className="text-sm font-bold text-primary mb-1">Data Flow Trace</h5>
          <p className="text-sm text-gray-400 font-mono bg-black/30 p-3 rounded border border-border/50 whitespace-pre-wrap">
            {f.data_flow_trace}
          </p>
        </div>
      )}

      <div className="mt-4">
        <h5 className="text-sm font-bold text-amber-400 mb-1">Proof of Concept</h5>
        <p className="text-sm text-gray-400">{f.proof_of_concept}</p>
      </div>
    </div>
  );
}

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