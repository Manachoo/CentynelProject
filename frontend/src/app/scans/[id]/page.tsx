"use client";

import { useEffect, useState, use } from "react";
import Link from "next/link";

// ── Types (match ia_forense/models/schema.py — AuditFinding) ────────────────
// The real domain schema. These field names are the source of truth; the old
// frontend used non-existent names (title, description, target_file, …).
type Severity = "Critical" | "Warning" | "Suggestion";
type BlastRadius = "Isolated" | "Modular" | "Systemic" | null;
type Origin = "semgrep" | "gitleaks" | "trivy" | null;

interface AuditFinding {
  issue_title: string;
  category: string;
  severity: Severity;
  blast_radius: BlastRadius;
  origin: Origin;
  file_path: string;
  start_line: number;
  end_line: number;
  evidence: string;
  suggested_fix: string;
  proof_of_concept: string;
  data_flow_trace?: string | null;
}

interface ScanSummary {
  total?: number;
  by_severity?: { critical?: number; warning?: number; suggestion?: number };
  by_origin?: Record<string, number>;
}

interface ScanDetail {
  id: string;
  repo_url: string;
  status: "pending" | "running" | "completed" | "failed";
  summary?: ScanSummary | null;
  findings?: { findings: AuditFinding[] } | null;
}

const API_URL =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

const SEVERITY_STYLES: Record<Severity, string> = {
  Critical: "bg-destructive/10 text-destructive border-destructive/20",
  Warning: "bg-amber-500/10 text-amber-400 border-amber-500/20",
  Suggestion: "bg-blue-500/10 text-blue-400 border-blue-500/20",
};

const BLAST_RADIUS_STYLES: Record<NonNullable<BlastRadius>, string> = {
  Systemic: "bg-destructive/10 text-destructive border-destructive/20",
  Modular: "bg-amber-500/10 text-amber-400 border-amber-500/20",
  Isolated: "bg-blue-500/10 text-blue-400 border-blue-500/20",
};

const ORIGIN_STYLES: Record<NonNullable<Origin>, string> = {
  semgrep: "bg-purple-500/10 text-purple-400 border-purple-500/20",
  gitleaks: "bg-amber-500/10 text-amber-400 border-amber-500/20",
  trivy: "bg-cyan-500/10 text-cyan-400 border-cyan-500/20",
};

function lineRange(f: AuditFinding): string {
  return f.start_line === f.end_line
    ? `L${f.start_line}`
    : `L${f.start_line}-L${f.end_line}`;
}

export default function ReportView({ params }: { params: Promise<{ id: string }> }) {
  const resolvedParams = use(params);
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function fetchScan() {
      try {
        const res = await fetch(`${API_URL}/api/v1/scans/${resolvedParams.id}`);
        const data = await res.json();
        setScan(data);
      } catch (err) {
        console.error(err);
      } finally {
        setLoading(false);
      }
    }
    fetchScan();
  }, [resolvedParams.id]);

  if (loading) return <div className="text-center py-12">Loading report...</div>;
  if (!scan) return <div className="text-center py-12 text-destructive">Report not found</div>;

  const findings = scan.findings?.findings || [];

  return (
    <div className="max-w-5xl mx-auto space-y-8">
      <div className="flex justify-between items-start">
        <div>
          <h1 className="text-3xl font-bold mb-2">Audit Report</h1>
          <p className="text-gray-400 font-mono text-sm">{scan.repo_url}</p>
        </div>
        <div className="flex gap-4">
          <a
            href={`${API_URL}/api/v1/scans/${scan.id}/download?format=json`}
            target="_blank"
            rel="noreferrer"
            className="bg-card border border-border hover:bg-white/5 px-4 py-2 rounded text-sm font-medium transition-colors"
          >
            Download JSON
          </a>
          <a
            href={`${API_URL}/api/v1/scans/${scan.id}/download?format=markdown`}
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

      <div className="grid grid-cols-3 gap-6">
        <div className="bg-card border border-border p-6 rounded-xl">
          <div className="text-sm text-gray-400 mb-1">Total Findings</div>
          <div className="text-4xl font-bold">{scan.summary?.total || findings.length}</div>
        </div>
        <div className="bg-card border border-border p-6 rounded-xl">
          <div className="text-sm text-gray-400 mb-1">Critical Issues</div>
          <div className="text-4xl font-bold text-destructive">
            {scan.summary?.by_severity?.critical || 0}
          </div>
        </div>
        <div className="bg-card border border-border p-6 rounded-xl">
          <div className="text-sm text-gray-400 mb-1">Status</div>
          <div className="text-2xl font-bold text-primary uppercase">{scan.status}</div>
        </div>
      </div>

      <div className="space-y-6">
        <h2 className="text-xl font-bold border-b border-border pb-2">Findings Detail</h2>
        {findings.length === 0 ? (
          <p className="text-gray-500">No vulnerabilities detected.</p>
        ) : (
          findings.map((f, i) => (
            <div key={i} className="bg-card border border-border rounded-xl p-6 shadow-lg">
              <div className="flex flex-wrap justify-between items-start gap-3 mb-4">
                <h3 className="text-lg font-bold text-red-400">{f.issue_title}</h3>
                <div className="flex flex-wrap gap-2">
                  <span className={`border px-2 py-1 rounded text-xs font-bold uppercase ${SEVERITY_STYLES[f.severity] || ""}`}>
                    {f.severity}
                  </span>
                  <span className="bg-primary/10 text-primary border border-primary/20 px-2 py-1 rounded text-xs font-medium">
                    {f.category}
                  </span>
                  {f.blast_radius && (
                    <span className={`border px-2 py-1 rounded text-xs font-bold uppercase ${BLAST_RADIUS_STYLES[f.blast_radius]}`}>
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

              <p className="text-gray-300 mb-6 leading-relaxed">{f.evidence}</p>

              <div className="bg-black/50 p-4 rounded-lg font-mono text-sm border border-border overflow-x-auto">
                <div className="text-gray-500 mb-2 border-b border-border/50 pb-2">
                  Target: {f.file_path} ({lineRange(f)})
                </div>
                <pre className="text-gray-300 mt-2 whitespace-pre-wrap">
                  <code>{f.suggested_fix}</code>
                </pre>
              </div>

              {f.data_flow_trace && (
                <div className="mt-6">
                  <h4 className="text-sm font-bold text-primary mb-2">Data Flow Trace</h4>
                  <p className="text-sm text-gray-400 font-mono bg-black/30 p-3 rounded border border-border/50">
                    {f.data_flow_trace}
                  </p>
                </div>
              )}

              <div className="mt-6">
                <h4 className="text-sm font-bold text-amber-400 mb-2">Proof of Concept</h4>
                <p className="text-sm text-gray-400">{f.proof_of_concept}</p>
              </div>

              <div className="mt-6">
                <h4 className="text-sm font-bold text-primary mb-2">Suggested Fix</h4>
                <p className="text-sm text-gray-400">{f.suggested_fix}</p>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
