"use client";

import { useEffect, useState, use } from "react";
import Link from "next/link";

export default function ReportView({ params }: { params: Promise<{ id: string }> }) {
  const resolvedParams = use(params);
  const [scan, setScan] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function fetchScan() {
      try {
        const res = await fetch(`http://localhost:8000/scans/${resolvedParams.id}`);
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
            href={`http://localhost:8000/scans/${scan.id}/download?format=json`}
            target="_blank"
            rel="noreferrer"
            className="bg-card border border-border hover:bg-white/5 px-4 py-2 rounded text-sm font-medium transition-colors"
          >
            Download JSON
          </a>
          <Link href="/scans" className="bg-primary/20 text-primary px-4 py-2 rounded text-sm font-medium hover:bg-primary/30 transition-colors">
            &larr; Back
          </Link>
        </div>
      </div>

      <div className="grid grid-cols-3 gap-6">
        <div className="bg-card border border-border p-6 rounded-xl">
          <div className="text-sm text-gray-400 mb-1">Total Findings</div>
          <div className="text-4xl font-bold">{scan.summary?.total || 0}</div>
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
          findings.map((f: any, i: number) => (
            <div key={i} className="bg-card border border-border rounded-xl p-6 shadow-lg">
              <div className="flex justify-between items-start mb-4">
                <h3 className="text-lg font-bold text-red-400">{f.title}</h3>
                <span className="bg-destructive/10 text-destructive border border-destructive/20 px-2 py-1 rounded text-xs font-bold uppercase">
                  {f.severity}
                </span>
              </div>
              <p className="text-gray-300 mb-6 leading-relaxed">{f.description}</p>
              
              <div className="bg-black/50 p-4 rounded-lg font-mono text-sm border border-border overflow-x-auto">
                <div className="text-gray-500 mb-2 border-b border-border/50 pb-2">
                  Target: {f.target_file} {f.target_line && `(Line ${f.target_line})`}
                </div>
                {f.affected_code && (
                  <pre className="text-gray-300 mt-2">
                    <code>{f.affected_code}</code>
                  </pre>
                )}
              </div>

              {f.remediation && (
                <div className="mt-6">
                  <h4 className="text-sm font-bold text-primary mb-2">Remediation</h4>
                  <p className="text-sm text-gray-400">{f.remediation}</p>
                </div>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
