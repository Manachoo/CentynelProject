"use client";

import { useEffect, useRef, useState, useCallback } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { listScans, type ScanResponse } from "@/lib/api";

const POLL_INTERVAL_MS = 5000;

function StatusBadge({ status }: { status: ScanResponse["status"] }) {
  const styles: Record<ScanResponse["status"], string> = {
    completed: "bg-primary/10 text-primary border-primary/20",
    failed: "bg-destructive/10 text-destructive border-destructive/20",
    running: "bg-blue-500/10 text-blue-400 border-blue-500/20 animate-pulse",
    pending: "bg-amber-500/10 text-amber-400 border-amber-500/20",
  };
  return (
    <span className={`inline-flex items-center px-2 py-1 rounded text-xs font-medium border ${styles[status]}`}>
      {status.toUpperCase()}
    </span>
  );
}

function SeverityMiniBar({ scan }: { scan: ScanResponse }) {
  const sev = scan.summary?.by_severity;
  if (!sev) return <span className="text-gray-500">-</span>;

  const critical = sev.critical || 0;
  const warning = sev.warning || 0;
  const suggestion = sev.suggestion || 0;
  const total = critical + warning + suggestion;
  if (total === 0) return <span className="text-gray-500">0</span>;

  return (
    <div className="flex items-center gap-2">
      <div className="flex h-2 w-24 overflow-hidden rounded-full bg-border">
        {critical > 0 && (
          <div className="bg-destructive" style={{ width: `${(critical / total) * 100}%` }} />
        )}
        {warning > 0 && (
          <div className="bg-amber-500" style={{ width: `${(warning / total) * 100}%` }} />
        )}
        {suggestion > 0 && (
          <div className="bg-blue-500" style={{ width: `${(suggestion / total) * 100}%` }} />
        )}
      </div>
      <span className="font-bold text-sm">{total}</span>
      {critical > 0 && <span className="text-xs text-destructive">{critical}C</span>}
    </div>
  );
}

export default function ScansList() {
  const router = useRouter();
  const [scans, setScans] = useState<ScanResponse[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchScans = useCallback(async () => {
    try {
      const data = await listScans();
      setScans(data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  }, []);

  // Keep a ref of the latest scans so the interval can check the active
  // condition without depending on `scans` in the effect deps (which would
  // re-run the effect on every poll and trigger cascading renders).
  const scansRef = useRef(scans);
  useEffect(() => { scansRef.current = scans; }, [scans]);

  useEffect(() => {
    // Initial client-side data fetch — valid useEffect use for polling pages
    // that have no event handler to drive the first load.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    fetchScans();

    // Conditional polling: only refetch while there are pending or running scans.
    const interval = setInterval(() => {
      const hasActive = scansRef.current.some(
        (s) => s.status === "pending" || s.status === "running",
      );
      if (hasActive) fetchScans();
    }, POLL_INTERVAL_MS);
    return () => clearInterval(interval);
  }, [fetchScans]);

  const hasActiveScans = scans.some((s) => s.status === "pending" || s.status === "running");

  return (
    <div className="max-w-5xl mx-auto">
      <div className="flex justify-between items-center mb-8">
        <h1 className="text-3xl font-bold">Audit History</h1>
        <Link href="/" className="bg-primary text-primary-foreground px-4 py-2 rounded font-medium hover:bg-primary/90">
          New Scan
        </Link>
      </div>

      {hasActiveScans && (
        <p className="text-xs text-gray-500 mb-4 animate-pulse">Auto-refreshing every {POLL_INTERVAL_MS / 1000}s while scans are in progress…</p>
      )}

      {loading ? (
        <div className="text-center text-gray-500 py-12">Loading scans...</div>
      ) : (
        <div className="bg-card border border-border rounded-xl overflow-hidden shadow-2xl">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-border bg-black/20 text-gray-400 text-sm">
                <th className="px-6 py-4 font-medium">Repository</th>
                <th className="px-6 py-4 font-medium">Status</th>
                <th className="px-6 py-4 font-medium">Findings</th>
                <th className="px-6 py-4 font-medium">Date</th>
              </tr>
            </thead>
            <tbody>
              {scans.length === 0 && (
                <tr>
                  <td colSpan={4} className="px-6 py-8 text-center text-gray-500">
                    No scans found. Start your first audit.
                  </td>
                </tr>
              )}
              {scans.map((scan) => (
                <tr
                  key={scan.id}
                  onClick={() => router.push(`/scans/${scan.id}`)}
                  className="border-b border-border hover:bg-white/5 transition-colors cursor-pointer"
                >
                  <td className="px-6 py-4 font-mono text-sm">{scan.repo_url.replace("https://github.com/", "")}</td>
                  <td className="px-6 py-4">
                    <StatusBadge status={scan.status} />
                  </td>
                  <td className="px-6 py-4">
                    {scan.status === "completed" ? (
                      <SeverityMiniBar scan={scan} />
                    ) : (
                      <span className="text-gray-500">-</span>
                    )}
                  </td>
                  <td className="px-6 py-4 text-sm text-gray-400">
                    {new Date(scan.created_at).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}