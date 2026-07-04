"use client";

import { useEffect, useState } from "react";
import Link from "next/link";

interface Scan {
  id: string;
  repo_url: string;
  status: "pending" | "running" | "completed" | "failed";
  created_at: string;
  summary: { total: number } | null;
}

export default function ScansList() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);

  async function fetchScans() {
    try {
      const res = await fetch("http://localhost:8000/scans/");
      const data = await res.json();
      setScans(data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    fetchScans();
    // Auto-refresh every 5 seconds
    const interval = setInterval(fetchScans, 5000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="max-w-5xl mx-auto">
      <div className="flex justify-between items-center mb-8">
        <h1 className="text-3xl font-bold">Audit History</h1>
        <Link href="/" className="bg-primary text-primary-foreground px-4 py-2 rounded font-medium hover:bg-primary/90">
          New Scan
        </Link>
      </div>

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
                <th className="px-6 py-4 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {scans.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-6 py-8 text-center text-gray-500">
                    No scans found. Start your first audit.
                  </td>
                </tr>
              )}
              {scans.map((scan) => (
                <tr key={scan.id} className="border-b border-border hover:bg-white/5 transition-colors">
                  <td className="px-6 py-4 font-mono text-sm">{scan.repo_url.replace("https://github.com/", "")}</td>
                  <td className="px-6 py-4">
                    <span className={`inline-flex items-center px-2 py-1 rounded text-xs font-medium border
                      ${scan.status === 'completed' ? 'bg-primary/10 text-primary border-primary/20' : 
                        scan.status === 'failed' ? 'bg-destructive/10 text-destructive border-destructive/20' : 
                        'bg-blue-500/10 text-blue-400 border-blue-500/20'}`}
                    >
                      {scan.status.toUpperCase()}
                    </span>
                  </td>
                  <td className="px-6 py-4">
                    {scan.summary ? (
                      <span className="font-bold">{scan.summary.total}</span>
                    ) : (
                      <span className="text-gray-500">-</span>
                    )}
                  </td>
                  <td className="px-6 py-4 text-sm text-gray-400">
                    {new Date(scan.created_at).toLocaleString()}
                  </td>
                  <td className="px-6 py-4 text-right">
                    {scan.status === 'completed' ? (
                      <Link href={`/scans/${scan.id}`} className="text-primary hover:underline text-sm font-medium">
                        View Report
                      </Link>
                    ) : (
                      <span className="text-gray-600 text-sm font-medium">In Progress...</span>
                    )}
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
