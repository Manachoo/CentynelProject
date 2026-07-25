"use client";

/**
 * Scan history landing page — renders a grids of repository summary cards, one
 * per distinct repo, instead of a flat scan-by-scan table. Polls `GET
 * /scans/repos` every 5 seconds while any repo has a pending or running scan.
 */

import { useEffect, useRef, useState, useCallback } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { listRepos, repoUrlToSlug, type RepoSummary } from "@/lib/api";
import { RepoCard } from "@/components/RepoCard";
import { EmptyHistory } from "@/components/EmptyHistory";

const POLL_INTERVAL_MS = 5000;

export default function ScansList() {
  const router = useRouter();
  const t = useTranslations("ScansList");
  const [repos, setRepos] = useState<RepoSummary[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchRepos = useCallback(async () => {
    try {
      const data = await listRepos();
      setRepos(data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  }, []);

  // Keep a ref of the latest repos so the interval can check the
  // active-scan predicate without depending on `repos` in the effect deps
  // (which would re-run the effect on every poll tick → cascade).
  const reposRef = useRef(repos);
  useEffect(() => {
    reposRef.current = repos;
  }, [repos]);

  useEffect(() => {
    // Initial client-side fetch — valid for polling pages with no event
    // handler to trigger the first load.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    fetchRepos();

    const interval = setInterval(() => {
      const hasActive = reposRef.current.some(
        (r) => r.latest_status === "pending" || r.latest_status === "running",
      );
      if (hasActive) fetchRepos();
    }, POLL_INTERVAL_MS);
    return () => clearInterval(interval);
  }, [fetchRepos]);

  const hasActiveScans = repos.some(
    (r) => r.latest_status === "pending" || r.latest_status === "running",
  );

  return (
    <div className="max-w-5xl mx-auto">
      <div className="flex justify-between items-center mb-8">
        <h1 className="text-3xl font-bold">{t("title")}</h1>
        <Link
          href="/"
          className="bg-primary text-primary-foreground px-4 py-2 rounded font-medium hover:bg-primary/90"
        >
          {t("newScan")}
        </Link>
      </div>

      {hasActiveScans && (
        <p className="text-xs text-gray-500 mb-4 animate-pulse">
          {t("autoRefresh", { seconds: POLL_INTERVAL_MS / 1000 })}
        </p>
      )}

      {loading ? (
        <div className="text-center text-gray-500 py-12">{t("loading")}</div>
      ) : repos.length === 0 ? (
        <EmptyHistory />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {repos.map((repo) => (
            <RepoCard
              key={repo.repo_url}
              repoUrl={repo.repo_url}
              name={repo.repo_url.replace("https://github.com/", "")}
              lastScanDate={repo.latest_created_at}
              totalFindings={repo.total_findings}
              severityCounts={repo.severity_counts}
              scanCount={repo.scan_count}
              modelsUsed={repo.models_used}
              status={repo.latest_status}
              onClick={() =>
                router.push(`/scans/repo/${repoUrlToSlug(repo.repo_url)}`)
              }
            />
          ))}
        </div>
      )}
    </div>
  );
}