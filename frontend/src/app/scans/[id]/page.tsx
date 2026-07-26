"use client";

import { useEffect, useState, use, useMemo } from "react";
import Link from "next/link";
import { useTranslations } from "next-intl";
import { getScan, type ScanDetailResponse } from "@/lib/api";
import { ReportBody } from "@/components/ReportBody";
import { DownloadButtons } from "@/components/DownloadButtons";

export default function ReportView({ params }: { params: Promise<{ id: string }> }) {
  const resolvedParams = use(params);
  const t = useTranslations("ReportView");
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

  const findings = useMemo(
    () => scan?.findings?.findings || [],
    [scan],
  );

  if (loading) return <div className="text-center py-12">{t("loading")}</div>;
  if (!scan) return <div className="text-center py-12 text-destructive">{t("notFound")}</div>;

  return (
    <div className="max-w-5xl mx-auto space-y-8">
      {/* Header */}
      <div className="flex flex-wrap justify-between items-start gap-4">
        <div>
          <h1 className="text-3xl font-bold mb-2">{t("title")}</h1>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          {scan.status === "completed" && (
            <DownloadButtons scanId={scan.id} />
          )}
          <Link
            href="/scans"
            className="bg-primary/20 text-primary px-4 py-2 rounded text-sm font-medium hover:bg-primary/30 transition-colors"
          >
            {t("back")}
          </Link>
        </div>
      </div>

      <ReportBody
        findings={findings}
        summary={scan.summary}
        repoUrl={scan.repo_url}
        diagnostics={scan.diagnostics}
      />
    </div>
  );
}