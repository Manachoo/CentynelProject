"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { createConfigProfile, type ConfigProfileCreate } from "@/lib/api";
import { ConfigProfileForm } from "@/components/ConfigProfileForm";

export default function NewConfigPage() {
  const router = useRouter();
  const t = useTranslations("ConfigNew");
  const [submittingPrimary, setSubmittingPrimary] = useState(false);
  const [submittingSecondary, setSubmittingSecondary] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save(values: ConfigProfileCreate, useWorkflow: boolean) {
    const setter = useWorkflow ? setSubmittingSecondary : setSubmittingPrimary;
    setter(true);
    setError(null);
    try {
      const profile = await createConfigProfile(values);
      if (useWorkflow) {
        // "Save & Use" — pre-fill the scan form with this repo URL.
        router.push(`/?repo_url=${encodeURIComponent(profile.repo_url)}`);
      } else {
        router.push("/configs");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t("errors.saveFailed"));
    } finally {
      setter(false);
    }
  }

  return (
    <div className="max-w-2xl mx-auto">
      <div className="mb-8">
        <h1 className="text-3xl font-bold mb-2">{t("title")}</h1>
        <Link href="/configs" className="text-sm text-gray-400 hover:text-primary">
          {t("back")}
        </Link>
      </div>

      <div className="bg-card border border-border rounded-xl p-8 shadow-2xl">
        <ConfigProfileForm
          primaryLabel={t("primaryLabel")}
          submittingPrimary={submittingPrimary}
          onPrimarySubmit={(v) => save(v, false)}
          secondaryLabel={t("secondaryLabel")}
          secondaryHint={t("secondaryHint")}
          submittingSecondary={submittingSecondary}
          onSecondarySubmit={(v) => save(v, true)}
          error={error}
        />
      </div>
    </div>
  );
}
