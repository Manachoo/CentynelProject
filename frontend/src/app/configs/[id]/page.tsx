"use client";

import { useEffect, useState, use } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import {
  getConfigProfile,
  updateConfigProfile,
  deleteConfigProfile,
  type ConfigProfileResponse,
  type ConfigProfileCreate,
} from "@/lib/api";
import { ConfigProfileForm } from "@/components/ConfigProfileForm";

export default function EditConfigPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const resolvedParams = use(params);
  const router = useRouter();
  const t = useTranslations("ConfigEdit");
  const [profile, setProfile] = useState<ConfigProfileResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    async function load() {
      try {
        const data = await getConfigProfile(resolvedParams.id);
        setProfile(data);
      } catch (err) {
        setError(
          err instanceof Error ? err.message : t("errors.loadFailed"),
        );
      } finally {
        setLoading(false);
      }
    }
    load();
  }, [resolvedParams.id]);

  async function handleSave(values: ConfigProfileCreate) {
    setSubmitting(true);
    setError(null);
    try {
      await updateConfigProfile(resolvedParams.id, values);
      router.push("/configs");
    } catch (err) {
      setError(err instanceof Error ? err.message : t("errors.saveFailed"));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleDelete() {
    if (!profile) return;
    if (!window.confirm(t("deleteConfirm", { name: profile.name }))) {
      return;
    }
    setDeleting(true);
    try {
      await deleteConfigProfile(resolvedParams.id);
      router.push("/configs");
    } catch (err) {
      setError(err instanceof Error ? err.message : t("errors.deleteFailed"));
      setDeleting(false);
    }
  }

  if (loading) {
    return <div className="text-center text-gray-500 py-12">{t("loading")}</div>;
  }

  return (
    <div className="max-w-2xl mx-auto">
      <div className="mb-8">
        <h1 className="text-3xl font-bold mb-2">{t("title")}</h1>
        <Link href="/configs" className="text-sm text-gray-400 hover:text-primary">
          {t("back")}
        </Link>
      </div>

      {profile ? (
        <div className="bg-card border border-border rounded-xl p-8 shadow-2xl">
          <ConfigProfileForm
            initialValues={{
              name: profile.name,
              repo_url: profile.repo_url,
              provider: profile.provider || "openrouter",
              model: profile.model || "",
              use_graphify: profile.use_graphify,
              api_key: profile.api_key || "",
            }}
            primaryLabel={t("primaryLabel")}
            submittingPrimary={submitting}
            onPrimarySubmit={handleSave}
            error={error}
          />

          <div className="mt-6 pt-6 border-t border-border">
            <button
              disabled={deleting}
              onClick={handleDelete}
              className="w-full bg-destructive/10 text-destructive hover:bg-destructive/20 border border-destructive/20 font-bold py-3 rounded-md transition-colors disabled:opacity-50"
            >
              {deleting ? t("deleting") : t("deleteLabel")}
            </button>
          </div>
        </div>
      ) : (
        <div className="text-center py-12 text-destructive">
          {error || t("notFound")}
        </div>
      )}
    </div>
  );
}
