"use client";

import { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import { useTranslations } from "next-intl";
import {
  listConfigProfiles,
  deleteConfigProfile,
  type ConfigProfileResponse,
} from "@/lib/api";

export default function ConfigsList() {
  const t = useTranslations("ConfigsList");
  const [profiles, setProfiles] = useState<ConfigProfileResponse[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const fetchProfiles = useCallback(async () => {
    try {
      const data = await listConfigProfiles();
      setProfiles(data);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("errors.loadFailed"));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    fetchProfiles();
  }, [fetchProfiles]);

  async function onDelete(id: string, name: string) {
    if (!window.confirm(t("deleteConfirm", { name }))) {
      return;
    }
    setDeletingId(id);
    try {
      await deleteConfigProfile(id);
      setProfiles((prev) => prev.filter((p) => p.id !== id));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("errors.deleteFailed"));
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <div className="max-w-5xl mx-auto">
      <div className="flex justify-between items-center mb-8">
        <h1 className="text-3xl font-bold">{t("title")}</h1>
        <Link
          href="/configs/new"
          className="bg-primary text-primary-foreground px-4 py-2 rounded font-medium hover:bg-primary/90 transition-colors"
        >
          {t("newProfile")}
        </Link>
      </div>

      <p className="text-sm text-gray-400 mb-6">{t("intro")}</p>

      {error && (
        <div className="p-4 bg-destructive/10 border border-destructive text-destructive rounded-lg text-sm mb-6">
          {error}
        </div>
      )}

      {loading ? (
        <div className="text-center text-gray-500 py-12">{t("loading")}</div>
      ) : profiles.length === 0 ? (
        <div className="bg-card border border-border rounded-xl p-12 text-center">
          <p className="text-gray-500 mb-4">{t("empty")}</p>
          <Link
            href="/configs/new"
            className="text-primary hover:text-primary/80 font-medium"
          >
            {t("emptyCta")}
          </Link>
        </div>
      ) : (
        <div className="bg-card border border-border rounded-xl overflow-hidden shadow-2xl">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-border bg-black/20 text-gray-400 text-sm">
                <th className="px-6 py-4 font-medium">{t("table.name")}</th>
                <th className="px-6 py-4 font-medium">{t("table.repository")}</th>
                <th className="px-6 py-4 font-medium">{t("table.providerModel")}</th>
                <th className="px-6 py-4 font-medium">{t("table.graphify")}</th>
                <th className="px-6 py-4 font-medium text-right">{t("table.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {profiles.map((p) => (
                <tr
                  key={p.id}
                  className="border-b border-border hover:bg-white/5 transition-colors"
                >
                  <td className="px-6 py-4 font-medium">{p.name}</td>
                  <td className="px-6 py-4 font-mono text-sm text-gray-300">
                    {p.repo_url.replace("https://github.com/", "")}
                  </td>
                  <td className="px-6 py-4 text-sm text-gray-400">
                    {p.provider}
                    {p.model ? ` / ${p.model}` : ""}
                  </td>
                  <td className="px-6 py-4">
                    {p.use_graphify ? (
                      <span className="text-primary text-sm">{t("on")}</span>
                    ) : (
                      <span className="text-gray-500 text-sm">{t("off")}</span>
                    )}
                  </td>
                  <td className="px-6 py-4 text-right space-x-3">
                    <Link
                      href={`/configs/${p.id}`}
                      className="text-primary hover:text-primary/80 text-sm font-medium"
                    >
                      {t("edit")}
                    </Link>
                    <button
                      onClick={() => onDelete(p.id, p.name)}
                      disabled={deletingId === p.id}
                      className="text-destructive hover:text-destructive/80 text-sm font-medium disabled:opacity-50"
                    >
                      {deletingId === p.id ? t("deleting") : t("delete")}
                    </button>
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
