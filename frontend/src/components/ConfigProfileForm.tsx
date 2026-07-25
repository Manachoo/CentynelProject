"use client";

import { useState } from "react";
import { useTranslations } from "next-intl";
import type { ConfigProfileCreate } from "@/lib/api";

const PROVIDERS = [
  { value: "openrouter", label: "OpenRouter" },
  { value: "openai", label: "OpenAI" },
  { value: "anthropic", label: "Anthropic" },
  { value: "google", label: "Google" },
];

export interface ConfigProfileFormValues {
  name: string;
  repo_url: string;
  provider: string;
  model: string;
  use_graphify: boolean;
  api_key: string;
}

export function ConfigProfileForm({
  initialValues,
  primaryLabel,
  submittingPrimary,
  onPrimarySubmit,
  secondaryLabel,
  secondaryHint,
  submittingSecondary,
  onSecondarySubmit,
  error,
}: {
  initialValues?: Partial<ConfigProfileFormValues>;
  primaryLabel: string;
  submittingPrimary: boolean;
  onPrimarySubmit: (values: ConfigProfileCreate) => void;
  secondaryLabel?: string;
  secondaryHint?: string;
  submittingSecondary?: boolean;
  onSecondarySubmit?: (values: ConfigProfileCreate) => void;
  error: string | null;
}) {
  const t = useTranslations("ConfigForm");
  const [name, setName] = useState(initialValues?.name || "");
  const [repoUrl, setRepoUrl] = useState(initialValues?.repo_url || "");
  const [provider, setProvider] = useState(
    initialValues?.provider || "openrouter",
  );
  const [model, setModel] = useState(initialValues?.model || "");
  const [useGraphify, setUseGraphify] = useState(
    initialValues?.use_graphify || false,
  );
  const [apiKey, setApiKey] = useState(initialValues?.api_key || "");

  function collectValues(): ConfigProfileCreate {
    return {
      name,
      repo_url: repoUrl,
      provider,
      model: model || null,
      use_graphify: useGraphify,
      api_key: apiKey || null,
    };
  }

  function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    onPrimarySubmit(collectValues());
  }

  function handleSecondary() {
    // Reuse native form validation before triggering the secondary action.
    const form = document.getElementById(
      "config-profile-form",
    ) as HTMLFormElement | null;
    if (form && !form.reportValidity()) return;
    onSecondarySubmit?.(collectValues());
  }

  const busy = submittingPrimary || submittingSecondary;

  return (
    <form
      id="config-profile-form"
      onSubmit={handleSubmit}
      className="space-y-6"
    >
      {error && (
        <div className="p-4 bg-destructive/10 border border-destructive text-destructive rounded-lg text-sm">
          {error}
        </div>
      )}

      <div className="space-y-2">
        <label className="text-sm font-medium">{t("nameLabel")}</label>
        <input
          required
          name="name"
          type="text"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder={t("namePlaceholder")}
          className="w-full bg-input border border-border rounded-md px-4 py-2 focus:outline-none focus:ring-2 focus:ring-primary"
        />
      </div>

      <div className="space-y-2">
        <label className="text-sm font-medium">{t("repoLabel")}</label>
        <input
          required
          name="repo_url"
          type="url"
          value={repoUrl}
          onChange={(e) => setRepoUrl(e.target.value)}
          placeholder={t("repoPlaceholder")}
          className="w-full bg-input border border-border rounded-md px-4 py-2 focus:outline-none focus:ring-2 focus:ring-primary font-mono text-sm"
        />
        <p className="text-xs text-gray-500">{t("repoHint")}</p>
      </div>

      <div className="grid grid-cols-2 gap-4">
        <div className="space-y-2">
          <label className="text-sm font-medium">{t("providerLabel")}</label>
          <select
            name="provider"
            value={provider}
            onChange={(e) => setProvider(e.target.value)}
            className="w-full bg-input border border-border rounded-md px-4 py-2 focus:outline-none focus:ring-2 focus:ring-primary"
          >
            {PROVIDERS.map((p) => (
              <option key={p.value} value={p.value}>
                {p.label}
              </option>
            ))}
          </select>
        </div>
        <div className="space-y-2">
          <label className="text-sm font-medium">{t("modelLabel")}</label>
          <input
            name="model"
            type="text"
            value={model}
            onChange={(e) => setModel(e.target.value)}
            placeholder={t("modelPlaceholder")}
            className="w-full bg-input border border-border rounded-md px-4 py-2 focus:outline-none focus:ring-2 focus:ring-primary"
          />
        </div>
      </div>

      <div className="space-y-2">
        <label className="text-sm font-medium">{t("apiKeyLabel")}</label>
        <input
          name="api_key"
          type="password"
          value={apiKey}
          onChange={(e) => setApiKey(e.target.value)}
          placeholder={t("apiKeyPlaceholder")}
          className="w-full bg-input border border-border rounded-md px-4 py-2 focus:outline-none focus:ring-2 focus:ring-primary font-mono text-sm"
        />
      </div>

      <label className="flex items-center gap-3 cursor-pointer select-none">
        <input
          type="checkbox"
          checked={useGraphify}
          onChange={(e) => setUseGraphify(e.target.checked)}
          className="w-4 h-4 rounded border-border"
        />
        <span className="text-sm font-medium">
          {t("graphifyLabel")}
        </span>
      </label>

      <div className="pt-4 space-y-3">
        <button
          disabled={busy}
          type="submit"
          className="w-full bg-primary hover:bg-primary/90 text-primary-foreground font-bold py-3 rounded-md transition-colors disabled:opacity-50"
        >
          {submittingPrimary ? t("saving") : primaryLabel}
        </button>

        {onSecondarySubmit && secondaryLabel && (
          <>
            <button
              disabled={busy}
              type="button"
              onClick={handleSecondary}
              className="w-full bg-primary/20 text-primary hover:bg-primary/30 border border-primary/20 font-bold py-3 rounded-md transition-colors disabled:opacity-50"
            >
              {submittingSecondary ? t("saving") : secondaryLabel}
            </button>
            {secondaryHint && (
              <p className="text-xs text-gray-500 text-center">{secondaryHint}</p>
            )}
          </>
        )}
      </div>
    </form>
  );
}
