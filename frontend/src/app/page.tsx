"use client";

import { useState, useEffect, useCallback, Suspense } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import {
  submitScan,
  matchConfigProfile,
  type ConfigProfileResponse,
} from "@/lib/api";

function ScanForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [repoUrl, setRepoUrl] = useState(searchParams.get("repo_url") || "");
  const [useGraphify, setUseGraphify] = useState(false);
  const [matchedProfile, setMatchedProfile] = useState<ConfigProfileResponse | null>(null);
  const [profileLoading, setProfileLoading] = useState(false);

  // Debounced profile auto-match: when the URL looks like a complete GitHub
  // repo, ask the backend for a saved config profile so the user knows the
  // scan will use their pre-set provider/model/graphify settings.
  const checkProfile = useCallback(async (url: string) => {
    if (!url.startsWith("https://github.com/") || url.trim().length < 25) {
      setMatchedProfile(null);
      return;
    }
    setProfileLoading(true);
    try {
      const profile = await matchConfigProfile(url);
      setMatchedProfile(profile);
    } catch {
      setMatchedProfile(null);
    } finally {
      setProfileLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => checkProfile(repoUrl), 400);
    return () => clearTimeout(timer);
  }, [repoUrl, checkProfile]);

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setLoading(true);
    setError(null);

    const formData = new FormData(e.currentTarget);
    const payload = {
      repo_url: formData.get("repo_url") as string,
      provider: formData.get("provider") as string,
      model_name: (formData.get("model_name") as string) || null,
      api_key: (formData.get("api_key") as string) || null,
      github_token: (formData.get("github_token") as string) || null,
      use_graphify: useGraphify,
    };

    try {
      const result = await submitScan(payload);
      router.push(`/scans/${result.scan_id}`);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to start scan");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="max-w-2xl mx-auto mt-12">
      <div className="mb-8 text-center">
        <h1 className="text-4xl font-bold tracking-tight mb-3 text-primary">Initialize Scan</h1>
        <p className="text-gray-400">Deploy an ephemeral AI container to audit your codebase</p>
      </div>

      <div className="bg-card border border-border rounded-xl p-8 shadow-2xl">
        <form onSubmit={onSubmit} className="space-y-6">
          {error && (
            <div className="p-4 bg-destructive/10 border border-destructive text-destructive rounded-lg text-sm">
              {error}
            </div>
          )}

          <div className="space-y-2">
            <label className="text-sm font-medium">Target Repository URL</label>
            <input
              required
              name="repo_url"
              type="url"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/user/repo"
              className="w-full bg-input border border-border rounded-md px-4 py-2 focus:outline-none focus:ring-2 focus:ring-primary"
            />
          </div>

          {/* Auto-matched config profile banner */}
          {profileLoading && (
            <p className="text-xs text-gray-500 animate-pulse">Checking saved profiles…</p>
          )}
          {matchedProfile && !profileLoading && (
            <div className="p-4 bg-primary/10 border border-primary/20 rounded-lg flex justify-between items-center">
              <div>
                <p className="text-sm text-primary font-semibold">
                  Profile matched: {matchedProfile.name}
                </p>
                <p className="text-xs text-gray-400 mt-1">
                  Provider: {matchedProfile.provider} · Model: {matchedProfile.model || "default"} ·
                  Graphify: {matchedProfile.use_graphify ? "on" : "off"}
                </p>
              </div>
              <span className="text-xs text-gray-500">Values below are defaults; profile overrides on submit.</span>
            </div>
          )}

          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-2">
              <label className="text-sm font-medium">Provider</label>
              <select
                name="provider"
                className="w-full bg-input border border-border rounded-md px-4 py-2 focus:outline-none focus:ring-2 focus:ring-primary"
                defaultValue="openrouter"
              >
                <option value="openrouter">OpenRouter</option>
                <option value="openai">OpenAI</option>
                <option value="anthropic">Anthropic</option>
                <option value="google">Google</option>
              </select>
            </div>
            <div className="space-y-2">
              <label className="text-sm font-medium">Model (Optional)</label>
              <input
                name="model_name"
                type="text"
                placeholder="e.g. anthropic/claude-3.5-sonnet"
                className="w-full bg-input border border-border rounded-md px-4 py-2 focus:outline-none focus:ring-2 focus:ring-primary"
              />
            </div>
          </div>

          <div className="space-y-2">
            <label className="text-sm font-medium">LLM API Key (Optional)</label>
            <input
              name="api_key"
              type="password"
              placeholder="Uses server default if empty"
              className="w-full bg-input border border-border rounded-md px-4 py-2 focus:outline-none focus:ring-2 focus:ring-primary font-mono text-sm"
            />
            <p className="text-xs text-gray-500">Passed directly to the ephemeral container; never stored. Falls back to server env when blank.</p>
          </div>

          <label className="flex items-center gap-3 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={useGraphify}
              onChange={(e) => setUseGraphify(e.target.checked)}
              className="w-4 h-4 rounded border-border"
            />
            <span className="text-sm font-medium">
              Enable Graphify code-graph indexing
            </span>
          </label>

          <div className="pt-4">
            <button
              disabled={loading}
              type="submit"
              className="w-full bg-primary hover:bg-primary/90 text-primary-foreground font-bold py-3 rounded-md transition-colors disabled:opacity-50"
            >
              {loading ? "Deploying Container..." : "Start Security Audit"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export default function Home() {
  return (
    <Suspense
      fallback={<div className="text-center py-12 text-gray-500">Loading…</div>}
    >
      <ScanForm />
    </Suspense>
  );
}