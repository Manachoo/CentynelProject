"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

export default function Home() {
  const router = useRouter();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setLoading(true);
    setError(null);

    const formData = new FormData(e.currentTarget);
    const payload = {
      repo_url: formData.get("repo_url"),
      api_key: formData.get("api_key"),
      provider: formData.get("provider"),
      model_name: formData.get("model_name") || null,
      github_token: formData.get("github_token") || null,
    };

    try {
      const res = await fetch("http://localhost:8000/scans/", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        const errorData = await res.json();
        throw new Error(errorData.detail || "Failed to start scan");
      }

      router.push("/scans");
    } catch (err: any) {
      setError(err.message);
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
              placeholder="https://github.com/user/repo"
              className="w-full bg-input border border-border rounded-md px-4 py-2 focus:outline-none focus:ring-2 focus:ring-primary"
            />
          </div>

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
                placeholder="anthropic/claude-3.5-sonnet"
                className="w-full bg-input border border-border rounded-md px-4 py-2 focus:outline-none focus:ring-2 focus:ring-primary"
              />
            </div>
          </div>

          <div className="space-y-2">
            <label className="text-sm font-medium">LLM API Key</label>
            <input
              required
              name="api_key"
              type="password"
              placeholder="sk-or-v1-..."
              className="w-full bg-input border border-border rounded-md px-4 py-2 focus:outline-none focus:ring-2 focus:ring-primary font-mono text-sm"
            />
            <p className="text-xs text-gray-500">Key is passed directly to the ephemeral container and never stored.</p>
          </div>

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
