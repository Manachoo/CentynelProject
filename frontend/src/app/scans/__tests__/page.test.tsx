/**
 * Integration tests for the `/scans` landing page — verifies the repo
 * card grid rendering, loading state, and empty state.
 */

import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import ScansList from "../page";

// ── Mocks ───────────────────────────────────────────────────────────────

vi.mock("@/lib/api", () => ({
  listRepos: vi.fn(),
  repoUrlToSlug: (url: string) =>
    btoa(url).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
}));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
}));

import { listRepos } from "@/lib/api";
const listReposMock = vi.mocked(listRepos);

const mockRepo = {
  repo_url: "https://github.com/user/repo1",
  latest_scan_id: "s1",
  latest_status: "completed" as const,
  latest_created_at: "2026-07-10T12:00:00Z",
  scan_count: 3,
  total_findings: 5,
  severity_counts: { critical: 1, warning: 2, suggestion: 2 },
  models_used: ["gpt-4o"],
};

beforeEach(() => {
  listReposMock.mockReset();
});

// ── Tests ───────────────────────────────────────────────────────────────

describe("ScansList page", () => {
  it("shows loading state initially", () => {
    // Never-resolving promise keeps loading true.
    listReposMock.mockReturnValue(new Promise<never>(() => {}));
    render(<ScansList />);
    expect(screen.getByText("ScansList.loading")).toBeInTheDocument();
  });

  it("renders EmptyHistory when no repos exist", async () => {
    listReposMock.mockResolvedValue([]);
    render(<ScansList />);
    await waitFor(() => {
      expect(screen.getByText("EmptyHistory.title")).toBeInTheDocument();
    });
  });

  it("renders repo cards in a grid when repos exist", async () => {
    listReposMock.mockResolvedValue([mockRepo]);
    render(<ScansList />);
    await waitFor(() => {
      expect(screen.getByText("user/repo1")).toBeInTheDocument();
      expect(screen.getByText("RepoCard.scans")).toBeInTheDocument();
      expect(screen.getByText("gpt-4o")).toBeInTheDocument();
    });
  });

  it("renders the page title and New Scan link", async () => {
    listReposMock.mockResolvedValue([]);
    render(<ScansList />);
    await waitFor(() => {
      expect(screen.getByText("ScansList.title")).toBeInTheDocument();
    });
    expect(screen.getByText("ScansList.newScan")).toBeInTheDocument();
  });
});