/**
 * Integration tests for the repo detail page (`/scans/repo/[slug]`).
 * Verifies loading state, invalid slug handling, empty scans, and
 * rendering of the ReportBody + ScanTimeline components for the latest
 * scan.
 *
 * React 19's `use(params)` suspends on the params Promise until it
 * resolves, so renders are wrapped in `act` to flush the Suspense
 * resumption before querying the DOM.
 */

import { describe, it, expect, vi, beforeEach } from "vitest";
import { Suspense } from "react";
import { render, screen, act, waitFor } from "@testing-library/react";
import RepoDetailPage from "../page";

// ── Mocks ───────────────────────────────────────────────────────────────

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    listScansByRepo: vi.fn(),
    slugToRepoUrl: vi.fn(),
  };
});

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
}));

import { listScansByRepo, slugToRepoUrl } from "@/lib/api";
const listScansByRepoMock = vi.mocked(listScansByRepo);
const slugToRepoUrlMock = vi.mocked(slugToRepoUrl);

const mockScan = {
  id: "s1",
  repo_url: "https://github.com/user/repo",
  commit_hash: "abc123",
  status: "completed" as const,
  summary: {
    by_severity: { critical: 1, warning: 2, suggestion: 3 },
    total: 6,
  },
  created_at: "2026-07-10T12:00:00Z",
  completed_at: "2026-07-10T12:05:00Z",
  use_graphify: false,
  findings: { findings: [] },
};

const SUSPENSE_FALLBACK = "page is suspending";

/** Encode a string the way `repoUrlToSlug` does (base64url, no padding). */
function toBase64Url(str: string): string {
  return btoa(str)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/** Render the page wrapped in a Suspense + awaited act call. */
async function renderPage(slug: string) {
  await act(async () => {
    render(
      <Suspense fallback={<div>{SUSPENSE_FALLBACK}</div>}>
        <RepoDetailPage params={Promise.resolve({ slug })} />
      </Suspense>,
    );
    // Flush the microtask queue so React resolves the promise.
    await Promise.resolve();
  });
}

beforeEach(() => {
  listScansByRepoMock.mockReset();
  slugToRepoUrlMock.mockReset();
  slugToRepoUrlMock.mockImplementation((slug: string) => {
    const padded = slug
      .replace(/-/g, "+")
      .replace(/_/g, "/")
      .padEnd(slug.length + ((4 - (slug.length % 4)) % 4), "=");
    return atob(padded);
  });
});

// ── Tests ───────────────────────────────────────────────────────────────

describe("RepoDetailPage", () => {
  it("shows component-level loading state while fetch is pending", async () => {
    // Never-resolving fetch keeps loading=true.
    listScansByRepoMock.mockReturnValue(new Promise<never>(() => {}));
    await renderPage(toBase64Url("https://github.com/user/repo"));
    expect(screen.getByText("Loading repository...")).toBeInTheDocument();
  });

  it("shows error for an empty slug", async () => {
    await renderPage("");
    expect(
      screen.getByText(/invalid repository identifier/i),
    ).toBeInTheDocument();
    expect(slugToRepoUrlMock).not.toHaveBeenCalled();
  });

  it("shows error for a whitespace-only slug", async () => {
    await renderPage("   ");
    expect(
      screen.getByText(/invalid repository identifier/i),
    ).toBeInTheDocument();
    expect(slugToRepoUrlMock).not.toHaveBeenCalled();
  });

  it("shows error for an invalid slug", async () => {
    slugToRepoUrlMock.mockImplementation(() => {
      throw new Error("Invalid repository slug");
    });
    await renderPage("!!!");
    expect(
      screen.getByText(/invalid repository identifier/i),
    ).toBeInTheDocument();
  });

  it("shows 'no scans found' when repo has zero scans", async () => {
    listScansByRepoMock.mockResolvedValue([]);
    await renderPage(toBase64Url("https://github.com/user/repo"));
    expect(
      screen.getByText(/no scans found for this repository/i),
    ).toBeInTheDocument();
  });

  it("renders ReportBody and ScanTimeline for the latest scan", async () => {
    listScansByRepoMock.mockResolvedValue([mockScan]);
    await renderPage(toBase64Url("https://github.com/user/repo"));
    // Page header
    expect(screen.getByText("Repository History")).toBeInTheDocument();
    // Latest scan section label
    expect(screen.getByText("Latest Scan")).toBeInTheDocument();
    // Scan timeline header
    expect(screen.getByText(/Scan History \(1\)/)).toBeInTheDocument();
    // ReportBody renders summary cards
    expect(screen.getByText("Total Findings")).toBeInTheDocument();
  });
});