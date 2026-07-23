import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  submitScan,
  getScan,
  listScans,
  getScanDiff,
  downloadScanUrl,
  listConfigProfiles,
  getConfigProfile,
  createConfigProfile,
  updateConfigProfile,
  deleteConfigProfile,
  matchConfigProfile,
  listRepos,
  listScansByRepo,
  repoUrlToSlug,
  slugToRepoUrl,
} from "../api";

// ── Mock global fetch ───────────────────────────────────────────────────

const fetchMock = vi.fn();
vi.stubGlobal("fetch", fetchMock);

beforeEach(() => {
  fetchMock.mockReset();
});

// ── Helpers ─────────────────────────────────────────────────────────────

function mockResponse(body: unknown, ok = true, status = 200): Response {
  return {
    ok,
    status,
    json: () => Promise.resolve(body),
  } as unknown as Response;
}

const DEFAULT_API = "";

// ── submitScan ──────────────────────────────────────────────────────────

describe("submitScan", () => {
  it("POSTs to /api/v1/scans/ with the payload and returns scan_id", async () => {
    fetchMock.mockResolvedValue(
      mockResponse({ message: "Scan queued", scan_id: "abc-123" }),
    );

    const result = await submitScan({
      repo_url: "https://github.com/user/repo",
      provider: "openrouter",
      use_graphify: true,
    });

    expect(result.scan_id).toBe("abc-123");
    expect(fetchMock).toHaveBeenCalledOnce();
    const [url, opts] = fetchMock.mock.calls[0];
    expect(url).toBe(`${DEFAULT_API}/api/v1/scans`);
    expect(opts.method).toBe("POST");
    expect(JSON.parse(opts.body)).toEqual({
      repo_url: "https://github.com/user/repo",
      provider: "openrouter",
      use_graphify: true,
    });
  });
});

// ── getScan ─────────────────────────────────────────────────────────────

describe("getScan", () => {
  it("GETs /api/v1/scans/{id} and returns the scan detail", async () => {
    const scan = { id: "s1", repo_url: "https://github.com/u/r", status: "completed" };
    fetchMock.mockResolvedValue(mockResponse(scan));

    const result = await getScan("s1");
    expect(result.id).toBe("s1");
    const [url, opts] = fetchMock.mock.calls[0];
    expect(url).toBe(`${DEFAULT_API}/api/v1/scans/s1`);
    expect(opts.method).toBeUndefined();
  });
});

// ── listScans ───────────────────────────────────────────────────────────

describe("listScans", () => {
  it("GETs /api/v1/scans/ and returns an array", async () => {
    fetchMock.mockResolvedValue(mockResponse([{ id: "s1" }, { id: "s2" }]));
    const result = await listScans();
    expect(result).toHaveLength(2);
    expect(fetchMock.mock.calls[0][0]).toBe(`${DEFAULT_API}/api/v1/scans`);
  });
});

// ── getScanDiff ─────────────────────────────────────────────────────────

describe("getScanDiff", () => {
  it("GETs the diff endpoint with the compare query param", async () => {
    fetchMock.mockResolvedValue(mockResponse({ new: [], resolved: [], persisted: [] }));
    await getScanDiff("new-id", "old-id");
    expect(fetchMock.mock.calls[0][0]).toBe(
      `${DEFAULT_API}/api/v1/scans/new-id/diff?compare=old-id`,
    );
  });

  it("encodes the compare id", async () => {
    fetchMock.mockResolvedValue(mockResponse({ new: [], resolved: [], persisted: [] }));
    await getScanDiff("a b", "c/d");
    expect(fetchMock.mock.calls[0][0]).toContain("compare=c%2Fd");
  });
});

// ── downloadScanUrl ─────────────────────────────────────────────────────

describe("downloadScanUrl", () => {
  it("builds the download URL with the format query param", () => {
    expect(downloadScanUrl("s1", "json")).toBe(
      `${DEFAULT_API}/api/v1/scans/s1/download?format=json`,
    );
    expect(downloadScanUrl("s1", "markdown")).toBe(
      `${DEFAULT_API}/api/v1/scans/s1/download?format=markdown`,
    );
    expect(downloadScanUrl("s1", "pdf")).toBe(
      `${DEFAULT_API}/api/v1/scans/s1/download?format=pdf`,
    );
    expect(downloadScanUrl("s1")).toBe(
      `${DEFAULT_API}/api/v1/scans/s1/download?format=json`,
    );
  });
});

// ── listRepos ───────────────────────────────────────────────────────────

describe("listRepos", () => {
  it("GETs /api/v1/scans/repos and returns an array", async () => {
    fetchMock.mockResolvedValue(mockResponse([{ repo_url: "https://github.com/u/r" }]));
    const result = await listRepos();
    expect(result).toHaveLength(1);
    expect(fetchMock.mock.calls[0][0]).toBe(`${DEFAULT_API}/api/v1/scans/repos`);
  });
});

// ── listScansByRepo ─────────────────────────────────────────────────────

describe("listScansByRepo", () => {
  it("GETs /api/v1/scans with encoded repo_url query param", async () => {
    fetchMock.mockResolvedValue(mockResponse([]));
    await listScansByRepo("https://github.com/user/repo");
    expect(fetchMock.mock.calls[0][0]).toBe(
      `${DEFAULT_API}/api/v1/scans?repo_url=https%3A%2F%2Fgithub.com%2Fuser%2Frepo`,
    );
  });
});

// ── repoUrlToSlug / slugToRepoUrl ───────────────────────────────────────

describe("repoUrlToSlug / slugToRepoUrl round-trip", () => {
  it("round-trips a plain GitHub URL", () => {
    const url = "https://github.com/user/repo";
    expect(slugToRepoUrl(repoUrlToSlug(url))).toBe(url);
  });

  it("round-trips a URL with hyphens and underscores", () => {
    const url = "https://github.com/user/repo-name_v2";
    expect(slugToRepoUrl(repoUrlToSlug(url))).toBe(url);
  });

  it("round-trips a URL with non-ASCII characters (UTF-8 safe)", () => {
    const url = "https://github.com/user/répo-ßeta";
    expect(slugToRepoUrl(repoUrlToSlug(url))).toBe(url);
  });

  it("produces URL-safe slug without padding", () => {
    const slug = repoUrlToSlug("https://github.com/roottusk/vapi");
    expect(slug).not.toContain("=");
    expect(slug).not.toContain("+");
    expect(slug).not.toContain("/");
    expect(slugToRepoUrl(slug)).toBe("https://github.com/roottusk/vapi");
  });

  it("only emits base64url alphabet characters", () => {
    const urls = [
      "https://github.com/user/repo",
      "https://github.com/user/repo-name_v2",
      "https://github.com/user/répo-ßeta",
    ];
    for (const url of urls) {
      expect(repoUrlToSlug(url)).toMatch(/^[A-Za-z0-9\-_]+$/);
    }
  });

  it("rejects legacy base64 slugs with = padding", () => {
    const legacy = btoa("https://github.com/roottusk/vapi");
    expect(legacy).toContain("=");
    expect(() => slugToRepoUrl(legacy)).toThrow("Invalid repository slug");
  });

  it("rejects legacy base64 slugs containing + or /", () => {
    expect(() => slugToRepoUrl("abc+def/ghi")).toThrow(
      "Invalid repository slug",
    );
  });

  it("throws on invalid base64 slug", () => {
    expect(() => slugToRepoUrl("!!!not-valid-base64!!!")).toThrow();
  });
});

// ── Config profile endpoints ────────────────────────────────────────────

describe("config profiles", () => {
  it("listConfigProfiles GETs /api/v1/configs/", async () => {
    fetchMock.mockResolvedValue(mockResponse([{ id: "c1" }]));
    await listConfigProfiles();
    expect(fetchMock.mock.calls[0][0]).toBe(`${DEFAULT_API}/api/v1/configs/`);
  });

  it("matchConfigProfile encodes the repo_url", async () => {
    fetchMock.mockResolvedValue(mockResponse(null));
    await matchConfigProfile("https://github.com/user/repo");
    expect(fetchMock.mock.calls[0][0]).toBe(
      `${DEFAULT_API}/api/v1/configs/match?repo_url=https%3A%2F%2Fgithub.com%2Fuser%2Frepo`,
    );
  });

  it("getConfigProfile GETs /api/v1/configs/{id}", async () => {
    fetchMock.mockResolvedValue(mockResponse({ id: "c1" }));
    await getConfigProfile("c1");
    const [url, opts] = fetchMock.mock.calls[0];
    expect(url).toBe(`${DEFAULT_API}/api/v1/configs/c1`);
    expect(opts.method).toBeUndefined();
  });

  it("createConfigProfile POSTs the payload to /configs/", async () => {
    fetchMock.mockResolvedValue(mockResponse({ id: "c1", name: "p" }));
    await createConfigProfile({ name: "p", repo_url: "https://github.com/u/r" });
    const [url, opts] = fetchMock.mock.calls[0];
    expect(url).toBe(`${DEFAULT_API}/api/v1/configs/`);
    expect(opts.method).toBe("POST");
    expect(JSON.parse(opts.body)).toEqual({ name: "p", repo_url: "https://github.com/u/r" });
  });

  it("updateConfigProfile PUTs the partial payload to /configs/{id}", async () => {
    fetchMock.mockResolvedValue(mockResponse({ id: "c1", use_graphify: true }));
    await updateConfigProfile("c1", { use_graphify: true });
    const [url, opts] = fetchMock.mock.calls[0];
    expect(url).toBe(`${DEFAULT_API}/api/v1/configs/c1`);
    expect(opts.method).toBe("PUT");
    expect(JSON.parse(opts.body)).toEqual({ use_graphify: true });
  });

  it("deleteConfigProfile DELETEs /configs/{id} and resolves on 204", async () => {
    fetchMock.mockResolvedValue({ ok: true, status: 204, json: () => Promise.resolve({}) });
    await deleteConfigProfile("c1");
    const [url, opts] = fetchMock.mock.calls[0];
    expect(url).toBe(`${DEFAULT_API}/api/v1/configs/c1`);
    expect(opts.method).toBe("DELETE");
  });
});

// ── Error handling ──────────────────────────────────────────────────────

describe("error handling", () => {
  it("throws ApiError with status and detail on non-ok response", async () => {
    fetchMock.mockResolvedValue(
      mockResponse({ detail: "repo_url is not a public GitHub URL" }, false, 422),
    );

    await expect(submitScan({ repo_url: "bad" })).rejects.toMatchObject({
      name: "ApiError",
      status: 422,
      message: "repo_url is not a public GitHub URL",
    });
  });

  it("falls back to a generic message when body is not JSON", async () => {
    const res = { ok: false, status: 500, json: () => Promise.reject(new Error("not json")) };
    fetchMock.mockResolvedValue(res);
    await expect(getScan("s1")).rejects.toMatchObject({ status: 500 });
  });

  it("returns undefined for 204 No Content", async () => {
    fetchMock.mockResolvedValue({ ok: true, status: 204, json: () => Promise.resolve({}) });
    const result = await listConfigProfiles();
    expect(result).toBeUndefined();
  });
});