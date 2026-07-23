/**
 * Typed API client for the IA Forense platform.
 *
 * All frontend data fetching goes through this module so the base URL and
 * error-handling conventions live in one place. The base URL resolves from
 * the `NEXT_PUBLIC_API_URL` env var (set per environment) and defaults to the
 * local dev API.
 *
 * Types mirror:
 *   - api/models/schemas.py   (FastAPI request/response DTOs)
 *   - ia_forense/models/schema.py  (domain AuditFinding — source of truth)
 */

// ── Base URL ────────────────────────────────────────────────────────────
//
// In Docker Compose, Next.js proxies /api/* → api:8000 (see next.config.ts).
// Using an empty base URL means all API calls are relative and go through the
// Next.js server, which resolves the Docker-internal hostname.
// Set NEXT_PUBLIC_API_URL only when running frontend standalone outside Docker.
const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL || "";
const API_PREFIX = "/api/v1";

// ── Shared error type ───────────────────────────────────────────────────

export class ApiError extends Error {
  constructor(
    message: string,
    public status: number,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

// ── Domain Types (ia_forense/models/schema.py) ──────────────────────────

export type ScanStatus = "pending" | "running" | "completed" | "failed";

export type Severity = "Critical" | "Warning" | "Suggestion";

export type BlastRadius = "Isolated" | "Modular" | "Systemic";

export type Origin = "semgrep" | "gitleaks" | "trivy";

export type Category =
  | "Injection"
  | "Broken Access Control"
  | "Cryptographic Failure"
  | "Data Leak"
  | "Race Condition"
  | "Trust Boundary"
  | "Dependency Vulnerability";

export interface AuditFinding {
  issue_title: string;
  category: string;
  severity: Severity;
  blast_radius: BlastRadius | null;
  origin: Origin | null;
  file_path: string;
  start_line: number;
  end_line: number;
  evidence: string;
  suggested_fix: string;
  proof_of_concept: string;
  data_flow_trace?: string | null;
}

export interface FindingsList {
  findings: AuditFinding[];
}

// ── API Schema Types (api/models/schemas.py) ───────────────────────────

export interface ScanSummary {
  total?: number;
  by_severity?: {
    critical?: number;
    warning?: number;
    suggestion?: number;
  };
  by_origin?: Record<string, number>;
}

export interface ScanResponse {
  id: string;
  repo_url: string;
  commit_hash: string | null;
  status: ScanStatus;
  summary: ScanSummary | null;
  created_at: string;
  completed_at: string | null;
  use_graphify: boolean;
  findings: FindingsList | null;
  sast_summary?: ScanSummary | null;
  findings_count?: number;
}

export type ScanDetailResponse = ScanResponse;

/**
 * Aggregated repo summary — mirrors the backend `RepoSummaryResponse`
 * returned by `GET /scans/repos`. One row per distinct repo_url with
 * counts computed at the DB level (no full findings JSONB payload).
 */
export interface RepoSummary {
  repo_url: string;
  latest_scan_id: string;
  latest_status: ScanStatus;
  latest_created_at: string;
  scan_count: number;
  total_findings: number;
  severity_counts: {
    critical: number;
    warning: number;
    suggestion: number;
  };
  models_used: string[];
}

export interface ScanSubmitRequest {
  repo_url: string;
  github_token?: string | null;
  api_key?: string | null;
  provider?: string;
  model_name?: string | null;
  use_graphify?: boolean;
  config_profile_id?: string | null;
}

export interface ScanSubmitResponse {
  message: string;
  scan_id: string;
}

export interface ConfigProfileResponse {
  id: string;
  user_id: string;
  name: string;
  repo_url: string;
  provider: string | null;
  model: string | null;
  use_graphify: boolean;
  api_key: string | null;
  created_at: string;
  updated_at: string;
}

/** Payload for creating a config profile (mirrors ConfigProfileCreate). */
export interface ConfigProfileCreate {
  name: string;
  repo_url: string;
  provider?: string;
  model?: string | null;
  use_graphify?: boolean;
  api_key?: string | null;
}

/** Partial payload for updating a config profile (mirrors ConfigProfileUpdate). */
export interface ConfigProfileUpdate {
  name?: string;
  repo_url?: string;
  provider?: string;
  model?: string | null;
  use_graphify?: boolean;
  api_key?: string | null;
}

export interface ScanDiff {
  new: AuditFinding[];
  resolved: AuditFinding[];
  persisted: AuditFinding[];
}

// ── Internal fetch helper ───────────────────────────────────────────────

async function apiFetch<T>(
  path: string,
  options?: RequestInit,
): Promise<T> {
  const url = `${API_BASE_URL}${API_PREFIX}${path}`;

  let res: Response;
  try {
    res = await fetch(url, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...(options?.headers || {}),
      },
    });
  } catch (err) {
    throw new ApiError(
      `No se pudo conectar a la API (${url}). Verificá que el backend esté corriendo.`,
      0,
    );
  }

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const errorBody = await res.json();
      detail = errorBody.detail || detail;
    } catch {
      // response body was not JSON
    }
    throw new ApiError(detail, res.status);
  }

  // Some endpoints return 204 (no content)
  if (res.status === 204) {
    return undefined as T;
  }

  return res.json() as Promise<T>;
}

// ── Scan endpoints ───────────────────────────────────────────────────────

export async function submitScan(
  payload: ScanSubmitRequest,
): Promise<ScanSubmitResponse> {
  return apiFetch<ScanSubmitResponse>("/scans", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function getScan(scanId: string): Promise<ScanDetailResponse> {
  return apiFetch<ScanDetailResponse>(`/scans/${scanId}`);
}

export async function listScans(): Promise<ScanResponse[]> {
  return apiFetch<ScanResponse[]>("/scans");
}

/**
 * Fetch aggregated repo summaries — one card per distinct repository.
 * Used by the `/scans` grid page.
 */
export async function listRepos(): Promise<RepoSummary[]> {
  return apiFetch<RepoSummary[]>("/scans/repos");
}

/**
 * Fetch all scans belonging to a specific repository. Used by the repo
 * detail page (`/scans/repo/[slug]`) to render the latest report + timeline.
 */
export async function listScansByRepo(
  repoUrl: string,
): Promise<ScanResponse[]> {
  return apiFetch<ScanResponse[]>(
    `/scans?repo_url=${encodeURIComponent(repoUrl)}`,
  );
}

/**
 * Encode a repo URL into a URL-safe base64url slug (RFC 4648) for the
 * `/scans/repo/[slug]` dynamic segment. Maps `+`→`-`, `/`→`_` and strips
 * `=` padding so the slug never needs URL-encoding in the path. Uses
 * UTF-8-safe encoding so non-ASCII URLs round-trip correctly (GitHub URLs
 * are ASCII, but this is a robustness guard).
 */
export function repoUrlToSlug(repoUrl: string): string {
  const bytes = new TextEncoder().encode(repoUrl);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/**
 * Decode a base64url slug back into a repo URL. Restores base64 padding
 * and converts URL-safe chars back before `atob`. Anything outside the
 * base64url alphabet — including legacy base64 slugs with `=` padding —
 * is rejected so callers can handle the error (e.g. show a 404).
 */
export function slugToRepoUrl(slug: string): string {
  try {
    if (!/^[A-Za-z0-9\-_]+$/.test(slug)) {
      throw new Error("Invalid repository slug");
    }
    const padded = slug
      .replace(/-/g, "+")
      .replace(/_/g, "/")
      .padEnd(slug.length + ((4 - (slug.length % 4)) % 4), "=");
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder().decode(bytes);
  } catch {
    throw new Error("Invalid repository slug");
  }
}

export async function getScanDiff(
  scanId: string,
  compareScanId: string,
): Promise<ScanDiff> {
  return apiFetch<ScanDiff>(
    `/scans/${scanId}/diff?compare=${encodeURIComponent(compareScanId)}`,
  );
}

/**
 * Build the download URL for a scan report. Returned as a string (not a
 * fetch) so the browser can navigate to or open it directly.
 */
export function downloadScanUrl(
  scanId: string,
  format: "json" | "markdown" | "pdf" = "json",
): string {
  return `${API_BASE_URL}${API_PREFIX}/scans/${scanId}/download?format=${format}`;
}

// ── Config Profile endpoints ─────────────────────────────────────────────

export async function listConfigProfiles(): Promise<ConfigProfileResponse[]> {
  return apiFetch<ConfigProfileResponse[]>("/configs/");
}

export async function getConfigProfile(
  id: string,
): Promise<ConfigProfileResponse> {
  return apiFetch<ConfigProfileResponse>(`/configs/${id}`);
}

export async function createConfigProfile(
  payload: ConfigProfileCreate,
): Promise<ConfigProfileResponse> {
  return apiFetch<ConfigProfileResponse>("/configs/", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function updateConfigProfile(
  id: string,
  payload: ConfigProfileUpdate,
): Promise<ConfigProfileResponse> {
  return apiFetch<ConfigProfileResponse>(`/configs/${id}`, {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export async function deleteConfigProfile(id: string): Promise<void> {
  await apiFetch<void>(`/configs/${id}`, { method: "DELETE" });
}

export async function matchConfigProfile(
  repoUrl: string,
): Promise<ConfigProfileResponse | null> {
  return apiFetch<ConfigProfileResponse | null>(
    `/configs/match?repo_url=${encodeURIComponent(repoUrl)}`,
  );
}

// ── Exported for components that need the raw base (download links) ─────

export { API_BASE_URL };