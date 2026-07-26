import { describe, it, expect } from "vitest";
import es from "../../../messages/es.json";

// Catalog completeness guard: every namespace required by the migrated
// components/pages must exist and carry its known keys. This catches
// missing translations (which next-intl would otherwise surface only as
// runtime "[missing key]" warnings) and locks down the ICU plural shapes.

const NAMESPACES = [
  "Metadata",
  "Nav",
  "ScanForm",
  "ScansList",
  "ReportView",
  "ReportBody",
  "FindingCard",
  "Severity",
  "Blast",
  "Origin",
  "Agent",
  "RepoCard",
  "SeverityBar",
  "StatusBadge",
  "Downloads",
  "EmptyHistory",
  "ScanTimeline",
  "ConfigsList",
  "ConfigNew",
  "ConfigEdit",
  "ConfigForm",
  "RepoDetail",
  "DiffPage",
] as const;

/** Resolve a dotted key path against the catalog (returns undefined if missing). */
function pick(obj: unknown, path: string): unknown {
  return path.split(".").reduce<unknown>((acc, key) => {
    if (acc && typeof acc === "object" && key in (acc as Record<string, unknown>)) {
      return (acc as Record<string, unknown>)[key];
    }
    return undefined;
  }, obj);
}

describe("es.json catalog", () => {
  it("is a non-empty object", () => {
    expect(es).toBeTruthy();
    expect(typeof es).toBe("object");
    expect(Object.keys(es as object).length).toBeGreaterThan(0);
  });

  it("defines all 23 required top-level namespaces", () => {
    for (const ns of NAMESPACES) {
      expect(es as Record<string, unknown>).toHaveProperty(ns);
      expect(pick(es, ns)).toBeTruthy();
    }
  });

  it("has no empty namespace", () => {
    for (const ns of NAMESPACES) {
      const value = pick(es, ns);
      expect(typeof value).toBe("object");
      expect(Object.keys(value as object).length).toBeGreaterThan(0);
    }
  });

  // Representative required keys per namespace — covers every component + page.
  const requiredKeys = [
    "Metadata.title",
    "Metadata.description",
    "Nav.newScan",
    "Nav.history",
    "Nav.configs",
    "Nav.about",
    "Nav.version",
    "ScanForm.heading",
    "ScanForm.subtitle",
    "ScanForm.loading",
    "ScanForm.repoLabel",
    "ScanForm.repoPlaceholder",
    "ScanForm.checkingProfiles",
    "ScanForm.profileMatched",
    "ScanForm.profileProvider",
    "ScanForm.profileModel",
    "ScanForm.profileGraphify",
    "ScanForm.defaultModel",
    "ScanForm.on",
    "ScanForm.off",
    "ScanForm.profileDefaultsHint",
    "ScanForm.providerLabel",
    "ScanForm.modelLabel",
    "ScanForm.modelPlaceholder",
    "ScanForm.apiKeyLabel",
    "ScanForm.apiKeyPlaceholder",
    "ScanForm.apiKeyHint",
    "ScanForm.graphifyLabel",
    "ScanForm.submit",
    "ScanForm.submitting",
    "ScanForm.errors.scanStartFailed",
    "ScansList.title",
    "ScansList.newScan",
    "ScansList.autoRefresh",
    "ScansList.loading",
    "ReportView.title",
    "ReportView.back",
    "ReportView.loading",
    "ReportView.notFound",
    "ReportBody.total",
    "ReportBody.critical",
    "ReportBody.warning",
    "ReportBody.suggestion",
    "ReportBody.sastSources",
    "ReportBody.detailsHeading",
    "ReportBody.empty",
    "ReportBody.findingsNoun",
    "ReportBody.category.Injection",
    "ReportBody.category.Broken Access Control",
    "ReportBody.category.Cryptographic Failure",
    "ReportBody.category.Data Leak",
    "ReportBody.category.Race Condition",
    "ReportBody.category.Trust Boundary",
    "ReportBody.category.Dependency Vulnerability",
    // SDD llm-finding-gap — REQ-6 diagnostics section keys must stay pinned.
    "ReportBody.diagnostics.heading",
    "ReportBody.diagnostics.agentCount",
    "ReportBody.diagnostics.model",
    "ReportBody.diagnostics.provider",
    "ReportBody.diagnostics.input",
    "ReportBody.diagnostics.inputChars",
    "ReportBody.diagnostics.inputEmpty",
    "ReportBody.diagnostics.inputHeatmap",
    "ReportBody.diagnostics.inputFiles",
    "ReportBody.diagnostics.emitted",
    "ReportBody.diagnostics.validated",
    "ReportBody.diagnostics.emittedCount",
    "ReportBody.diagnostics.validatedCount",
    "ReportBody.diagnostics.drops",
    "ReportBody.diagnostics.dropsEmpty",
    "ReportBody.diagnostics.dropValidator",
    "ReportBody.diagnostics.dropField",
    "ReportBody.diagnostics.dropValue",
    "ReportBody.diagnostics.dropPreview",
    "ReportBody.diagnostics.overflow",
    "ReportBody.diagnostics.verdicts",
    "ReportBody.diagnostics.verdictIndex",
    "ReportBody.diagnostics.verdictVerdict",
    "ReportBody.diagnostics.verdictReasoning",
    "ReportBody.diagnostics.error",
    "ReportBody.diagnostics.parseError",
    "ReportBody.diagnostics.rawPreview",
    "FindingCard.target",
    "FindingCard.dataFlow",
    "FindingCard.proof",
    "Severity.Critical",
    "Severity.Warning",
    "Severity.Suggestion",
    "Blast.Systemic",
    "Blast.Modular",
    "Blast.Isolated",
    "Origin.semgrep",
    "Origin.gitleaks",
    "Origin.trivy",
    "Agent.guardian",
    "Agent.hunter",
    "Agent.inquisitor",
    "Agent.sast_summarizer",
    "Agent.unknown",
    "RepoCard.scans",
    "SeverityBar.criticalShort",
    "StatusBadge.label.pending",
    "StatusBadge.label.running",
    "StatusBadge.label.completed",
    "StatusBadge.label.failed",
    "Downloads.json",
    "Downloads.markdown",
    "Downloads.pdf",
    "EmptyHistory.title",
    "EmptyHistory.description",
    "EmptyHistory.cta",
    "ScanTimeline.empty",
    "ConfigsList.title",
    "ConfigsList.newProfile",
    "ConfigsList.intro",
    "ConfigsList.on",
    "ConfigsList.off",
    "ConfigsList.empty",
    "ConfigsList.emptyCta",
    "ConfigsList.edit",
    "ConfigsList.delete",
    "ConfigsList.deleting",
    "ConfigsList.loading",
    "ConfigsList.deleteConfirm",
    "ConfigsList.table.name",
    "ConfigsList.table.repository",
    "ConfigsList.table.providerModel",
    "ConfigsList.table.graphify",
    "ConfigsList.table.actions",
    "ConfigsList.errors.loadFailed",
    "ConfigsList.errors.deleteFailed",
    "ConfigNew.title",
    "ConfigNew.back",
    "ConfigNew.primaryLabel",
    "ConfigNew.secondaryLabel",
    "ConfigNew.secondaryHint",
    "ConfigNew.errors.saveFailed",
    "ConfigEdit.title",
    "ConfigEdit.back",
    "ConfigEdit.primaryLabel",
    "ConfigEdit.deleteLabel",
    "ConfigEdit.deleting",
    "ConfigEdit.loading",
    "ConfigEdit.notFound",
    "ConfigEdit.deleteConfirm",
    "ConfigEdit.errors.loadFailed",
    "ConfigEdit.errors.saveFailed",
    "ConfigEdit.errors.deleteFailed",
    "ConfigForm.nameLabel",
    "ConfigForm.namePlaceholder",
    "ConfigForm.repoLabel",
    "ConfigForm.repoPlaceholder",
    "ConfigForm.repoHint",
    "ConfigForm.providerLabel",
    "ConfigForm.modelLabel",
    "ConfigForm.modelPlaceholder",
    "ConfigForm.apiKeyLabel",
    "ConfigForm.apiKeyPlaceholder",
    "ConfigForm.graphifyLabel",
    "ConfigForm.saving",
    "RepoDetail.title",
    "RepoDetail.latest",
    "RepoDetail.history",
    "RepoDetail.loading",
    "RepoDetail.invalidSlug",
    "RepoDetail.loadFailed",
    "RepoDetail.notFound",
    "RepoDetail.noScans",
    "RepoDetail.back",
    "RepoDetail.backToScans",
    "DiffPage.title",
    "DiffPage.comparing",
    "DiffPage.back",
    "DiffPage.missingCompare",
    "DiffPage.repoMismatch",
    "DiffPage.noData",
    "DiffPage.loading",
    "DiffPage.stat.new",
    "DiffPage.stat.resolved",
    "DiffPage.stat.persisted",
    "DiffPage.section.new.title",
    "DiffPage.section.new.empty",
    "DiffPage.section.resolved.title",
    "DiffPage.section.resolved.empty",
    "DiffPage.section.persisted.title",
    "DiffPage.section.persisted.empty",
    "DiffPage.errors.loadFailed",
  ];

  it("contains every required translation key", () => {
    const missing = requiredKeys.filter((key) => pick(es, key) === undefined);
    expect(missing, `Missing keys: ${missing.join(", ")}`).toEqual([]);
  });

  it("uses ICU plural syntax for count-based messages", () => {
    const scans = pick(es, "RepoCard.scans") as string;
    const noun = pick(es, "ReportBody.findingsNoun") as string;
    expect(scans).toMatch(/\{count,\s*plural,/);
    expect(noun).toMatch(/\{count,\s*plural,/);
    // The badge plural embeds the count; the report noun is label-only.
    expect(scans).toContain("#");
  });

  it("keeps the URL placeholder and provider names untranslated", () => {
    expect(pick(es, "ScanForm.repoPlaceholder")).toBe("https://github.com/user/repo");
    expect(pick(es, "ConfigForm.repoPlaceholder")).toBe("https://github.com/user/repo");
    // Provider options live only in component code (proper nouns), not the catalog.
  });

  it("keeps the Graphify and model identifiers as proper nouns", () => {
    expect(pick(es, "ConfigForm.graphifyLabel")).toContain("Graphify");
    expect(pick(es, "ScanForm.modelPlaceholder")).toContain("anthropic/claude");
  });

  it("interpolates dynamic values via ICU placeholders, not template literals", () => {
    expect(pick(es, "ScansList.autoRefresh")).toContain("{seconds}");
    expect(pick(es, "ReportBody.detailsHeading")).toContain("{count}");
    expect(pick(es, "RepoDetail.history")).toContain("{count}");
    expect(pick(es, "DiffPage.comparing")).toContain("{newer}");
    expect(pick(es, "DiffPage.comparing")).toContain("{baseline}");
    expect(pick(es, "ConfigsList.deleteConfirm")).toContain("{name}");
  });
});