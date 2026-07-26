import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { ReportBody } from "../ReportBody";
import type {
  AgentDiagnostics,
  AuditFinding,
  ScanSummary,
} from "@/lib/api";

const finding = (overrides: Partial<AuditFinding> = {}): AuditFinding => ({
  issue_title: "SQL Injection",
  category: "Injection",
  severity: "Critical",
  blast_radius: "Systemic",
  origin: "semgrep",
  file_path: "src/db.py",
  start_line: 1,
  end_line: 5,
  evidence: "evidence",
  suggested_fix: "use params",
  proof_of_concept: "poc",
  ...overrides,
});

const summary: ScanSummary = {
  total: 2,
  by_severity: { critical: 1, warning: 1, suggestion: 0 },
};

describe("ReportBody", () => {
  it("renders the repo URL", () => {
    render(
      <ReportBody
        findings={[finding()]}
        summary={summary}
        repoUrl="https://github.com/u/r"
      />,
    );
    expect(screen.getByText("https://github.com/u/r")).toBeInTheDocument();
  });

  it("renders the findings detail heading", () => {
    render(
      <ReportBody
        findings={[finding(), finding({ severity: "Warning" })]}
        summary={summary}
        repoUrl="https://github.com/u/r"
      />,
    );
    expect(screen.getByText("ReportBody.detailsHeading")).toBeInTheDocument();
  });

  it("shows the no-vulnerabilities message when findings is empty", () => {
    render(
      <ReportBody findings={[]} summary={null} repoUrl="https://github.com/u/r" />,
    );
    expect(screen.getByText("ReportBody.empty")).toBeInTheDocument();
  });

  it("renders summary card values from the summary prop", () => {
    render(
      <ReportBody
        findings={[finding()]}
        summary={summary}
        repoUrl="https://github.com/u/r"
      />,
    );
    expect(screen.getByText("ReportBody.total")).toBeInTheDocument();
    expect(screen.getByText("2")).toBeInTheDocument();
  });

  it("groups findings by category", () => {
    render(
      <ReportBody
        findings={[
          finding({ category: "Injection" }),
          finding({ category: "Injection", severity: "Warning" }),
          finding({ category: "Cryptographic Failure", severity: "Warning" }),
        ]}
        summary={null}
        repoUrl="https://github.com/u/r"
      />,
    );
    expect(screen.getByText("ReportBody.category.Injection")).toBeInTheDocument();
    expect(
      screen.getByText("ReportBody.category.Cryptographic Failure"),
    ).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// Per-agent LLM diagnostics — SDD llm-finding-gap, REQ-6 (collapsible section).
// Verifies the wire format from api/models/schemas.py ScanResponse.diagnostics
// renders + hides correctly. Tests assert on fully-qualified i18n keys because
// `useTranslations` is mocked globally in test-setup.ts.
// ---------------------------------------------------------------------------

const diagnosticEntry: AgentDiagnostics = {
  agent: "guardian",
  model: "claude-sonnet-4-20250514",
  provider: "anthropic",
  input_state: {
    code_context_chars: 4200,
    code_context_empty: false,
    heatmap_findings: 12,
    valid_files: 87,
  },
  raw_response_preview: "raw LLM output text preview",
  raw_response_length: 700,
  parse_error: null,
  findings_emitted: 5,
  findings_validated: 3,
  validation_drops: [
    {
      finding_index: 2,
      validator: "_reject_placeholders",
      field: "evidence",
      value_preview: "string",
      finding_preview: "<preview>",
      agent_source: null,
      file_path: null,
      issue_title: null,
    },
  ],
  validation_drops_overflow: 0,
  sast_verdicts: null,
  error: null,
};

describe("ReportBody diagnostics section (REQ-6)", () => {
  it("renders the collapsible diagnostics section when diagnostics is non-empty", () => {
    render(
      <ReportBody
        findings={[finding()]}
        summary={summary}
        repoUrl="https://github.com/u/r"
        diagnostics={[diagnosticEntry]}
      />,
    );

    expect(screen.getByTestId("agent-diagnostics")).toBeInTheDocument();
    expect(screen.getByText("ReportBody.diagnostics.heading")).toBeInTheDocument();
    // agent count badge (uses td("agentCount", {count: 1})). The mock drops args.
    expect(screen.getByText("ReportBody.diagnostics.agentCount")).toBeInTheDocument();
    // Per-agent translations wired up.
    expect(screen.getByText("ReportBody.diagnostics.emitted")).toBeInTheDocument();
    expect(screen.getByText("ReportBody.diagnostics.validated")).toBeInTheDocument();
    expect(screen.getByText("ReportBody.diagnostics.drops")).toBeInTheDocument();
  });

  it("hides the diagnostics section for legacy scans (diagnostics === null)", () => {
    render(
      <ReportBody
        findings={[finding()]}
        summary={summary}
        repoUrl="https://github.com/u/r"
        diagnostics={null}
      />,
    );

    expect(screen.queryByTestId("agent-diagnostics")).not.toBeInTheDocument();
    expect(screen.queryByText("ReportBody.diagnostics.heading")).not.toBeInTheDocument();
  });

  it("hides the diagnostics section when diagnostics is empty array", () => {
    render(
      <ReportBody
        findings={[finding()]}
        summary={summary}
        repoUrl="https://github.com/u/r"
        diagnostics={[]}
      />,
    );

    expect(screen.queryByTestId("agent-diagnostics")).not.toBeInTheDocument();
  });

  it("hides the diagnostics section when the prop is omitted entirely", () => {
    render(
      <ReportBody
        findings={[finding()]}
        summary={summary}
        repoUrl="https://github.com/u/r"
      />,
    );

    expect(screen.queryByTestId("agent-diagnostics")).not.toBeInTheDocument();
  });

  it("renders the SAST verdicts block when sast_verdicts is present", () => {
    const summarizerEntry: AgentDiagnostics = {
      agent: "sast_summarizer",
      sast_verdicts: [
        { finding_index: 0, verdict: "CONFIRMED", reasoning: "Leak of clear-text secrets" },
      ],
      findings_emitted: 1,
      findings_validated: 1,
    };

    render(
      <ReportBody
        findings={[finding()]}
        summary={summary}
        repoUrl="https://github.com/u/r"
        diagnostics={[summarizerEntry]}
      />,
    );

    expect(screen.getByTestId("agent-diagnostics")).toBeInTheDocument();
    expect(screen.getByText("ReportBody.diagnostics.verdicts")).toBeInTheDocument();
  });

  it("shows the agent error badge when an error is recorded", () => {
    const crashed: AgentDiagnostics = {
      agent: "hunter",
      error: "LLM API error",
      findings_emitted: 0,
      findings_validated: 0,
    };

    render(
      <ReportBody
        findings={[finding()]}
        summary={summary}
        repoUrl="https://github.com/u/r"
        diagnostics={[crashed]}
      />,
    );

    expect(screen.getByTestId("agent-diagnostics")).toBeInTheDocument();
    expect(screen.getByText("ReportBody.diagnostics.error")).toBeInTheDocument();
  });

  it("uses the localized AGENT_LABELS map for known agents", () => {
    render(
      <ReportBody
        findings={[]}
        summary={summary}
        repoUrl="https://github.com/u/r"
        diagnostics={[diagnosticEntry]}
      />,
    );

    // "Guardián" is the Spanish label for guardian (hard-coded AGENT_LABELS map).
    expect(screen.getByText("Guardián")).toBeInTheDocument();
  });
});