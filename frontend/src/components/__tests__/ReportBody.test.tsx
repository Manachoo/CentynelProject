import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { ReportBody } from "../ReportBody";
import type { AuditFinding, ScanSummary } from "@/lib/api";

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