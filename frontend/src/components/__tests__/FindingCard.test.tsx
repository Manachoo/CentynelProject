import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { FindingCard } from "../FindingCard";
import type { AuditFinding } from "@/lib/api";

// `useTranslations` is mocked globally in test-setup.ts so each `t(key)` call
// returns its fully-qualified key ("Namespace.key"); assertions are therefore
// copy-independent. See ReportBody.test.tsx for the same convention.
const finding = (overrides: Partial<AuditFinding> = {}): AuditFinding => ({
  issue_title: "SQL Injection",
  category: "Injection",
  severity: "Critical",
  blast_radius: "Systemic",
  origin: "semgrep",
  agent: "guardian",
  file_path: "src/db.py",
  start_line: 1,
  end_line: 5,
  evidence: "evidence",
  suggested_fix: "use params",
  proof_of_concept: "poc",
  ...overrides,
});

describe("FindingCard", () => {
  it("renders the finding issue title", () => {
    render(<FindingCard f={finding()} index={0} />);
    expect(screen.getByText("SQL Injection")).toBeInTheDocument();
  });

  it("always renders the severity badge", () => {
    render(<FindingCard f={finding({ severity: "Warning" })} index={2} />);
    expect(screen.getByText("Severity.Warning")).toBeInTheDocument();
  });

  it("renders the agent badge when agent is set", () => {
    render(<FindingCard f={finding({ agent: "guardian" })} index={0} />);
    expect(screen.getByText("Agent.guardian")).toBeInTheDocument();
  });

  it("renders the correct agent badge for each specialist", () => {
    const agents = [
      "guardian",
      "hunter",
      "inquisitor",
      "sast_summarizer",
    ] as const;
    for (const agent of agents) {
      const { unmount } = render(<FindingCard f={finding({ agent })} index={0} />);
      expect(screen.getByText(`Agent.${agent}`)).toBeInTheDocument();
      unmount();
    }
  });

  it("renders unknown agent badge when agent is null (legacy scans)", () => {
    render(<FindingCard f={finding({ agent: null })} index={0} />);
    expect(screen.getByText("Agent.unknown")).toBeInTheDocument();
  });

  it("renders unknown agent badge when agent is absent (pre-PR-2 rows)", () => {
    const f: AuditFinding = { ...finding(), agent: undefined };
    render(<FindingCard f={f} index={0} />);
    expect(screen.getByText("Agent.unknown")).toBeInTheDocument();
  });

  it("renders cleanly with unknown agent when origin and blast are also null", () => {
    render(
      <FindingCard
        f={finding({ origin: null, agent: null, blast_radius: null })}
        index={0}
      />,
    );
    expect(screen.getByText("SQL Injection")).toBeInTheDocument();
    expect(screen.getByText("Agent.unknown")).toBeInTheDocument();
  });
});