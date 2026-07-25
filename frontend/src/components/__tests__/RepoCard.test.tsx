import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { RepoCard } from "../RepoCard";

const baseRepo = {
  repoUrl: "https://github.com/user/repo",
  name: "user/repo",
  lastScanDate: "2026-07-10T12:00:00Z",
  totalFindings: 6,
  severityCounts: { critical: 1, warning: 2, suggestion: 3 },
  scanCount: 4,
  modelsUsed: ["gpt-4o", "claude-sonnet"],
  status: "completed" as const,
};

describe("RepoCard", () => {
  it("renders the repo name", () => {
    render(<RepoCard {...baseRepo} onClick={vi.fn()} />);
    expect(screen.getByText("user/repo")).toBeInTheDocument();
  });

  it("renders the scan count badge", () => {
    render(<RepoCard {...baseRepo} onClick={vi.fn()} />);
    expect(screen.getByText("RepoCard.scans")).toBeInTheDocument();
  });

  it("renders each model as a tag", () => {
    render(<RepoCard {...baseRepo} onClick={vi.fn()} />);
    expect(screen.getByText("gpt-4o")).toBeInTheDocument();
    expect(screen.getByText("claude-sonnet")).toBeInTheDocument();
  });

  it("renders the total findings count", () => {
    render(<RepoCard {...baseRepo} onClick={vi.fn()} />);
    expect(screen.getByText("6")).toBeInTheDocument();
  });

  it("invokes onClick when the card is clicked", () => {
    const onClick = vi.fn();
    render(<RepoCard {...baseRepo} onClick={onClick} />);
    fireEvent.click(screen.getByText("user/repo"));
    expect(onClick).toHaveBeenCalledOnce();
  });

  it("renders a status badge", () => {
    render(<RepoCard {...baseRepo} onClick={vi.fn()} />);
    expect(screen.getByText("StatusBadge.label.completed")).toBeInTheDocument();
  });
});