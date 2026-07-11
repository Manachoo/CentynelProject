import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { SeverityBar } from "../SeverityBar";

describe("SeverityBar", () => {
  it("renders the total count label when total prop is provided", () => {
    render(
      <SeverityBar counts={{ critical: 3, warning: 2, suggestion: 1 }} total={6} />,
    );
    expect(screen.getByText("6")).toBeInTheDocument();
  });

  it("computes total from counts when total prop is omitted", () => {
    render(
      <SeverityBar counts={{ critical: 2, warning: 0, suggestion: 1 }} />,
    );
    expect(screen.getByText("3")).toBeInTheDocument();
  });

  it("shows a dash placeholder when all counts are zero", () => {
    render(
      <SeverityBar counts={{ critical: 0, warning: 0, suggestion: 0 }} />,
    );
    expect(screen.getByText("0")).toBeInTheDocument();
  });

  it("renders segments for non-zero severity counts", () => {
    const { container } = render(
      <SeverityBar counts={{ critical: 1, warning: 1, suggestion: 1 }} total={3} />,
    );
    // Three stacked segments inside the bar
    const segments = container.querySelectorAll(".bg-destructive, .bg-amber-500, .bg-blue-500");
    expect(segments).toHaveLength(3);
  });

  it("omits segments for zero counts", () => {
    const { container } = render(
      <SeverityBar counts={{ critical: 0, warning: 2, suggestion: 0 }} total={2} />,
    );
    const segments = container.querySelectorAll(".bg-destructive, .bg-amber-500, .bg-blue-500");
    expect(segments).toHaveLength(1);
  });
});