import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { EmptyHistory } from "../EmptyHistory";

describe("EmptyHistory", () => {
  it("renders an onboarding heading", () => {
    render(<EmptyHistory />);
    expect(
      screen.getByText(/no audit history/i),
    ).toBeInTheDocument();
  });

  it("renders a call-to-action link to the scan form", () => {
    render(<EmptyHistory />);
    const link = screen.getByRole("link", { name: /start your first audit/i });
    expect(link).toHaveAttribute("href", "/");
  });
});