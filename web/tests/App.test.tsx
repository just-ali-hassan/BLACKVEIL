import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { App } from "../src/App.js";

afterEach(() => {
  cleanup();
});

describe("Control Center shell", () => {
  it("renders the top bar KILL button and all 5 navigation routes", () => {
    render(<App />);

    expect(screen.getByText("BLACKVEIL")).toBeTruthy();
    expect(screen.getByRole("button", { name: /KILL/i })).toBeTruthy();

    const expectedRoutes = ["Command Deck", "Traces", "Memory", "Agents", "Safety"];
    for (const label of expectedRoutes) {
      expect(screen.getByRole("button", { name: new RegExp(label, "i") })).toBeTruthy();
    }

    fireEvent.click(screen.getByRole("button", { name: /Traces/i }));
    expect(screen.getByRole("heading", { name: "Traces" })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Collapse navigation rail/i }));
    expect(screen.getByRole("button", { name: /Expand navigation rail/i })).toBeTruthy();
  });
});
