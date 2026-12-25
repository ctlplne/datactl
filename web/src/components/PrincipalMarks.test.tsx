import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { PrincipalMarks } from "./PrincipalMarks";

describe("a reader that datactl cannot look into", () => {
  it("is never shown like an empty group", () => {
    render(<PrincipalMarks p={{ members: "unknown", outside: true }} explain />);
    expect(screen.getByText("Members not known")).toBeInTheDocument();
    expect(screen.getByText("Another organisation")).toBeInTheDocument();
    expect(screen.getByText(/stands for everybody in it/)).toBeInTheDocument();
  });
  it("says nothing about an ordinary account", () => {
    const { container } = render(<PrincipalMarks p={{}} />);
    expect(container).toBeEmptyDOMElement();
  });
});
