import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { ModelView } from "./ModelView";

describe("ModelView", () => {
  it("shows the suggestion as advice, separate from the score", () => {
    render(
      <ModelView
        view={{
          status: "OK",
          model: "qwen2.5:7b",
          website_type: "PAYMENT_PAGE",
          fraud_type: "BANK_KYC_IMPERSONATION",
          confidence: 0.82,
          reasons: ["Asks for a KYC fee"],
        }}
      />,
    );
    expect(screen.getByText("Bank or KYC impersonation")).toBeTruthy();
    expect(screen.getByText("82% confidence")).toBeTruthy();
    expect(screen.getByText("Asks for a KYC fee")).toBeTruthy();
    expect(screen.getByText(/isn't part of the risk score/).textContent).toContain("qwen2.5:7b");
  });

  it("shows what the complaint alleges separately from what the page supports", () => {
    render(
      <ModelView
        view={{ status: "OK", website_type: "INFORMATION_PAGE", fraud_type: "UNCLEAR", confidence: 0.2, complaint_fraud_type: "BANK_KYC_IMPERSONATION" }}
      />,
    );
    expect(screen.getByText("Unclear")).toBeTruthy();
    expect(screen.getByText(/Complaint alleges: Bank or KYC impersonation/)).toBeTruthy();
  });

  it("says why there is no suggestion", () => {
    render(<ModelView view={{ status: "UNAVAILABLE", reason: "The local model took too long to answer." }} />);
    expect(screen.getByText(/took too long/)).toBeTruthy();
    expect(screen.queryByText(/confidence/)).toBeNull();
  });

  it("renders model text as plain text, never as HTML", () => {
    const { container } = render(
      <ModelView view={{ status: "OK", fraud_type: "UNCLEAR", website_type: "OTHER", confidence: 0.1, reasons: ["<img src=x onerror=alert(1)>"] }} />,
    );
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByText("<img src=x onerror=alert(1)>")).toBeTruthy();
  });

  it("shows nothing for old assessments made before the model existed", () => {
    const { container } = render(<ModelView view={null} />);
    expect(container.innerHTML).toBe("");
  });
});
