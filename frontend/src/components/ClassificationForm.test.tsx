import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { api } from "../services/api";
import type { Classification, Insights, RiskAssessment } from "../types/api";
import { ClassificationForm } from "./ClassificationForm";

const rule = (criterion_code: string, title: string, status: string) => ({ criterion_code, title, status, weight: 1, reason: "" });
const assessment = {
  website_risk: { contributing_rules: [rule("WEB_10", "Urgent demand", "PRESENT"), rule("WEB_04", "Password", "ABSENT")] },
  payment_risk: { contributing_rules: [] },
} as unknown as RiskAssessment;

function setup(over: Partial<Insights> = {}) {
  const insights = {
    categories: { FAKE_LOAN: "Fake loan website", BENIGN: "Benign website" },
    ai_category: "FAKE_LOAN",
    verification: "Pending",
    classifications: [],
    ...over,
  } as unknown as Insights;
  const onSaved = vi.fn();
  render(<ClassificationForm investigationId="inv-1" insights={insights} assessment={assessment} evidence={[]} onSaved={onSaved} />);
  return { user: userEvent.setup(), onSaved };
}

afterEach(() => vi.restoreAllMocks());

describe("ClassificationForm", () => {
  it("sends the verdict and only the flags the officer checked", async () => {
    const send = vi.spyOn(api, "classify").mockResolvedValue({} as Classification);
    const { user, onSaved } = setup();
    expect(screen.queryByText("Password")).toBeNull();
    await user.clear(screen.getByLabelText("Officer ID"));
    await user.type(screen.getByLabelText("Officer ID"), "officer-01");
    await user.selectOptions(screen.getByLabelText("Urgent demand"), "CONFIRMED");
    await user.type(screen.getByLabelText("Remarks"), "Checked");
    await user.click(screen.getByRole("button", { name: "Save website type" }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(send).toHaveBeenCalledWith("inv-1", {
      officer_id: "officer-01", action: "ACCEPT", category: null, remarks: "Checked", evidence_ids: [], flag_verdicts: { WEB_10: "CONFIRMED" },
    });
  });

  it("offers a notice only after an officer confirmed the type", () => {
    setup();
    expect(screen.queryByRole("button", { name: /Draft notice/ })).toBeNull();
  });

  it("shows notice buttons once confirmed", () => {
    setup({ verification: "Confirmed", classifications: [{ id: "1", action: "ACCEPT", final_category: "FAKE_LOAN", reviewer_id: "o", remarks: "r", reviewed_at: "2026-01-01T00:00:00Z" } as Classification] });
    expect(screen.getAllByRole("button", { name: /Draft notice/ })).toHaveLength(2);
  });

  it("can't accept a suggestion that doesn't exist", () => {
    setup({ ai_category: null });
    expect(screen.queryByRole("option", { name: /Accept/ })).toBeNull();
  });
});
