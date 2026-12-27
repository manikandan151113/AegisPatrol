import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ReviewForm } from "./ReviewForm";
import { api, ApiError, signOut } from "../services/api";
import type { Review, RiskAssessment } from "../types/api";

const isDisabled = (el: HTMLElement) => (el as HTMLInputElement).disabled;
const isChecked = (el: HTMLElement) => (el as HTMLInputElement).checked;
const valueOf = (el: HTMLElement) => (el as HTMLInputElement).value;

const assessment = {
  risk_assessment_id: "ra-1",
  investigation_id: "inv-1",
} as RiskAssessment;

function setup() {
  const onSubmitted = vi.fn();
  const user = userEvent.setup();
  render(<ReviewForm investigationId="inv-1" assessment={assessment} onSubmitted={onSubmitted} />);
  return {
    user,
    onSubmitted,
    officer: screen.getByLabelText("Officer ID"),
    rationale: screen.getByLabelText("Reason for this decision"),
    official: screen.getByRole("checkbox", { name: /Approve official action/ }),
    submit: () => screen.getByRole("button", { name: /Save decision|Approve official action|Saving/ }),
  };
}

const saved = { review_id: "r-1" } as Review;

afterEach(() => signOut());

describe("ReviewForm", () => {
  it("can't be submitted until officer ID and reason are filled in", async () => {
    const f = setup();
    expect(isDisabled(f.submit())).toBe(true);
    await f.user.type(f.officer, "officer-01");
    expect(isDisabled(f.submit())).toBe(true);
    await f.user.type(f.rationale, "   ");
    expect(isDisabled(f.submit())).toBe(true);
    await f.user.type(f.rationale, "Screenshot shows fake KYC page");
    expect(isDisabled(f.submit())).toBe(false);
  });

  it("only allows official action with escalation, and clears it when the decision changes", async () => {
    const f = setup();
    expect(isDisabled(f.official)).toBe(true);
    await f.user.click(screen.getByLabelText(/Approve escalation/));
    expect(isDisabled(f.official)).toBe(false);
    await f.user.click(f.official);
    expect(isChecked(f.official)).toBe(true);
    await f.user.click(screen.getByLabelText(/Put on hold/));
    expect(isChecked(f.official)).toBe(false);
    expect(isDisabled(f.official)).toBe(true);
  });

  it("sends a trimmed review and reports success", async () => {
    const spy = vi.spyOn(api, "submitReview").mockResolvedValue(saved);
    const f = setup();
    await f.user.type(f.officer, "officer 01");
    expect((f.officer as HTMLInputElement).checkValidity()).toBe(false); // browser blocks spaces in IDs
    await f.user.clear(f.officer);
    await f.user.type(f.officer, "officer-01");
    await f.user.click(screen.getByLabelText(/Approve escalation/));
    await f.user.click(f.official);
    await f.user.type(f.rationale, "  Evidence verified  ");
    expect((f.submit()).textContent).toContain("Approve official action");
    await f.user.click(f.submit());

    await waitFor(() => expect(f.onSubmitted).toHaveBeenCalledOnce());
    expect(spy).toHaveBeenCalledWith({
      investigation_id: "inv-1",
      risk_assessment_id: "ra-1",
      reviewer_id: "officer-01",
      decision: "APPROVE_ESCALATION",
      rationale: "Evidence verified",
      approved_official_action: true,
    });
    expect(valueOf(f.rationale)).toBe("");
    expect(localStorage.getItem("aegispatrol.officerId")).toBe("officer-01");
  });

  it("shows the server's reason when the review is refused and keeps the text", async () => {
    vi.spyOn(api, "submitReview").mockRejectedValue(
      new ApiError(409, "EVIDENCE_NOT_VERIFIED", "Evidence failed verification.", [
        { field: "evidence", reason: "1 file changed since capture." },
      ]),
    );
    const f = setup();
    await f.user.type(f.officer, "officer-01");
    await f.user.type(f.rationale, "Escalate");
    await f.user.click(f.submit());

    expect((await screen.findByRole("alert")).textContent).toContain(
      "Evidence failed verification. 1 file changed since capture.",
    );
    expect(f.onSubmitted).not.toHaveBeenCalled();
    expect(valueOf(f.rationale)).toBe("Escalate");
    expect(isDisabled(f.submit())).toBe(false);
  });

  it("submits once even if the officer double-clicks", async () => {
    let finish!: (r: Review) => void;
    const spy = vi.spyOn(api, "submitReview").mockReturnValue(new Promise<Review>((r) => (finish = r)));
    const f = setup();
    await f.user.type(f.officer, "officer-01");
    await f.user.type(f.rationale, "Hold for now");
    await f.user.dblClick(f.submit());
    expect((f.submit()).textContent).toContain("Saving…");
    expect(isDisabled(f.submit())).toBe(true);
    finish(saved);
    await waitFor(() => expect(f.onSubmitted).toHaveBeenCalledOnce());
    expect(spy).toHaveBeenCalledOnce();
  });

  it("locks the officer ID to the signed-in officer", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ token: "t.s", officer_id: "officer-07", expires_at: Date.now() / 1000 + 3600 }), {
        status: 200,
      }),
    );
    await api.signIn("officer-07", "pw");
    const spy = vi.spyOn(api, "submitReview").mockResolvedValue(saved);
    const f = setup();
    expect(valueOf(f.officer)).toBe("officer-07");
    expect((f.officer as HTMLInputElement).readOnly).toBe(true);
    await f.user.type(f.rationale, "Hold");
    await f.user.click(f.submit());
    await waitFor(() => expect(spy).toHaveBeenCalledOnce());
    expect(spy.mock.calls[0][0].reviewer_id).toBe("officer-07");
    signOut();
  });

  it("still saves when the browser blocks storage", async () => {
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("blocked", "SecurityError");
    });
    const spy = vi.spyOn(api, "submitReview").mockResolvedValue(saved);
    const f = setup();
    await f.user.type(f.officer, "officer-01");
    await f.user.type(f.rationale, "Dismiss, legitimate site");
    await f.user.click(f.submit());
    await waitFor(() => expect(f.onSubmitted).toHaveBeenCalledOnce());
    expect(spy).toHaveBeenCalledOnce();
  });
});
