import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, currentOfficer, onSignedOut, signOut } from "./api";

function reply(status: number, body: unknown, type = "application/json") {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  return Promise.resolve(new Response(text, { status, headers: { "Content-Type": type } }));
}

const future = () => Math.floor(Date.now() / 1000) + 3600;

afterEach(() => signOut());

describe("officer session", () => {
  it("sends the token on every request after sign-in", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementationOnce(() => reply(200, { token: "tok.sig", officer_id: "officer-01", expires_at: future() }))
      .mockImplementationOnce(() => reply(200, []));

    expect(await api.signIn("officer-01", "pw")).toBe("officer-01");
    expect(currentOfficer()).toBe("officer-01");
    await api.listCases();

    const headers = new Headers(fetchMock.mock.calls[1][1]?.headers);
    expect(headers.get("Authorization")).toBe("Bearer tok.sig");
    expect(fetchMock.mock.calls[1][1]?.credentials).toBe("omit");
  });

  it("signs the officer out when the server says the session expired", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockImplementationOnce(() => reply(200, { token: "t.s", officer_id: "officer-01", expires_at: future() }))
      .mockImplementationOnce(() =>
        reply(401, { error: { code: "SIGN_IN_REQUIRED", message: "Sign in to continue.", details: [] } }),
      );
    const listener = vi.fn();
    const off = onSignedOut(listener);
    await api.signIn("officer-01", "pw");

    await expect(api.listCases()).rejects.toBeInstanceOf(ApiError);
    expect(listener).toHaveBeenCalledOnce();
    expect(currentOfficer()).toBeNull();
    off();
  });

  it("keeps a wrong-password error on screen without signing anyone in", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementationOnce(() =>
      reply(401, { error: { code: "INVALID_CREDENTIALS", message: "Officer ID or password is wrong.", details: [] } }),
    );
    await expect(api.signIn("officer-01", "bad")).rejects.toMatchObject({ code: "INVALID_CREDENTIALS" });
    expect(currentOfficer()).toBeNull();
  });

  it("ignores an expired stored session", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementationOnce(() =>
      reply(200, { token: "t.s", officer_id: "officer-01", expires_at: Math.floor(Date.now() / 1000) - 5 }),
    );
    await api.signIn("officer-01", "pw");
    expect(currentOfficer()).toBeNull();
  });
});

describe("screenshots", () => {
  it("refuses anything that isn't a PNG", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementationOnce(() => reply(200, "<html>", "text/html"));
    await expect(api.screenshotObjectUrl("ev-1")).rejects.toMatchObject({ code: "NOT_AN_IMAGE" });
  });
});
