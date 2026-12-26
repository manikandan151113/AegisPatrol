import { describe, expect, it } from "vitest";
import { defang, formatBytes, formatTime, shortHash } from "./format";

describe("defang", () => {
  it.each([
    ["https://example.com/kyc-update", "hxxps://example[.]com/kyc-update"],
    ["http://pay.bank-verify.example.in/a.b", "hxxp://pay[.]bank-verify[.]example[.]in/a[.]b"],
    ["HTTPS://EXAMPLE.COM", "hxxpS://EXAMPLE[.]COM"],
    ["example.com", "example[.]com"],
    ["sub.example.co.in", "sub[.]example[.]co[.]in"],
  ])("defangs %s", (input, expected) => {
    expect(defang(input)).toBe(expected);
  });

  it("leaves no dot or http scheme that a viewer or chat app could auto-link", () => {
    const out = defang("https://a.b.c.example.test/x.html?y=1.2");
    expect(out).not.toMatch(/https?:\/\//i);
    expect(out).not.toMatch(/[^[]\.[^\]]/);
  });

  it("only rewrites a scheme at the start, not text inside the path", () => {
    expect(defang("example.com/http-docs")).toBe("example[.]com/http-docs");
  });
});

describe("other formatters", () => {
  it("shortens long hashes and keeps short ones", () => {
    expect(shortHash("a".repeat(8) + "b".repeat(48) + "c".repeat(8))).toBe("aaaaaaaa…cccccccc");
    expect(shortHash("abc")).toBe("abc");
  });

  it("formats sizes", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(3 * 1024 * 1024)).toBe("3.0 MB");
  });

  it("never throws on bad timestamps", () => {
    expect(formatTime(null)).toBe("Not recorded");
    expect(formatTime("not-a-date")).toBe("not-a-date");
  });
});
