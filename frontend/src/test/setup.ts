import { afterEach } from "vitest";
import { cleanup } from "@testing-library/react";

afterEach(() => {
  cleanup();
  try {
    localStorage.clear();
  } catch {
    /* some tests make storage throw on purpose */
  }
});
