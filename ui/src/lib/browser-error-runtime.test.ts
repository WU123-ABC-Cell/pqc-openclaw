import { expect, it } from "vitest";
import { formatErrorMessage } from "./browser-error-runtime.ts";

it("preserves browser error context and redacts credentials in nested causes", () => {
  const token = "exampleCredentialValueForTesting";
  const message = formatErrorMessage(
    new Error("Request failed", { cause: new Error(`https://example.test?token=${token}&page=2`) }),
  );
  expect(message).toContain("Request failed");
  expect(message).toContain("example.test?token=");
  expect(message).toContain("&page=2");
  expect(message).not.toContain(token);
});
