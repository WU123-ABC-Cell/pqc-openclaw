import { formatErrorMessage as formatSharedErrorMessage } from "@openclaw/normalization-core/error-coercion";
import { redactToolDetail } from "./browser-redact.ts";

// Browser bundles cannot load the SDK's Node logging configuration.
export function formatErrorMessage(error: unknown): string {
  return formatSharedErrorMessage(error, { redact: redactToolDetail });
}
