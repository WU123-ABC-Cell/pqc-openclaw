/** Resolve an HTTPS archive whose published bytes match the locally built llama-cpp artifact. */
export function resolveLlamaCppNpmRuntimeUrl(params: {
  repoRoot: string;
  archive?: string;
  runtimeUrl?: string;
}): Promise<string>;
