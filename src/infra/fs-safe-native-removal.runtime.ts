import { configureFsSafeNative } from "@openclaw/fs-safe-native-delete/config";
import { root } from "@openclaw/fs-safe-native-delete/root";

// The alias keeps this module's strict mode separate from the host fs-safe defaults.
configureFsSafeNative({ mode: "require" });

export async function prepareWorkspaceRemoval(
  rootDir: string,
  relativePath: string,
): Promise<() => Promise<void>> {
  const workspace = await root(rootDir);
  const admitted = new Error("Native deletion preflight completed.");
  try {
    // fs-safe checks the native capability and source before this callback.
    await workspace.remove(relativePath, {
      assertBeforeMutation: () => {
        throw admitted;
      },
    });
  } catch (error) {
    if (error !== admitted) {
      throw error;
    }
    return async () => {
      await workspace.remove(relativePath);
    };
  }
  throw new Error("Native deletion preflight returned before checking mutation authority.");
}
