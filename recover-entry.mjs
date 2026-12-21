// Private package entry. No public CLI registration or ambient activation.
import { pathToFileURL } from "node:url";
import { explicit } from "./child/archive-published.mjs";
import { diagnose } from "./child/publication-inspect.mjs";

async function run(args) {
  if (
    process.platform !== "linux" ||
    process.arch !== "x64" ||
    args[0] !== "--enable-linux-x64-pilot"
  ) {
    return { state: "disabled" };
  }
  if (args.length !== 4) {
    return { state: "hold" };
  }
  const [, action, id, ticket] = args;
  switch (action) {
    case "diagnose":
    case "diagnose-cleanup":
      return diagnose(id, ticket, action === "diagnose-cleanup");
    case "inspect":
    case "archive":
      return explicit(action, id, ticket);
    default:
      return { state: "hold" };
  }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const result = await run(process.argv.slice(2)).catch(() => ({ state: "hold" }));
  console.log(JSON.stringify(result));
  process.exitCode = result.state === "disabled" ? 2 : result.state === "hold" ? 1 : 0;
}
