// Empties the embedded build directory but keeps README.txt, so that a checkout
// without a console build still compiles (go:embed needs at least one file).
import { readdirSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const dist = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../internal/webui/dist");
for (const name of readdirSync(dist)) {
  if (name === "README.txt") continue;
  rmSync(path.join(dist, name), { recursive: true, force: true });
}
