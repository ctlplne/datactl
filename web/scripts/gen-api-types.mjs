// Generates src/lib/api.gen.ts and src/lib/arrays.gen.ts from ../api/openapi.json.
// With --check it writes nothing and fails when a committed file is stale.
//
// The server marks every list as nullable because a Go nil slice encodes as null.
// The console treats a missing list as empty, so the generated types drop the
// null and the client turns a null at a known list property into [] (see
// src/lib/api.ts). That keeps screens free of null checks.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import openapiTS, { astToString } from "openapi-typescript";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const spec = JSON.parse(readFileSync(path.resolve(root, "../api/openapi.json"), "utf8"));

const arrayKeys = new Set();
(function walk(node) {
  if (Array.isArray(node)) return node.forEach(walk);
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node.type) && node.type.includes("array")) node.type = "array";
  if (node.properties) {
    for (const [name, schema] of Object.entries(node.properties)) {
      if (schema && (schema.type === "array" || (Array.isArray(schema.type) && schema.type.includes("array")))) arrayKeys.add(name);
    }
  }
  Object.values(node).forEach(walk);
})(spec);

const header = "// Generated from api/openapi.json by scripts/gen-api-types.mjs. Do not edit.\n";
const files = {
  "src/lib/api.gen.ts": header + astToString(await openapiTS(spec)),
  "src/lib/arrays.gen.ts": header + `export const arrayKeys: ReadonlySet<string> = new Set(${JSON.stringify([...arrayKeys].sort(), null, 2)});\n`,
};

const check = process.argv.includes("--check");
let stale = false;
for (const [rel, text] of Object.entries(files)) {
  const out = path.resolve(root, rel);
  if (check) {
    if (!existsSync(out) || readFileSync(out, "utf8") !== text) {
      console.error(`${rel} is stale. Run: npm run gen:api`);
      stale = true;
    }
  } else {
    writeFileSync(out, text);
    console.log(`wrote ${rel}`);
  }
}
if (check) {
  if (stale) process.exit(1);
  console.log("generated API types are current");
}
