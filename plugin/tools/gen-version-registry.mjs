import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";

const { values } = parseArgs({
  options: {
    "app-ver": { type: "string" },
    "build-id": { type: "string" },
    out: { type: "string" },
    template: { type: "string" },
  },
});

if (!values["app-ver"] || !values.out) {
  console.error("Usage: node gen-version-registry.mjs --app-ver 1.57 --out versions/1.57.json [--build-id <id>] [--template versions/latest.json]");
  process.exit(2);
}

const templatePath = values.template || path.join(import.meta.dirname, "..", "versions", "latest.json");
const template = JSON.parse(fs.readFileSync(templatePath, "utf8"));

const descriptor = {
  ...template,
  appVer: values["app-ver"],
  buildId: values["build-id"] || null,
  status: "needs-validation",
  notes: "Generated skeleton. Validate patterns against the matching decrypted module dump, then set status to validated.",
  patterns: [],
  patches: [],
};

fs.mkdirSync(path.dirname(values.out), { recursive: true });
fs.writeFileSync(values.out, `${JSON.stringify(descriptor, null, 2)}\n`);
console.log(`wrote ${values.out}`);
