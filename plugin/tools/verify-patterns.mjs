import fs from "node:fs";
import { parseArgs } from "node:util";

const { values } = parseArgs({
  options: {
    descriptor: { type: "string" },
    binary: { type: "string" },
    "allow-multi": { type: "boolean", default: false },
  },
});

if (!values.descriptor || !values.binary) {
  console.error("Usage: node verify-patterns.mjs --descriptor <json> --binary <eboot-or-module-dump> [--allow-multi]");
  process.exit(2);
}

const descriptor = JSON.parse(fs.readFileSync(values.descriptor, "utf8"));
const binary = fs.readFileSync(values.binary);

function parsePattern(text) {
  const bytes = [];
  for (const token of text.trim().split(/\s+/)) {
    if (token === "?" || token === "??") {
      bytes.push({ value: 0, mask: 0 });
      continue;
    }
    if (token.length !== 2) throw new Error(`invalid token: ${token}`);
    const nibble = (character) => {
      if (character === "?") return -1;
      const value = Number.parseInt(character, 16);
      if (Number.isNaN(value)) throw new Error(`invalid hex digit: ${character}`);
      return value;
    };
    const high = nibble(token[0]);
    const low = nibble(token[1]);
    bytes.push({
      value: ((high < 0 ? 0 : high) << 4) | (low < 0 ? 0 : low),
      mask: (high < 0 ? 0 : 0xf0) | (low < 0 ? 0 : 0x0f),
    });
  }
  return bytes;
}

function findAll(data, pattern, limit = 64) {
  const matches = [];
  if (pattern.length === 0) return matches;
  for (let offset = 0; offset <= data.length - pattern.length; offset += 1) {
    let matched = true;
    for (let index = 0; index < pattern.length; index += 1) {
      if ((data[offset + index] & pattern[index].mask) !== pattern[index].value) {
        matched = false;
        break;
      }
    }
    if (matched) {
      matches.push(offset);
      if (matches.length >= limit) break;
    }
  }
  return matches;
}

function findAllBytes(data, needle, limit = 64) {
  const matches = [];
  let offset = 0;
  while (matches.length < limit) {
    const found = data.indexOf(needle, offset);
    if (found < 0) break;
    matches.push(found);
    offset = found + 1;
  }
  return matches;
}

function hex(value) {
  return `0x${value.toString(16)}`;
}

let failed = false;
console.log(`descriptor: ${descriptor.appVer} (${descriptor.status || "unknown"})`);
console.log(`binary: ${values.binary} (${binary.length} bytes)`);

if (binary.subarray(0, 4).toString("hex") === "53434500") {
  console.warn("warning: binary looks like a PS4 SELF. Validate against a decrypted module dump for reliable results.");
}

for (const entry of descriptor.patterns ?? []) {
  const pattern = parsePattern(entry.pattern);
  const matches = findAll(binary, pattern);
  console.log(`${entry.name}: ${matches.length} match(es) ${matches.map(hex).join(", ")}`);
  if (matches.length === 0) failed = true;
  if (matches.length > 1 && !values["allow-multi"]) failed = true;
}

for (const entry of descriptor.hostStrings ?? []) {
  const matches = findAllBytes(binary, Buffer.from(entry.find));
  console.log(`host "${entry.find}": ${matches.length} match(es) ${matches.map(hex).join(", ")}`);
}

for (const entry of descriptor.patches ?? []) {
  const find = Buffer.from(entry.find.replace(/\s+/g, ""), "hex");
  const matches = findAllBytes(binary, find);
  console.log(`patch ${entry.name}: ${matches.length} match(es) ${matches.map(hex).join(", ")}`);
  if (matches.length === 0) failed = true;
}

if (descriptor.status !== "validated") {
  console.warn("warning: descriptor is not marked validated; the plugin will refuse to apply it unless allowUnverified is enabled.");
}

process.exit(failed ? 1 : 0);
