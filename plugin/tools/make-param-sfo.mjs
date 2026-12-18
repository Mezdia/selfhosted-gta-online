import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";

const { values } = parseArgs({
  options: {
    out: { type: "string" },
    "app-ver": { type: "string", default: "01.57" },
    "title-id": { type: "string", default: "LSOI00001" },
    "content-id": { type: "string", default: "IV0000-LSOI00001_00-LSOPLUGININSTALL" },
    title: { type: "string", default: "Los Santos Online Plugin by Mortysmithir" },
  },
});

if (!values.out) {
  console.error("Usage: node make-param-sfo.mjs --out package/sce_sys/param.sfo");
  process.exit(2);
}

const entries = [
  { key: "APP_TYPE", format: 0x0004, value: Buffer.from([0x01, 0x00, 0x00, 0x00]) },
  { key: "APP_VER", format: 0x0204, value: Buffer.from(`${values["app-ver"]}\0`) },
  { key: "CATEGORY", format: 0x0204, value: Buffer.from("gd\0") },
  { key: "CONTENT_ID", format: 0x0204, value: Buffer.from(`${values["content-id"]}\0`) },
  { key: "FORMAT", format: 0x0204, value: Buffer.from("obs\0") },
  { key: "TITLE", format: 0x0204, value: Buffer.from(`${values.title}\0`) },
  { key: "TITLE_ID", format: 0x0204, value: Buffer.from(`${values["title-id"]}\0`) },
  { key: "VERSION", format: 0x0204, value: Buffer.from("01.00\0") },
].sort((left, right) => left.key.localeCompare(right.key));

const keyTable = Buffer.concat(entries.map((entry) => Buffer.from(`${entry.key}\0`)));
let keyOffset = 0;
const keyOffsets = entries.map((entry) => {
  const offset = keyOffset;
  keyOffset += entry.key.length + 1;
  return offset;
});

const dataTable = Buffer.concat(entries.map((entry) => entry.value));
let dataOffset = 0;
const dataOffsets = entries.map((entry) => {
  const offset = dataOffset;
  dataOffset += entry.value.length;
  return offset;
});

const headerSize = 0x14 + entries.length * 16;
const keyTableOffset = headerSize;
const dataTableOffset = keyTableOffset + keyTable.length;

const header = Buffer.alloc(headerSize);
header.write("\0PSF", 0, "binary");
header.writeUInt32LE(0x00000101, 0x04);
header.writeUInt32LE(keyTableOffset, 0x08);
header.writeUInt32LE(dataTableOffset, 0x0C);
header.writeUInt32LE(entries.length, 0x10);

entries.forEach((entry, index) => {
  const offset = 0x14 + index * 16;
  header.writeUInt16LE(keyOffsets[index], offset);
  header.writeUInt16LE(entry.format, offset + 2);
  header.writeUInt32LE(entry.value.length, offset + 4);
  header.writeUInt32LE(entry.value.length, offset + 8);
  header.writeUInt32LE(dataOffsets[index], offset + 12);
});

const output = Buffer.concat([header, keyTable, dataTable]);
fs.mkdirSync(path.dirname(values.out), { recursive: true });
fs.writeFileSync(values.out, output);
console.log(`wrote ${values.out} (${output.length} bytes)`);
