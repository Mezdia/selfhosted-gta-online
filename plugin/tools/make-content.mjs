// Content pipeline: converts the reference seed snapshots and static assets
// into the layout the plugin expects under <root>/content. Run from the repo
// root: node plugin/tools/make-content.mjs [--server-dir server] [--out plugin/content]
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const pluginDir = path.resolve(here, '..');
const repoRoot = path.resolve(pluginDir, '..');

const args = process.argv.slice(2);
const argValue = (name) => {
  const index = args.indexOf(name);
  return index >= 0 && index + 1 < args.length ? args[index + 1] : null;
};
const sourceDir = path.resolve(pluginDir, argValue('--source-dir') ?? 'content-source');
const outDir = path.resolve(pluginDir, argValue('--out') ?? 'content');

function decodeJsonl(sourceName, targetPath) {
  const source = path.join(sourceDir, sourceName);
  if (!fs.existsSync(source)) {
    console.warn(`missing snapshot: ${source} (skipped)`);
    return false;
  }
  const encoded = fs.readFileSync(source, 'ascii').split('\n').filter((line) => line.trim());
  const decoded = encoded.map((line) => Buffer.from(line, 'base64').toString('utf8'));
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  fs.writeFileSync(targetPath, decoded.join('\n') + '\n');
  console.log(`${sourceName}: ${decoded.length} records -> ${targetPath}`);
  return true;
}

function copyStatic(sourceName, targetName) {
  const source = path.join(sourceDir, 'static', sourceName);
  if (!fs.existsSync(source)) {
    console.warn(`missing static file: ${source} (skipped)`);
    return false;
  }
  const target = path.join(outDir, 'static', targetName);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.copyFileSync(source, target);
  const size = fs.statSync(target).size;
  const sha = createHash('sha256').update(fs.readFileSync(target)).digest('hex');
  console.log(`${sourceName} -> static/${targetName} (${size} bytes, sha256 ${sha.slice(0, 16)}...)`);
  return true;
}

fs.mkdirSync(outDir, { recursive: true });

decodeJsonl('stat_lookup.jsonl.b64', path.join(outDir, 'stats', 'stat_lookup.jsonl'));
// Gen9 stats are outside the PS4 runtime scope; decode on demand if ever needed.
copyStatic('tunables02192026.bin', 'tunables02192026.bin');
copyStatic('Heists1.xml', 'Heists1.xml');
copyStatic('Heists2.xml', 'Heists2.xml');
copyStatic('news.json', 'news.json');
copyStatic('check.json', 'check.json');
copyStatic('commerceData.xml', 'commerceData.xml');
copyStatic('ExtraContentManifest.xml', 'ExtraContentManifest.xml');
copyStatic('ps4-commerceData.xml', 'ps4-commerceData.xml');
copyStatic('version_num.xml', 'version_num.xml');

// Mission metadata drives the UGC listing for rstar/verif jobs.
decodeJsonl('mission_metadata.jsonl.b64', path.join(outDir, 'ugc', 'mission_metadata.jsonl'));

console.log('content pipeline done');
