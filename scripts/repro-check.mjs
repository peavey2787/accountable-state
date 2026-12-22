// Builds every release package twice from the same tree, in separate target directories, and
// fails unless each archive is byte-identical between the two builds. Local paths are remapped, so
// the checkout location cannot leak into a binary either (release-manifest.mjs also scans for it).
//   node scripts/repro-check.mjs
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildPackages, sha256 } from './lib-release.mjs';

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'gv-repro-'));
const build = (label) =>
  buildPackages({ targetDir: path.join(scratch, `${label}-target`), outDir: path.join(scratch, `${label}-out`) }).map(
    (file) => [path.basename(file), sha256(fs.readFileSync(file))],
  );

const [first, second] = [build('a'), build('b')];
fs.rmSync(scratch, { recursive: true, force: true });
const differing = first.filter(([name, hash], i) => second[i]?.[0] !== name || second[i][1] !== hash);
if (differing.length) {
  console.error('FAIL: the release packages are not reproducible:');
  for (const [name, hash] of differing) {
    console.error(`  ${name}\n    ${hash}\n    ${second.find(([n]) => n === name)?.[1] ?? '(missing)'}`);
  }
  process.exit(1);
}
for (const [name, hash] of first) console.log(`  ${hash}  ${name}`);
console.log(`PASS: two independent builds of ${first.length} release packages are byte-identical`);
