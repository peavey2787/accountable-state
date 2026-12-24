// Builds every release package twice from the same tree, in separate target directories, and
// fails unless each archive is byte-identical between the two builds. Local paths are remapped, so
// the checkout location cannot leak into a binary either (release-manifest.mjs also scans for it).
// Both copies of a package that differs are kept in target/repro-mismatch/{a,b} for comparison.
//   node scripts/repro-check.mjs
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildPackages, sha256 } from './lib-release.mjs';

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'gv-repro-'));
const build = (label) =>
  buildPackages({ targetDir: path.join(scratch, `${label}-target`), outDir: path.join(scratch, `${label}-out`) }).map(
    (file) => ({ name: path.basename(file), file, hash: sha256(fs.readFileSync(file)) }),
  );

const [first, second] = [build('a'), build('b')];
const differing = first.filter((a, i) => second[i]?.name !== a.name || second[i].hash !== a.hash);
const kept = path.join('target', 'repro-mismatch');
const keep = (label, pkg) => {
  if (!pkg) return;
  fs.mkdirSync(path.join(kept, label), { recursive: true });
  fs.copyFileSync(pkg.file, path.join(kept, label, pkg.name));
};
if (differing.length) {
  console.error(`FAIL: the release packages are not reproducible (both copies kept in ${kept}):`);
  for (const a of differing) {
    const b = second.find(({ name }) => name === a.name);
    console.error(`  ${a.name}\n    ${a.hash}\n    ${b?.hash ?? '(missing)'}`);
    keep('a', a);
    keep('b', b);
  }
}
fs.rmSync(scratch, { recursive: true, force: true });
if (differing.length) process.exit(1);
for (const { name, hash } of first) console.log(`  ${hash}  ${name}`);
console.log(`PASS: two independent builds of ${first.length} release packages are byte-identical`);
