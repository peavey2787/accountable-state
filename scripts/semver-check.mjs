// API freeze gate (docs/47-API-STABILITY.md): the public Rust API of every published crate must
// stay compatible with the newest release of the same major version, checked by
// cargo-semver-checks against that release's tag. The first release of a major version has no
// baseline; that is reported, never silently passed over.
//   node scripts/semver-check.mjs
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { version } from './lib-release.mjs';

const current = version();
const major = Number(current.split('.')[0]);
if (!(major >= 1)) {
  console.error(`FAIL: version ${current} is below 1.0.0; the API is frozen from 1.0.0 on`);
  process.exit(1);
}

const parse = (tag) => /^v(\d+)\.(\d+)\.(\d+)$/.exec(tag)?.slice(1).map(Number);
const newer = (a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
const releases = execFileSync('git', ['tag', '--list', `v${major}.*`], { encoding: 'utf8' })
  .split('\n')
  .map((tag) => [tag.trim(), parse(tag.trim())])
  .filter(([, v]) => v && newer(v, current.split('.').map(Number)) <= 0)
  .sort(([, a], [, b]) => newer(b, a));

if (releases.length === 0) {
  console.log(`PASS: ${current} is the first ${major}.x release; it becomes the baseline once tagged v${current}`);
  process.exit(0);
}
const [baseline] = releases[0];
// The baseline is exported to a short temporary path: built under target/, its paths outgrow
// MASM's line limit for the assembly in blake3 on Windows.
const root = mkdtempSync(path.join(os.tmpdir(), 'semver-'));
try {
  const archive = execFileSync('git', ['archive', '--format=tar', baseline], { maxBuffer: 1 << 30 });
  execFileSync('tar', ['-x', '-C', root], { input: archive });
  execFileSync('cargo-semver-checks', ['semver-checks', '--workspace', '--baseline-root', root], { stdio: 'inherit' });
} catch {
  console.error(`FAIL: the public API is not semver-compatible with ${baseline}`);
  process.exit(1);
} finally {
  rmSync(root, { recursive: true, force: true });
}
console.log(`PASS: the public API of ${current} is semver-compatible with ${baseline}`);
