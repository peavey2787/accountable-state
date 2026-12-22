// Builds the release packages (C ABI library + header, browser WASM package) into a directory.
//   node scripts/package-release.mjs [--out DIR]
// Then `node scripts/release-manifest.mjs --out DIR DIR/*.tar` adds provenance, SBOM and checksums.
import path from 'node:path';
import { buildPackages, sha256 } from './lib-release.mjs';
import fs from 'node:fs';

const argv = process.argv.slice(2);
const outFlag = argv.indexOf('--out');
const outDir = path.resolve(outFlag >= 0 ? argv[outFlag + 1] : 'target/release-dist');
const targetDir = path.resolve('target', 'release-build');

for (const file of buildPackages({ targetDir, outDir })) {
  console.log(`${sha256(fs.readFileSync(file))}  ${path.basename(file)}`);
}
