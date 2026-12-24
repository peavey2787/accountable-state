// Builds the release packages from the checked-out tree, reproducibly: the build directory and the
// home directory are remapped out of every binary, Windows links with /Brepro, wasm-opt (a tool
// wasm-pack would download at build time) is not used, and archives are deterministic tars
// stamped with the commit time.
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { filesUnder, writeTar } from './lib-tar.mjs';

const root = process.cwd();
const run = (cmd, args, opts = {}) => execFileSync(cmd, args, { encoding: 'utf8', ...opts }).trim();

export const sha256 = (data) => crypto.createHash('sha256').update(data).digest('hex');

// The workspace version (every crate inherits it).
export function version() {
  const meta = JSON.parse(run('cargo', ['metadata', '--locked', '--no-deps', '--format-version', '1']));
  return meta.packages.find((p) => p.name === 'gv-capi').version;
}

// `native` adds the host's reproducibility flag: MSVC's /Brepro drops timestamps; on macOS the
// debug stabs name each build's object files by path (rustc's temporary directory included), so
// they are stripped (release builds carry no debug info). wasm links with rust-lld.
const NATIVE_LINK = {
  win32: ' -C link-arg=/Brepro',
  darwin: ' -C strip=debuginfo',
};

function reproducibleEnv(targetDir, { native }) {
  const remap = `--remap-path-prefix=${root}=/src --remap-path-prefix=${os.homedir()}=~`;
  const link = native ? (NATIVE_LINK[process.platform] ?? '') : '';
  return { ...process.env, CARGO_TARGET_DIR: targetDir, RUSTFLAGS: remap + link };
}

function capiFiles(targetDir) {
  const release = path.join(targetDir, 'release');
  const lib = {
    win32: ['gv_capi.dll', 'gv_capi.dll.lib'],
    darwin: ['libgv_capi.dylib'],
  }[process.platform] ?? ['libgv_capi.so'];
  return [
    ...lib.map((name) => [`lib/${name}`, path.join(release, name)]),
    ['include/gv_proofs.h', path.join(root, 'adapters', 'c', 'include', 'gv_proofs.h')],
    ['LICENSE', path.join(root, 'LICENSE')],
  ];
}

// Build every package into `outDir` using `targetDir` for compilation; returns the archive paths.
export function buildPackages({ targetDir, outDir }) {
  const ver = version();
  const mtime = Number(process.env.SOURCE_DATE_EPOCH ?? run('git', ['show', '-s', '--format=%ct', 'HEAD']));
  fs.mkdirSync(outDir, { recursive: true });

  execFileSync('cargo', ['build', '--release', '--locked', '-p', 'gv-capi'], {
    env: reproducibleEnv(targetDir, { native: true }),
    stdio: 'inherit' });
  const capi = path.join(outDir, `accountable-state-${ver}-capi-${process.platform}-${process.arch}.tar`);
  writeTar(capi, capiFiles(targetDir).map(([name, file]) => [`accountable-state-${ver}/${name}`, file]), mtime);

  const pkg = path.join(targetDir, 'wasm-pkg');
  fs.rmSync(pkg, { recursive: true, force: true });
  execFileSync('wasm-pack', ['build', 'adapters/wasm', '--release', '--no-opt', '--target', 'web', '--out-dir', pkg], {
    env: reproducibleEnv(targetDir, { native: false }),
    stdio: 'inherit',
  });
  const wasm = path.join(outDir, `accountable-state-${ver}-wasm-web.tar`);
  const wasmFiles = filesUnder(pkg).filter(([name]) => name !== '.gitignore');
  wasmFiles.push(['LICENSE', path.join(root, 'LICENSE')]);
  writeTar(wasm, wasmFiles.map(([name, file]) => [`accountable-state-wasm-${ver}/${name}`, file]), mtime);
  return [capi, wasm];
}
