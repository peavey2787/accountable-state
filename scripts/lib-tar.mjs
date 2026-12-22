// Deterministic POSIX ustar archives: entries sorted by path, owner 0:0, fixed mode and mtime, so
// the same files always give the same bytes (unlike a system tar, which records the builder).
import fs from 'node:fs';
import path from 'node:path';

const BLOCK = 512;

function field(buf, offset, length, value) {
  buf.write(value, offset, length, 'utf8');
}
function octal(buf, offset, length, value) {
  field(buf, offset, length, value.toString(8).padStart(length - 1, '0') + '\0');
}

function header(name, size, mode, mtime) {
  if (Buffer.byteLength(name) > 100) throw new Error(`tar entry name too long: ${name}`);
  const h = Buffer.alloc(BLOCK);
  field(h, 0, 100, name);
  octal(h, 100, 8, mode);
  octal(h, 108, 8, 0);
  octal(h, 116, 8, 0);
  octal(h, 124, 12, size);
  octal(h, 136, 12, mtime);
  h.fill(' ', 148, 156);
  field(h, 156, 1, '0');
  field(h, 257, 6, 'ustar\0');
  field(h, 263, 2, '00');
  let sum = 0;
  for (const byte of h) sum += byte;
  field(h, 148, 8, sum.toString(8).padStart(6, '0') + '\0 ');
  return h;
}

// Write `entries` ([archive path, file on disk]) to `out` as a deterministic tar.
export function writeTar(out, entries, mtime) {
  const parts = [];
  for (const [name, file] of [...entries].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const data = fs.readFileSync(file);
    const mode = (fs.statSync(file).mode & 0o111) !== 0 ? 0o755 : 0o644;
    parts.push(header(name, data.length, mode, mtime), data, Buffer.alloc((BLOCK - (data.length % BLOCK)) % BLOCK));
  }
  parts.push(Buffer.alloc(2 * BLOCK));
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, Buffer.concat(parts));
}

// Every file under `dir`, as [path relative to dir with forward slashes, absolute path].
export function filesUnder(dir) {
  const found = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      for (const [rel, abs] of filesUnder(full)) found.push([`${entry.name}/${rel}`, abs]);
    } else if (entry.isFile()) {
      found.push([entry.name, full]);
    }
  }
  return found;
}
