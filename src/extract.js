import { gunzipSync, inflateRawSync } from 'node:zlib';
import { basename } from 'node:path';

// Minimal readers for the two archive formats the pinned tools ship in.
// Each returns the bytes of the first entry whose file name equals `name`.

export function fromTarGz(buf, name) {
  const tar = gunzipSync(buf);
  let longName = null;
  for (let off = 0; off + 512 <= tar.length; ) {
    const header = tar.subarray(off, off + 512);
    if (header.every((b) => b === 0)) break;
    const field = (start, len) => header.subarray(start, start + len).toString('utf8').replace(/\0.*$/s, '');
    const size = parseInt(field(124, 12).trim() || '0', 8);
    const type = field(156, 1);
    const data = tar.subarray(off + 512, off + 512 + size);
    let path = longName ?? (field(345, 155) ? `${field(345, 155)}/${field(0, 100)}` : field(0, 100));
    longName = null;
    if (type === 'L') longName = data.toString('utf8').replace(/\0.*$/s, '');
    else if ((type === '0' || type === '') && basename(path) === name) return Buffer.from(data);
    off += 512 + Math.ceil(size / 512) * 512;
  }
  throw new Error(`${name} not found in archive`);
}

export function fromZip(buf, name) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65_557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('not a zip file');
  const count = buf.readUInt16LE(eocd + 10);
  let off = buf.readUInt32LE(eocd + 16);
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(off) !== 0x02014b50) throw new Error('bad zip central directory');
    const method = buf.readUInt16LE(off + 10);
    const compSize = buf.readUInt32LE(off + 20);
    const nameLen = buf.readUInt16LE(off + 28);
    const extraLen = buf.readUInt16LE(off + 30);
    const commentLen = buf.readUInt16LE(off + 32);
    const local = buf.readUInt32LE(off + 42);
    const path = buf.subarray(off + 46, off + 46 + nameLen).toString('utf8');
    if (basename(path) === name) {
      const start = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
      const data = buf.subarray(start, start + compSize);
      if (method === 0) return Buffer.from(data);
      if (method === 8) return inflateRawSync(data);
      throw new Error(`unsupported zip compression method ${method}`);
    }
    off += 46 + nameLen + extraLen + commentLen;
  }
  throw new Error(`${name} not found in archive`);
}

// Whole-folder reader for tools that ship as a folder (testssl.sh). Returns [{ path, mode, data }] in memory, so the
// content can be checked against the pinned hash before anything is written to disk.
// Only plain files and folders are accepted; an entry that would land outside the target is an error.
// skipSymlinks: leave symbolic links out (the pin says so for a tool whose archive has one it does not need);
// otherwise a link is an error, like any entry that is not a plain file or folder.
export function treeFromTarGz(buf, strip = 1, { skipSymlinks = false } = {}) {
  const tar = gunzipSync(buf);
  const files = [];
  let longName = null;
  for (let off = 0; off + 512 <= tar.length; ) {
    const header = tar.subarray(off, off + 512);
    if (header.every((b) => b === 0)) break;
    const field = (start, len) => header.subarray(start, start + len).toString('utf8').replace(/\0.*$/s, '');
    const size = parseInt(field(124, 12).trim() || '0', 8);
    const type = field(156, 1);
    const data = tar.subarray(off + 512, off + 512 + size);
    const rawPath = longName ?? (field(345, 155) ? `${field(345, 155)}/${field(0, 100)}` : field(0, 100));
    longName = null;
    if (type === 'L') longName = data.toString('utf8').replace(/\0.*$/s, '');
    else if (type === '0' || type === '') {
      const parts = rawPath.split('/').filter(Boolean).slice(strip);
      if (parts.some((p) => p === '..' || p === '.') || rawPath.startsWith('/') || rawPath.includes('\\')) {
        throw new Error(`unsafe path in archive: ${rawPath}`);
      }
      if (parts.length) files.push({ path: parts.join('/'), mode: parseInt(field(100, 8).trim() || '644', 8) & 0o777, data: Buffer.from(data) });
    } else if (type === '2' && skipSymlinks) {
      // left out on purpose
    } else if (!['5', 'g', 'x'].includes(type)) {
      throw new Error(`unsupported entry type "${type}" in archive: ${rawPath}`);
    }
    off += 512 + Math.ceil(size / 512) * 512;
  }
  return files;
}

// Whole-folder reader for a zip (the KICS query pack). Same rules as treeFromTarGz: plain files only, no entry that
// would land outside the target. Zip keeps no Unix mode we rely on, so files are 0644.
export function treeFromZip(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65_557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('not a zip file');
  const count = buf.readUInt16LE(eocd + 10);
  let off = buf.readUInt32LE(eocd + 16);
  const files = [];
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(off) !== 0x02014b50) throw new Error('bad zip central directory');
    const method = buf.readUInt16LE(off + 10);
    const compSize = buf.readUInt32LE(off + 20);
    const nameLen = buf.readUInt16LE(off + 28);
    const extraLen = buf.readUInt16LE(off + 30);
    const commentLen = buf.readUInt16LE(off + 32);
    const local = buf.readUInt32LE(off + 42);
    const path = buf.subarray(off + 46, off + 46 + nameLen).toString('utf8');
    off += 46 + nameLen + extraLen + commentLen;
    if (path.endsWith('/')) continue;
    const parts = path.split('/');
    if (path.startsWith('/') || path.includes('\\') || parts.some((p) => p === '..' || p === '.' || p === '')) {
      throw new Error(`unsafe path in archive: ${path}`);
    }
    const start = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
    const data = buf.subarray(start, start + compSize);
    if (method !== 0 && method !== 8) throw new Error(`unsupported zip compression method ${method}`);
    files.push({ path, mode: 0o644, data: method === 0 ? Buffer.from(data) : inflateRawSync(data) });
  }
  return files;
}
