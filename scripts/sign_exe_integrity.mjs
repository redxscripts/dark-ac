#!/usr/bin/env node
// DARK AC executable self-integrity guard.
//
// Signing (default):
//   1. Scrubs the CodeView PDB path text (RSDS ... "*.pdb") from the exe.
//   2. Locates the embedded guard slot (magic "DKAC-GUARD-v1\0\0\0" followed by a
//      32-byte tag) inside the .dkguard section.
//   3. Computes SHA-256(guardKey || exe-with-tag-zeroed-and-.rsrc-zeroed) and
//      writes the 32-byte tag into the slot.
//
// Verification (--verify): recomputes the digest and compares it with the tag.
// The algorithm MUST stay identical to crates/darkac-windows/src/selfguard.rs.
//
// Usage:
//   node scripts/sign_exe_integrity.mjs [exePath]
//   node scripts/sign_exe_integrity.mjs --verify [exePath]

import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const MAGIC = Buffer.from('DKAC-GUARD-v1\0\0\0', 'latin1');
const TAG_LEN = 32;

function guardKey() {
  const k = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    const a = ((i * 73 + 19) & 0xff) >>> 0;
    const b = ((i * 29 + 0x3c) & 0xff) >>> 0;
    k[i] = (a ^ 0xa7 ^ b) & 0xff;
  }
  return k;
}

function locateTagOffset(buf) {
  const first = buf.indexOf(MAGIC);
  if (first < 0) return -1;
  if (buf.indexOf(MAGIC, first + 1) !== -1) return -1; // ambiguous
  return first + MAGIC.length;
}

function parseSections(buf) {
  if (buf.length < 0x40 || buf.readUInt16LE(0) !== 0x5a4d) return [];
  const pe = buf.readUInt32LE(0x3c);
  const coff = pe + 4;
  const num = buf.readUInt16LE(coff + 2);
  const optSize = buf.readUInt16LE(coff + 16);
  const secTable = coff + 20 + optSize;
  const out = [];
  for (let i = 0; i < num; i++) {
    const o = secTable + i * 40;
    if (o + 40 > buf.length) break;
    const name = buf.subarray(o, o + 8).toString('latin1').replace(/\0.*$/, '');
    out.push({
      name,
      virtualSize: buf.readUInt32LE(o + 8),
      virtualAddress: buf.readUInt32LE(o + 12),
      rawSize: buf.readUInt32LE(o + 16),
      rawPtr: buf.readUInt32LE(o + 20),
    });
  }
  return out;
}

function computeTag(buf) {
  const tagOff = locateTagOffset(buf);
  if (tagOff < 0 || tagOff + TAG_LEN > buf.length) throw new Error('guard slot magic not found or ambiguous');
  const work = Buffer.from(buf);
  work.fill(0, tagOff, tagOff + TAG_LEN);
  const rsrc = parseSections(buf).find((s) => s.name.startsWith('.rsrc'));
  if (rsrc) {
    const start = Math.min(rsrc.rawPtr, work.length);
    const end = Math.min(rsrc.rawPtr + rsrc.rawSize, work.length);
    work.fill(0, start, end);
  }
  const h = crypto.createHash('sha256');
  h.update(guardKey());
  h.update(work);
  return { tag: h.digest(), tagOff };
}

function scrubPdbPaths(buf) {
  let changed = 0;
  let idx = 0;
  while ((idx = buf.indexOf('RSDS', idx)) !== -1) {
    const pathStart = idx + 24; // RSDS(4) + GUID(16) + age(4)
    if (pathStart < buf.length) {
      let end = pathStart;
      while (end < buf.length && buf[end] !== 0 && end - pathStart < 260) end++;
      const text = buf.subarray(pathStart, end).toString('latin1');
      if (/\.pdb$/i.test(text)) {
        buf.fill(0, pathStart, end);
        changed++;
      }
    }
    idx += 4;
  }
  return changed;
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

const args = process.argv.slice(2);
const verifyOnly = args.includes('--verify');
const explicit = args.find((a) => !a.startsWith('--'));
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const candidates = explicit
  ? [path.resolve(process.cwd(), explicit), path.resolve(root, explicit)]
  : [
      path.join(root, 'target', 'release', 'darkac-app.exe'),
      path.join(root, 'src-tauri', 'target', 'release', 'darkac-app.exe'),
    ];
const exePath = candidates.find((p) => fs.existsSync(p));
if (!exePath) {
  console.error('[guard] executable not found:', candidates.join(' | '));
  process.exit(1);
}
const buf = fs.readFileSync(exePath);
try {
  if (verifyOnly) {
    const { tag, tagOff } = computeTag(buf);
    const stored = buf.subarray(tagOff, tagOff + TAG_LEN);
    const ok = stored.equals(tag);
    console.log(JSON.stringify({ exePath, ok, sha256: sha256(buf) }));
    process.exit(ok ? 0 : 2);
  }
  const scrubbed = scrubPdbPaths(buf);
  const { tag, tagOff } = computeTag(buf);
  buf.fill(0, tagOff, tagOff + TAG_LEN);
  tag.copy(buf, tagOff);
  fs.writeFileSync(exePath, buf);
  console.log(`[guard] signed ${exePath} | pdbs_scrubbed=${scrubbed} | tag=${tag.toString('hex').slice(0, 16)}... | sha256=${sha256(buf)}`);
} catch (e) {
  console.error('[guard] ' + (e && e.message ? e.message : String(e)));
  process.exit(1);
}
