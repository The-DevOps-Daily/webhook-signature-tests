// Shared helpers: HMAC, constant-time compare, fixed clock, fake secrets, stamped result files.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// Every request is signed at T0. Verification happens at T0 + offset.
export const T0 = Date.UTC(2027, 0, 5, 12, 0, 0) / 1000; // 2027-01-05T12:00:00Z, unix seconds

export function hmac(alg, key, msg, enc) {
  return crypto.createHmac(alg, key).update(msg).digest(enc);
}

// Constant-time compare of two strings. Length is not secret here (fixed by the algorithm).
export function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

// Deterministic fake secrets. Nothing here is a real credential.
export function fakeBytes(label, n = 32) {
  let out = Buffer.alloc(0);
  let i = 0;
  while (out.length < n) {
    out = Buffer.concat([out, crypto.createHash('sha256').update(`${label}:${i++}`).digest()]);
  }
  return out.subarray(0, n);
}
export const fakeHex = (label, n = 32) => fakeBytes(label, n).toString('hex').slice(0, n);
export const fakeB64 = (label, n = 32) => fakeBytes(label, n).toString('base64');

// Run fn with Date.now() pinned to nowSec. SDKs that read the clock see the test time.
export async function atClock(nowSec, fn) {
  const real = Date.now;
  Date.now = () => nowSec * 1000;
  try {
    return await fn();
  } finally {
    Date.now = real;
  }
}

export function lowerHeaders(h) {
  const out = {};
  for (const [k, v] of Object.entries(h)) out[k.toLowerCase()] = v;
  return out;
}

// Stamp = SHA-256 over the code and the lock file, so results from different code never mix.
export function codeStamp() {
  const files = [
    'package.json',
    'package-lock.json',
    ...fs.readdirSync(path.join(ROOT, 'lib')).map((f) => `lib/${f}`),
    ...fs.readdirSync(path.join(ROOT, 'scripts')).map((f) => `scripts/${f}`),
  ].sort();
  const h = crypto.createHash('sha256');
  for (const f of files) {
    h.update(f);
    h.update(fs.readFileSync(path.join(ROOT, f)));
  }
  return h.digest('hex').slice(0, 16);
}

// One writer per results file: a lock file is created exclusively and removed after the write.
export function writeResult(name, data) {
  const file = path.join(ROOT, 'results', name);
  const lock = `${file}.lock`;
  const fd = fs.openSync(lock, 'wx');
  try {
    const body = JSON.stringify({ stamp: codeStamp(), node: process.version, ...data }, null, 2) + '\n';
    fs.writeFileSync(`${file}.tmp`, body);
    fs.renameSync(`${file}.tmp`, file);
  } finally {
    fs.closeSync(fd);
    fs.unlinkSync(lock);
  }
  return file;
}

export function readResult(name) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, 'results', name), 'utf8'));
}

export function pkgVersion(name) {
  const p = path.join(ROOT, 'node_modules', name, 'package.json');
  return JSON.parse(fs.readFileSync(p, 'utf8')).version;
}
