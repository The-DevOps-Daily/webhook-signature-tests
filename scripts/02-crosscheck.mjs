// Stage 2: cross-check our ports against each provider's library on seeded random deliveries.
// For every scheme: our signer -> provider library must accept, and the same delivery with one
// character changed must be rejected by both. Where the library can also sign, its signature
// must equal ours byte for byte.
import { createRequire } from 'node:module';
import { schemes } from '../lib/schemes.mjs';
import { sdks } from '../lib/sdks.mjs';
import { secretsFor } from '../lib/cases.mjs';
import { T0, writeResult, lowerHeaders } from '../lib/core.mjs';
import { formParams } from '../lib/schemes.mjs';

const require = createRequire(import.meta.url);
const { Webhook: SvixWebhook } = await import('svix');
const Stripe = require('stripe');
const { sign: octokitSign } = await import('@octokit/webhooks-methods');
const twilio = require('twilio');
const { getHmac: shopifyGetHmac } = await import('@shopify/shopify-api/test-helpers');
const stripe = new Stripe('sk_test_not_a_real_key');

const N = 200;
const SEED = 20270111;

// mulberry32: small seeded PRNG using 32-bit integer math.
function mulberry32(a) {
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = mulberry32(SEED);
const ALPHABET = 'abcXYZ019 _-./:;,"\\\'{}[]éëßøñ€中文😀\t';
const chars = [...ALPHABET];
const randStr = (n) => Array.from({ length: n }, () => chars[Math.floor(rand() * chars.length)]).join('');

function randomDelivery(scheme, secret, i) {
  const ts = T0 + Math.floor(rand() * 86400 * 30);
  const id = scheme.makeId(1000 + i);
  let body = scheme.body({ ts, id });
  const note = randStr(8 + Math.floor(rand() * 40));
  if (scheme.form) {
    const p = new URLSearchParams(body);
    p.set('Body', note);
    body = p.toString();
  } else {
    const obj = JSON.parse(body);
    obj.note = note;
    const indents = scheme.id === 'zoom' ? [0] : [0, 2, 4, '\t'];
    body = JSON.stringify(obj, null, indents[Math.floor(rand() * indents.length)]);
  }
  const headers = scheme.sign({ url: scheme.url, body, ts, id, secrets: [secret] });
  return { req: { url: scheme.url, method: 'POST', headers, body }, ts, id, note };
}

// Library signers, where the library exposes one.
const libSign = {
  svix: (d, secret) => new SvixWebhook(secret).sign(d.id, new Date(d.ts * 1000), d.req.body) === lowerHeaders(d.req.headers)['svix-signature'],
  stripe: (d, secret) => stripe.webhooks.generateTestHeaderString({ payload: d.req.body, secret, timestamp: d.ts }) === d.req.headers['stripe-signature'],
  github: async (d, secret) => `sha256=${await octokitSign(secret, d.req.body).then((s) => s.replace(/^sha256=/, ''))}` === d.req.headers['x-hub-signature-256'],
  twilio: (d, secret) => twilio.getExpectedTwilioSignature(secret, d.req.url, formParams(d.req.body)) === d.req.headers['x-twilio-signature'],
  shopify: (d, secret) => shopifyGetHmac(d.req.body, secret) === d.req.headers['x-shopify-hmac-sha256'],
};

const rows = [];
for (const scheme of schemes) {
  const { current } = secretsFor(scheme);
  let sdkAccepted = 0;
  let tamperRejectedOurs = 0;
  let tamperRejectedSdk = 0;
  let sigEqual = 0;
  const failures = [];
  for (let i = 0; i < N; i++) {
    const d = randomDelivery(scheme, current, i);
    const now = d.ts + 1;
    const ours = scheme.verify(d.req, { secret: current, now });
    if (!ours.ok) throw new Error(`${scheme.id}: our verifier rejected our own signature: ${ours.reason}`);
    const sdk = await sdks[scheme.id].verify(d.req, { secret: current, now });
    if (sdk.ok) sdkAccepted++;
    else failures.push({ i, reason: sdk.reason });
    // Change one character of the random note (encoded form for Twilio).
    const enc = scheme.form ? new URLSearchParams({ x: d.note }).toString().slice(2) : JSON.stringify(d.note).slice(1, -1);
    if (!d.req.body.includes(enc)) throw new Error(`${scheme.id}: note not found in body`);
    const pos = d.req.body.indexOf(enc);
    const flipped = d.req.body[pos] === 'a' ? 'b' : 'a';
    const tampered = { ...d.req, body: d.req.body.slice(0, pos) + flipped + d.req.body.slice(pos + 1) };
    if (!scheme.verify(tampered, { secret: current, now }).ok) tamperRejectedOurs++;
    const sdkTampered = await sdks[scheme.id].verify(tampered, { secret: current, now });
    if (sdkTampered.error) failures.push({ i, tampered: true, reason: sdkTampered.reason });
    else if (!sdkTampered.ok) tamperRejectedSdk++;
    if (libSign[scheme.id] && (await libSign[scheme.id](d, current))) sigEqual++;
  }
  rows.push({
    scheme: scheme.id,
    n: N,
    sdkAccepted,
    tamperRejectedOurs,
    tamperRejectedSdk,
    librarySigner: Boolean(libSign[scheme.id]),
    signaturesIdentical: libSign[scheme.id] ? sigEqual : null,
    failures: failures.slice(0, 5),
  });
}

// Zoom bodies are compact JSON only (indent 0), because Zoom's docs and library verify
// JSON.stringify(parsed body). Every other JSON provider gets indent 0, 2, 4 or a tab.
const passed = rows.every((r) => r.sdkAccepted === r.n && r.tamperRejectedOurs === r.n && r.tamperRejectedSdk === r.n && (r.signaturesIdentical === null || r.signaturesIdentical === r.n));
const file = writeResult('crosscheck.json', { passed, seed: SEED, rows });
for (const r of rows) console.log(`${r.scheme.padEnd(8)} sdk accepted ${r.sdkAccepted}/${r.n}, tampered rejected ours ${r.tamperRejectedOurs}/${r.n} sdk ${r.tamperRejectedSdk}/${r.n}, identical signatures ${r.signaturesIdentical ?? '-'}`);
console.log(`wrote ${file}`);
if (!passed) process.exit(1);
