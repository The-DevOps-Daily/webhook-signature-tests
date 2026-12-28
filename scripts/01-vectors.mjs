// Stage 1: check our verifiers and the provider libraries against example values published
// in the providers' own docs. Only providers whose docs publish a complete example appear here.
import crypto from 'node:crypto';
import { byId } from '../lib/schemes.mjs';
import { sdks } from '../lib/sdks.mjs';
import { writeResult } from '../lib/core.mjs';

const { WebhookAsymmetric } = await import('standardwebhooks');

const vectors = [
  {
    scheme: 'github',
    source: 'https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries',
    secret: "It's a Secret to Everybody",
    req: { url: byId.github.url, body: 'Hello, World!', headers: { 'x-hub-signature-256': 'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17' } },
    now: 0,
  },
  {
    scheme: 'slack',
    source: 'https://docs.slack.dev/authentication/verifying-requests-from-slack',
    secret: '8f742231b10e8888abcd99yyyzzz85a5',
    req: {
      url: byId.slack.url,
      body: 'token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c',
      headers: { 'x-slack-request-timestamp': '1531420618', 'x-slack-signature': 'v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503' },
    },
    now: 1531420618, // the docs example is from 2018, so verify at its own time
  },
  {
    scheme: 'svix',
    source: 'https://docs.svix.com/receiving/verifying-payloads/how-manual',
    secret: 'whsec_plJ3nmyCDGBKInavdOK15jsl',
    req: {
      url: byId.svix.url,
      body: '{"event_type":"ping","data":{"success":true}}',
      headers: { 'svix-id': 'msg_loFOjxBNrRLzqYUf', 'svix-timestamp': '1731705121', 'svix-signature': 'v1,rAvfW3dJ/X/qxhsaXPOyyCGmRKsaKWcsNccKXlIktD0=' },
    },
    now: 1731705121,
  },
  {
    scheme: 'square',
    source: 'https://developer.squareup.com/docs/webhooks/step3validate',
    note: 'Values from the Node.js example on that page: key asdf1234, URL https://example.com/webhook, and the curl test request.',
    secret: 'asdf1234',
    req: { url: 'https://example.com/webhook', body: '{"hello":"world"}', headers: { 'x-square-hmacsha256-signature': '2kRE5qRU2tR+tBGlDwMEw2avJ7QM4ikPYD/PJ3bd9Og=' } },
    now: 0,
  },
];

const rows = [];
for (const v of vectors) {
  const scheme = byId[v.scheme];
  const ours = scheme.verify(v.req, { secret: v.secret, now: v.now });
  const sdk = await sdks[v.scheme].verify(v.req, { secret: v.secret, now: v.now });
  // Negative check: the same vector with one body byte changed must fail, or the check proves nothing.
  const tampered = { ...v.req, body: v.req.body.replace(/.$/, (c) => (c === 'x' ? 'y' : 'x')) };
  const oursTampered = scheme.verify(tampered, { secret: v.secret, now: v.now });
  const sdkTampered = await sdks[v.scheme].verify(tampered, { secret: v.secret, now: v.now });
  rows.push({
    scheme: v.scheme,
    source: v.source,
    note: v.note,
    ours: ours.ok,
    sdk: sdk.ok,
    sdkReason: sdk.reason,
    tamperedRejectedByOurs: !oursTampered.ok,
    // A clean rejection only: a library error (r.error) does not count.
    tamperedRejectedBySdk: !sdkTampered.ok && !sdkTampered.error,
    sdkTamperedReason: sdkTampered.reason,
  });
}

// Standard Webhooks v2a (ed25519) example from the spec, checked with node:crypto and the
// standardwebhooks library.
const spec = {
  source: 'https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md',
  endpointId: 'ep_2fVZdC8Kx9TR4ZoCqHWt3NnLgRb',
  msgId: 'msg_2KWPBgLlAfxdpx2AI54pPJ85f4W',
  ts: 1674087231,
  body: '{"type":"contact.created","timestamp":"2022-11-03T20:26:10.344522Z","data":{"id":"1f81eb52-5198-4599-803e-771906343485"}}',
  publicKey: 'whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w=',
  sha256: 'YXCi5iN+rjB+iEb6bvg1XbWbVBL+r2S+as3k3n1Ih/A=',
  signature: 'v2a,kG9XaxZjAEpKB8KeQQb5G1Xp73YH5Rf5gxoWe7cg1kYMiyspdtZXe9w+dAwKeOurAwxfqmlOG/QR4m9s37DzAg==',
};
const content = `${spec.endpointId}.${spec.msgId}.${spec.ts}.${spec.body}`;
const digest = crypto.createHash('sha256').update(content).digest();
const rawPub = Buffer.from(spec.publicKey.slice('whpk_'.length), 'base64');
const pubKey = crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), rawPub]), format: 'der', type: 'spki' });
const sigBytes = Buffer.from(spec.signature.slice('v2a,'.length), 'base64');
let libOk;
try {
  const realNow = Date.now;
  Date.now = () => spec.ts * 1000;
  try {
    new WebhookAsymmetric(spec.endpointId, [spec.publicKey]).verify(spec.body, { 'webhook-id': spec.msgId, 'webhook-timestamp': String(spec.ts), 'webhook-signature': spec.signature });
    libOk = true;
  } finally {
    Date.now = realNow;
  }
} catch (e) {
  libOk = `threw ${e.message}`;
}
// Negative check for v2a, done with node:crypto only: the same signature must not verify for
// another endpoint ID.
const v2a = {
  scheme: 'standard-webhooks-v2a',
  source: spec.source,
  sha256Matches: digest.toString('base64') === spec.sha256,
  ours: crypto.verify(null, digest, pubKey, sigBytes),
  sdk: libOk,
  otherEndpointRejectedByNodeCrypto: !crypto.verify(null, crypto.createHash('sha256').update(`ep_other.${spec.msgId}.${spec.ts}.${spec.body}`).digest(), pubKey, sigBytes),
};

const passed =
  rows.every((r) => r.ours === true && r.sdk === true && r.tamperedRejectedByOurs && r.tamperedRejectedBySdk) &&
  v2a.sha256Matches && v2a.ours === true && v2a.sdk === true && v2a.otherEndpointRejectedByNodeCrypto;
const file = writeResult('vectors.json', { passed, rows, v2a });
for (const r of [...rows, v2a]) console.log(JSON.stringify(r));
console.log(`wrote ${file}`);
if (!passed) process.exit(1);
