// Our own verifier for each provider, written from the provider's public docs (see docs/sources.md).
// Each scheme can sign a request (playing the provider) and verify one (playing your receiver).
// "verify" does exactly what the docs tell a receiver to do, including the timestamp check
// only where the docs give one.
import { hmac, safeEqual, fakeHex, fakeB64, lowerHeaders } from './core.mjs';

const pretty = (o) => JSON.stringify(o, null, 2);
const ok = () => ({ ok: true, reason: 'accepted' });
const no = (reason) => ({ ok: false, reason });

// The same business event in every provider's shape: an amount of 4200 and a non-ASCII name.
const customer = { name: 'Zoë Example', amount: 4200, currency: 'eur' };

function standardWebhooks({ id, name, prefix }) {
  const H = (n) => `${prefix}-${n}`;
  return {
    id,
    name,
    windowDocs: 'Spec: "within some allowable tolerance", no number. Svix docs: libraries reject more than 5 min away, either direction',
    windowLib: '300 s, past and future',
    rotation: 'Yes (spec: list of signatures for zero-downtime rotation)',
    timestamp: 'signed',
    tolerance: 300,
    multiSig: true,
    dedupe: { where: 'header', name: H('id'), signed: true },
    secret: (label) => `whsec_${fakeB64(label, 32)}`,
    url: `https://receiver.example/webhooks/${id}`,
    makeId: (n) => `msg_${fakeHex(`${id}-msg-${n}`, 24)}`,
    body: ({ ts }) => pretty({ type: 'invoice.paid', timestamp: new Date(ts * 1000).toISOString(), data: { invoice_id: 'inv_123', ...customer } }),
    sign({ body, ts, id: msgId, secrets }) {
      const sigs = secrets.map((s) => {
        const key = Buffer.from(s.slice('whsec_'.length), 'base64');
        return `v1,${hmac('sha256', key, `${msgId}.${ts}.${body}`, 'base64')}`;
      });
      return { [H('id')]: msgId, [H('timestamp')]: String(ts), [H('signature')]: sigs.join(' ') };
    },
    verify(req, { secret, now, tolerance = 300, firstSigOnly = false, skipTimestamp = false, failOpen = false, rawSecret = false, parsedBody = false }) {
      const h = lowerHeaders(req.headers);
      const msgId = h['webhook-id'] ?? h['svix-id'];
      const ts = h['webhook-timestamp'] ?? h['svix-timestamp'];
      const sigHeader = h['webhook-signature'] ?? h['svix-signature'];
      if (!sigHeader && failOpen) return ok();
      if (!msgId || !ts || !sigHeader) return no('missing header');
      const t = Number.parseInt(ts, 10);
      if (!Number.isFinite(t)) return no('bad timestamp');
      if (!skipTimestamp && Math.abs(now - t) > tolerance) return no('timestamp outside tolerance');
      const key = rawSecret ? Buffer.from(secret) : Buffer.from(secret.slice('whsec_'.length), 'base64');
      const body = parsedBody ? JSON.stringify(JSON.parse(req.body)) : req.body;
      const expected = `v1,${hmac('sha256', key, `${msgId}.${t}.${body}`, 'base64')}`;
      const sigs = sigHeader.split(' ');
      const candidates = firstSigOnly ? sigs.slice(0, 1) : sigs;
      return candidates.some((s) => safeEqual(s, expected)) ? ok() : no('no matching signature');
    },
    refreshTimestamp: (req, ts) => ({ ...req, headers: { ...req.headers, [H('timestamp')]: String(ts) } }),
  };
}

export const schemes = [
  standardWebhooks({ id: 'svix', name: 'Svix (Standard Webhooks)', prefix: 'svix' }),

  {
    id: 'stripe',
    windowDocs: '"Our libraries have a default tolerance of 5 minutes"',
    windowLib: '300 s, past only',
    rotation: 'Yes (one v1 per active secret, up to 7 days after a roll)',
    name: 'Stripe',
    timestamp: 'signed',
    tolerance: 300,
    multiSig: true,
    dedupe: { where: 'body', name: 'id', signed: true },
    secret: (label) => `whsec_${fakeHex(label, 32)}`,
    url: 'https://receiver.example/webhooks/stripe',
    makeId: (n) => `evt_${fakeHex(`stripe-evt-${n}`, 24)}`,
    body: ({ ts, id }) => pretty({ id, object: 'event', type: 'invoice.paid', created: ts, data: { object: { id: 'in_123', amount_paid: customer.amount, currency: customer.currency, customer_name: customer.name } } }),
    sign({ body, ts, secrets }) {
      // One v1 entry per active secret, as Stripe does while a rolled secret is still active.
      const v1 = secrets.map((s) => `v1=${hmac('sha256', s, `${ts}.${body}`, 'hex')}`);
      return { 'stripe-signature': [`t=${ts}`, ...v1].join(',') };
    },
    verify(req, { secret, now, tolerance = 300, firstSigOnly = false, skipTimestamp = false, failOpen = false, parsedBody = false }) {
      const header = lowerHeaders(req.headers)['stripe-signature'];
      if (!header && failOpen) return ok();
      if (!header) return no('missing header');
      let t;
      const v1 = [];
      for (const part of header.split(',')) {
        const i = part.indexOf('=');
        const k = part.slice(0, i);
        const v = part.slice(i + 1);
        if (k === 't') t = Number.parseInt(v, 10);
        if (k === 'v1') v1.push(v);
      }
      if (!Number.isFinite(t) || v1.length === 0) return no('missing t or v1');
      const body = parsedBody ? JSON.stringify(JSON.parse(req.body)) : req.body;
      const expected = hmac('sha256', secret, `${t}.${body}`, 'hex');
      const candidates = firstSigOnly ? v1.slice(0, 1) : v1;
      if (!candidates.some((s) => safeEqual(s, expected))) return no('no matching signature');
      if (!skipTimestamp && now - t > tolerance) return no('timestamp outside tolerance');
      return ok();
    },
    refreshTimestamp(req, ts) {
      const h = req.headers['stripe-signature'].replace(/(^|,)t=\d+/, `$1t=${ts}`);
      return { ...req, headers: { ...req.headers, 'stripe-signature': h } };
    },
  },

  {
    id: 'github',
    windowDocs: 'No timestamp',
    windowLib: '-',
    rotation: 'No; @octokit/webhooks-methods exports verifyWithFallback for trying several secrets',
    name: 'GitHub',
    timestamp: 'none',
    tolerance: null,
    multiSig: false,
    dedupe: { where: 'header', name: 'x-github-delivery', signed: false },
    secret: (label) => fakeHex(label, 40),
    url: 'https://receiver.example/webhooks/github',
    makeId: (n) => fakeUuid(`github-${n}`),
    body: () => pretty({ action: 'completed', check_run: { id: 4200, name: 'build', conclusion: 'success' }, sender: { login: 'zoe-example', name: customer.name } }),
    sign: ({ body, id, secrets }) => ({
      'x-github-event': 'check_run',
      'x-github-delivery': id,
      'x-hub-signature-256': `sha256=${hmac('sha256', secrets[0], body, 'hex')}`,
    }),
    verify(req, { secret, failOpen = false, parsedBody = false }) {
      const sig = lowerHeaders(req.headers)['x-hub-signature-256'];
      if (!sig && failOpen) return ok();
      if (!sig) return no('missing header');
      const body = parsedBody ? JSON.stringify(JSON.parse(req.body)) : req.body;
      return safeEqual(sig, `sha256=${hmac('sha256', secret, body, 'hex')}`) ? ok() : no('no matching signature');
    },
  },

  {
    id: 'shopify',
    windowDocs: 'No timestamp',
    windowLib: '-',
    rotation: 'No; docs say check the current client secret, then fall back to the old one, for up to an hour',
    name: 'Shopify',
    timestamp: 'none',
    tolerance: null,
    multiSig: false,
    dedupe: { where: 'header', name: 'x-shopify-webhook-id', signed: false },
    secret: (label) => `shpss_${fakeHex(label, 32)}`,
    url: 'https://receiver.example/webhooks/shopify',
    makeId: (n) => fakeUuid(`shopify-${n}`),
    body: () => pretty({ id: 820982911946154500, email: 'zoe@example.com', total_price: '42.00', total_price_cents: customer.amount, customer: { first_name: 'Zoë', last_name: 'Example' } }),
    sign: ({ body, id, ts, secrets }) => ({
      'x-shopify-topic': 'orders/paid',
      'x-shopify-shop-domain': 'example-shop.myshopify.com',
      'x-shopify-api-version': '2026-10',
      'x-shopify-webhook-id': id,
      'x-shopify-triggered-at': new Date(ts * 1000).toISOString(),
      'x-shopify-hmac-sha256': hmac('sha256', secrets[0], body, 'base64'),
    }),
    verify(req, { secret, failOpen = false, parsedBody = false }) {
      const sig = lowerHeaders(req.headers)['x-shopify-hmac-sha256'];
      if (!sig && failOpen) return ok();
      if (!sig) return no('missing header');
      const body = parsedBody ? JSON.stringify(JSON.parse(req.body)) : req.body;
      return safeEqual(sig, hmac('sha256', secret, body, 'base64')) ? ok() : no('no matching signature');
    },
  },

  {
    id: 'slack',
    windowDocs: 'Reject if more than 5 min from local time',
    windowLib: '300 s, past only (Bolt)',
    rotation: 'No; no grace period documented for the signing secret',
    name: 'Slack',
    timestamp: 'signed',
    tolerance: 300,
    multiSig: false,
    dedupe: { where: 'body', name: 'event_id', signed: true },
    secret: (label) => fakeHex(label, 32),
    url: 'https://receiver.example/webhooks/slack',
    makeId: (n) => `Ev${fakeHex(`slack-${n}`, 10).toUpperCase()}`,
    body: ({ ts, id }) => pretty({ type: 'event_callback', team_id: 'T0001', event_id: id, event_time: ts, event: { type: 'app_mention', text: `${customer.name} paid ${customer.amount}`, user: 'U0001' } }),
    sign: ({ body, ts, secrets }) => ({
      'x-slack-request-timestamp': String(ts),
      'x-slack-signature': `v0=${hmac('sha256', secrets[0], `v0:${ts}:${body}`, 'hex')}`,
    }),
    verify(req, { secret, now, tolerance = 300, skipTimestamp = false, failOpen = false, parsedBody = false }) {
      const h = lowerHeaders(req.headers);
      const sig = h['x-slack-signature'];
      const ts = h['x-slack-request-timestamp'];
      if (!sig && failOpen) return ok();
      if (!sig || !ts) return no('missing header');
      const t = Number.parseInt(ts, 10);
      if (!skipTimestamp && Math.abs(now - t) > tolerance) return no('timestamp outside tolerance');
      const body = parsedBody ? JSON.stringify(JSON.parse(req.body)) : req.body;
      return safeEqual(sig, `v0=${hmac('sha256', secret, `v0:${ts}:${body}`, 'hex')}`) ? ok() : no('no matching signature');
    },
    refreshTimestamp: (req, ts) => ({ ...req, headers: { ...req.headers, 'x-slack-request-timestamp': String(ts) } }),
  },

  {
    id: 'twilio',
    windowDocs: 'No timestamp',
    windowLib: '-',
    rotation: 'No',
    name: 'Twilio',
    timestamp: 'none',
    tolerance: null,
    multiSig: false,
    // MessageSid is "A 34-character unique identifier for the message" and is a signed parameter.
    // I-Twilio-Idempotency-Token (a header, not signed) is sent too.
    dedupe: { where: 'body', name: 'MessageSid', signed: true },
    form: true,
    secret: (label) => fakeHex(label, 32),
    url: 'https://receiver.example/webhooks/twilio',
    makeId: (n) => fakeUuid(`twilio-${n}`),
    // Messaging webhooks are form-encoded; the signature covers the URL and the sorted parameters.
    body: ({ id }) => new URLSearchParams({ MessageSid: `SM${fakeHex(`twilio-sm-${id}`, 32)}`, AccountSid: 'AC00000000000000000000000000000000', From: '+15005550006', To: '+15005550001', Body: `${customer.name} paid ${customer.amount}` }).toString(),
    sign: ({ url, body, id, secrets }) => ({
      'content-type': 'application/x-www-form-urlencoded',
      'i-twilio-idempotency-token': id,
      'x-twilio-signature': twilioSignature(secrets[0], url, formParams(body)),
    }),
    verify(req, { secret, failOpen = false }) {
      const sig = lowerHeaders(req.headers)['x-twilio-signature'];
      if (!sig && failOpen) return ok();
      if (!sig) return no('missing header');
      return safeEqual(sig, twilioSignature(secret, req.url, formParams(req.body))) ? ok() : no('no matching signature');
    },
  },

  {
    id: 'square',
    windowDocs: 'No timestamp',
    windowLib: '-',
    rotation: 'No',
    name: 'Square',
    timestamp: 'none',
    tolerance: null,
    multiSig: false,
    dedupe: { where: 'body', name: 'event_id', signed: true },
    secret: (label) => fakeB64(label, 16).replace(/=+$/, ''),
    url: 'https://receiver.example/webhooks/square',
    makeId: (n) => fakeUuid(`square-${n}`),
    body: ({ ts, id }) => pretty({ merchant_id: 'MLEXAMPLE', type: 'payment.updated', event_id: id, created_at: new Date(ts * 1000).toISOString(), data: { type: 'payment', id: 'pay_123', object: { payment: { amount_money: { amount: customer.amount, currency: 'EUR' }, note: customer.name } } } }),
    sign: ({ url, body, secrets }) => ({ 'x-square-hmacsha256-signature': hmac('sha256', secrets[0], url + body, 'base64') }),
    verify(req, { secret, failOpen = false, parsedBody = false }) {
      const sig = lowerHeaders(req.headers)['x-square-hmacsha256-signature'];
      if (!sig && failOpen) return ok();
      if (!sig) return no('missing header');
      const body = parsedBody ? JSON.stringify(JSON.parse(req.body)) : req.body;
      return safeEqual(sig, hmac('sha256', secret, req.url + body, 'base64')) ? ok() : no('no matching signature');
    },
  },

  {
    id: 'paddle',
    windowDocs: '"The default tolerance ... is five seconds" (SDK)',
    windowLib: '5 s, past and future',
    rotation: 'Described for the future: "We may add support for secret rotation in the future"; then more than one h1',
    name: 'Paddle',
    timestamp: 'signed',
    tolerance: 5,
    multiSig: true,
    dedupe: { where: 'body', name: 'event_id', signed: true },
    secret: (label) => `pdl_ntfset_${fakeHex(label, 26)}_${fakeB64(`${label}-k`, 24).replace(/[^A-Za-z0-9]/g, '')}`,
    url: 'https://receiver.example/webhooks/paddle',
    makeId: (n) => `evt_${fakeHex(`paddle-${n}`, 26)}`,
    body: ({ ts, id }) => pretty({ event_id: id, event_type: 'transaction.completed', occurred_at: new Date(ts * 1000).toISOString(), notification_id: `ntf_${fakeHex(`ntf-${id}`, 26)}`, data: { id: 'txn_123', details: { totals: { total: String(customer.amount) } }, customer_name: customer.name } }),
    sign({ body, ts, secrets }) {
      // More than one h1 while a secret is being rotated out (per Paddle's docs).
      const h1 = secrets.map((s) => `h1=${hmac('sha256', s, `${ts}:${body}`, 'hex')}`);
      return { 'paddle-signature': [`ts=${ts}`, ...h1].join(';') };
    },
    verify(req, { secret, now, tolerance = 5, firstSigOnly = false, skipTimestamp = false, failOpen = false, parsedBody = false }) {
      const header = lowerHeaders(req.headers)['paddle-signature'];
      if (!header && failOpen) return ok();
      if (!header) return no('missing header');
      let ts;
      const h1 = [];
      for (const part of header.split(';')) {
        const [k, v] = part.split('=');
        if (k === 'ts') ts = Number.parseInt(v, 10);
        if (k === 'h1') h1.push(v);
      }
      if (!Number.isFinite(ts) || h1.length === 0) return no('missing ts or h1');
      if (!skipTimestamp && Math.abs(now - ts) > tolerance) return no('timestamp outside tolerance');
      const body = parsedBody ? JSON.stringify(JSON.parse(req.body)) : req.body;
      const expected = hmac('sha256', secret, `${ts}:${body}`, 'hex');
      const candidates = firstSigOnly ? h1.slice(0, 1) : h1;
      return candidates.some((s) => safeEqual(s, expected)) ? ok() : no('no matching signature');
    },
    refreshTimestamp(req, ts) {
      const h = req.headers['paddle-signature'].replace(/(^|;)ts=\d+/, `$1ts=${ts}`);
      return { ...req, headers: { ...req.headers, 'paddle-signature': h } };
    },
  },

  {
    id: 'zoom',
    windowDocs: 'Timestamp is signed; no window given',
    windowLib: 'none (Rivet)',
    rotation: 'No',
    name: 'Zoom',
    timestamp: 'signed',
    tolerance: null, // the docs sign the timestamp but give no window to check
    multiSig: false,
    dedupe: null,
    secret: (label) => fakeB64(label, 16).replace(/[^A-Za-z0-9]/g, ''),
    url: 'https://receiver.example/webhooks/zoom',
    makeId: (n) => `zoom-${n}`,
    // Compact JSON, the form JSON.stringify produces: Zoom's docs and its Rivet library verify
    // JSON.stringify(parsed body), so a genuine body must have exactly those bytes.
    body: ({ ts }) => JSON.stringify({ event: 'meeting.ended', event_ts: ts * 1000, payload: { account_id: 'acct_123', object: { id: '4200', topic: `${customer.name} review`, duration: 42 } } }),
    sign: ({ body, ts, secrets }) => ({
      'x-zm-request-timestamp': String(ts),
      'x-zm-signature': `v0=${hmac('sha256', secrets[0], `v0:${ts}:${body}`, 'hex')}`,
    }),
    // Zoom's docs build the message from JSON.stringify(request.body), the parsed body, so this
    // verifier does the same. rawBytes: true hashes the bytes as received instead.
    verify(req, { secret, now, tolerance = null, failOpen = false, rawBytes = false }) {
      const h = lowerHeaders(req.headers);
      const sig = h['x-zm-signature'];
      const ts = h['x-zm-request-timestamp'];
      if (!sig && failOpen) return ok();
      if (!sig || !ts) return no('missing header');
      if (tolerance !== null && Math.abs(now - Number(ts)) > tolerance) return no('timestamp outside tolerance');
      let body = req.body;
      if (!rawBytes) {
        try {
          body = JSON.stringify(JSON.parse(req.body));
        } catch {
          return no('body is not JSON');
        }
      }
      return safeEqual(sig, `v0=${hmac('sha256', secret, `v0:${ts}:${body}`, 'hex')}`) ? ok() : no('no matching signature');
    },
    refreshTimestamp: (req, ts) => ({ ...req, headers: { ...req.headers, 'x-zm-request-timestamp': String(ts) } }),
  },

  {
    id: 'linear',
    windowDocs: 'webhookTimestamp "within a minute"',
    windowLib: '60 s, past and future, from the signed body',
    rotation: 'No',
    name: 'Linear',
    timestamp: 'in-body',
    tolerance: 60,
    multiSig: false,
    // @linear/sdk: "If an event must not be processed twice, skip requests with a linear-signature
    // you already saw." The signature is an HMAC of the body, so it cannot change without the body.
    dedupe: { where: 'header', name: 'linear-signature', signed: true },
    secret: (label) => `lin_wh_${fakeHex(label, 32)}`,
    url: 'https://receiver.example/webhooks/linear',
    makeId: (n) => fakeUuid(`linear-${n}`),
    body: ({ ts }) => pretty({ action: 'create', type: 'Issue', data: { id: 'iss_123', title: `Refund ${customer.amount} to ${customer.name}` }, webhookId: fakeUuid('linear-webhook-config'), webhookTimestamp: ts * 1000 }),
    sign: ({ body, ts, id, secrets }) => ({
      'linear-delivery': id,
      'linear-event': 'Issue',
      'linear-timestamp': String(ts * 1000),
      'linear-signature': hmac('sha256', secrets[0], body, 'hex'),
    }),
    verify(req, { secret, now, tolerance = 60, skipTimestamp = false, failOpen = false, parsedBody = false, headerTimestamp = false }) {
      const h = lowerHeaders(req.headers);
      const sig = h['linear-signature'];
      if (!sig && failOpen) return ok();
      if (!sig) return no('missing header');
      const body = parsedBody ? JSON.stringify(JSON.parse(req.body)) : req.body;
      if (!safeEqual(sig, hmac('sha256', secret, body, 'hex'))) return no('no matching signature');
      if (skipTimestamp) return ok();
      // The docs say to check webhookTimestamp from the signed body. headerTimestamp is the mistake:
      // reading the unsigned Linear-Timestamp header instead.
      const ms = headerTimestamp ? Number(h['linear-timestamp']) : JSON.parse(req.body).webhookTimestamp;
      if (!Number.isFinite(ms)) return no('missing webhookTimestamp');
      return Math.abs(now * 1000 - ms) > tolerance * 1000 ? no('timestamp outside tolerance') : ok();
    },
    refreshTimestamp(req, ts) {
      // The timestamp lives in the signed body, so refreshing it means editing the body.
      const body = req.body.replace(/"webhookTimestamp": \d+/, `"webhookTimestamp": ${ts * 1000}`);
      return { ...req, body, headers: { ...req.headers, 'linear-timestamp': String(ts * 1000) } };
    },
  },
];

function fakeUuid(label) {
  const h = fakeHex(label, 32);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

export function formParams(body) {
  const out = {};
  for (const [k, v] of new URLSearchParams(body)) {
    if (k in out) out[k] = [].concat(out[k], v);
    else out[k] = v;
  }
  return out;
}

// Twilio: URL, then each parameter name immediately followed by its value, sorted by name.
export function twilioSignature(token, url, params) {
  const data = Object.keys(params)
    .sort()
    .reduce((acc, k) => acc + [].concat(params[k]).sort().map((v) => k + v).join(''), url);
  return hmac('sha1', token, Buffer.from(data, 'utf-8'), 'base64');
}

export const byId = Object.fromEntries(schemes.map((s) => [s.id, s]));
