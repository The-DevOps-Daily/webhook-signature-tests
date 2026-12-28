// Each provider's own library, called the way its docs show. Every adapter returns
// { ok, reason } or { ok: false, error: true, reason }. A thrown error counts as a rejection only
// when it is the library's own verification error (see `expected` per library). Anything else,
// such as a TypeError from reading a missing header, is recorded as an error, not a rejection.
import { createRequire } from 'node:module';
import { atClock, lowerHeaders, pkgVersion } from './core.mjs';
import { formParams } from './schemes.mjs';

const require = createRequire(import.meta.url);
const { Webhook: SvixWebhook } = await import('svix');
const Stripe = require('stripe');
const { verify: octokitVerify } = await import('@octokit/webhooks-methods');
await import('@shopify/shopify-api/adapters/web-api');
const { shopifyApi, ApiVersion, LogSeverity } = await import('@shopify/shopify-api');
const { verifySlackRequest } = require('@slack/bolt');
const twilio = require('twilio');
const { WebhooksHelper } = require('square');
const { Paddle } = await import('@paddle/paddle-node-sdk');
const { AwsLambdaReceiver } = await import('@zoom/rivet/meetings');
const { LinearWebhookClient } = await import('@linear/sdk/webhooks');

const stripe = new Stripe('sk_test_not_a_real_key');
const paddle = new Paddle('pdl_sdbx_apikey_not_a_real_key');

const accepted = { ok: true, reason: 'accepted' };
const rejected = (reason) => ({ ok: false, reason });
const describe = (e) => `threw ${e?.constructor?.name ?? 'Error'}: ${String(e?.message ?? e).slice(0, 120)}`;

async function guard(fn, expected) {
  try {
    return await fn();
  } catch (e) {
    return expected(e) ? { ok: false, reason: describe(e) } : { ok: false, error: true, reason: describe(e) };
  }
}
const named = (name) => (e) => e?.constructor?.name === name;
const msg = (re) => (e) => re.test(String(e?.message));

export const sdks = {
  svix: {
    pkg: 'svix',
    call: 'new Webhook(secret).verify(body, headers)',
    verify: (req, { secret, now }) =>
      guard(() => atClock(now, () => {
        new SvixWebhook(secret).verify(req.body, req.headers);
        return accepted;
      }), named('WebhookVerificationError')),
  },
  stripe: {
    pkg: 'stripe',
    call: 'stripe.webhooks.constructEvent(body, header, secret)',
    verify: (req, { secret, now }) =>
      guard(() => atClock(now, () => {
        stripe.webhooks.constructEvent(req.body, lowerHeaders(req.headers)['stripe-signature'], secret);
        return accepted;
      }), named('StripeSignatureVerificationError')),
  },
  github: {
    pkg: '@octokit/webhooks-methods',
    call: 'verify(secret, body, signature)',
    verify: (req, { secret }) =>
      guard(async () => ((await octokitVerify(secret, req.body, lowerHeaders(req.headers)['x-hub-signature-256'])) ? accepted : rejected('returned false')), msg(/^\[@octokit\/webhooks-methods\] secret, eventPayload & signature required/)),
  },
  shopify: {
    pkg: '@shopify/shopify-api',
    call: 'shopify.webhooks.validate({ rawBody, rawRequest })',
    verify: (req, { secret }) =>
      guard(async () => {
        const shopify = shopifyApi({
          apiKey: 'test-api-key',
          apiSecretKey: secret,
          hostName: 'receiver.example',
          apiVersion: ApiVersion.October26,
          isEmbeddedApp: false,
          logger: { level: LogSeverity.Error, log: () => {} },
        });
        const rawRequest = new Request(req.url, { method: 'POST', headers: req.headers, body: req.body });
        const r = await shopify.webhooks.validate({ rawBody: req.body, rawRequest, rawResponse: new Response() });
        return r.valid ? accepted : rejected(`valid:false ${r.reason}`);
      }, () => false),
  },
  slack: {
    pkg: '@slack/bolt',
    call: 'verifySlackRequest({ signingSecret, body, headers })',
    verify: (req, { secret, now }) =>
      guard(() => {
        const h = lowerHeaders(req.headers);
        verifySlackRequest({
          signingSecret: secret,
          body: req.body,
          headers: { 'x-slack-signature': h['x-slack-signature'], 'x-slack-request-timestamp': Number(h['x-slack-request-timestamp']) },
          nowMilliseconds: now * 1000,
        });
        return accepted;
      }, msg(/^Failed to verify authenticity/)),
  },
  twilio: {
    pkg: 'twilio',
    call: 'twilio.validateRequest(authToken, signature, url, params)',
    verify: (req, { secret }) =>
      guard(() => (twilio.validateRequest(secret, lowerHeaders(req.headers)['x-twilio-signature'], req.url, formParams(req.body)) ? accepted : rejected('returned false')), () => false),
  },
  square: {
    pkg: 'square',
    call: 'WebhooksHelper.verifySignature({ requestBody, signatureHeader, signatureKey, notificationUrl })',
    verify: (req, { secret }) =>
      guard(async () =>
        (await WebhooksHelper.verifySignature({
          requestBody: req.body,
          signatureHeader: lowerHeaders(req.headers)['x-square-hmacsha256-signature'],
          signatureKey: secret,
          notificationUrl: req.url,
        }))
          ? accepted
          : rejected('returned false'), () => false),
  },
  paddle: {
    pkg: '@paddle/paddle-node-sdk',
    call: 'paddle.webhooks.isSignatureValid(body, secret, signature)',
    verify: (req, { secret, now }) =>
      guard(() => atClock(now, async () =>
        (await paddle.webhooks.isSignatureValid(req.body, secret, lowerHeaders(req.headers)['paddle-signature'])) ? accepted : rejected('returned false')), msg(/^\[Paddle\] Invalid webhook signature/)),
  },
  zoom: {
    pkg: '@zoom/rivet',
    call: 'new AwsLambdaReceiver({ webhooksSecretToken }).start()(event)',
    verify: (req, { secret, now }) =>
      guard(() => atClock(now, async () => {
        const quiet = console.debug;
        console.debug = () => {};
        try {
          const handler = new AwsLambdaReceiver({ webhooksSecretToken: secret }).start();
          const res = await handler({ body: req.body, headers: req.headers, isBase64Encoded: false }, {});
          return res.statusCode === 200 ? accepted : rejected(`HTTP ${res.statusCode} ${JSON.parse(res.body).error ?? ''}`.trim());
        } finally {
          console.debug = quiet;
        }
      }), () => false),
  },
  linear: {
    pkg: '@linear/sdk',
    call: 'new LinearWebhookClient(secret).verify(rawBody, signature)',
    verify: (req, { secret, now }) =>
      guard(() => atClock(now, () => {
        new LinearWebhookClient(secret).verify(Buffer.from(req.body), lowerHeaders(req.headers)['linear-signature']);
        return accepted;
      }), msg(/^(Invalid webhook signature|Invalid webhook timestamp|Missing webhook timestamp)$/)),
  },
};

for (const s of Object.values(sdks)) s.version = pkgVersion(s.pkg);
