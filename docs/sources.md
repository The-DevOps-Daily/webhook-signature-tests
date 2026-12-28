# Sources

Every scheme detail in `lib/schemes.mjs` comes from the provider's public docs, read on 28 December 2026. Library behavior comes from the installed package source, at the versions in `package-lock.json`.

## Svix and Standard Webhooks

- Spec: https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md (commit `3d65b18`, 18 Nov 2026). Signed content is `msg_id.timestamp.payload`; HMAC-SHA256 with the base64-decoded part of `whsec_...`; the signature header is a space-delimited list "to support zero downtime secret rotation"; receivers must check the timestamp "within some allowable tolerance" and should use a constant-time compare; `webhook-id` is the idempotency key. The spec also defines `v2a` ed25519 signatures that include the endpoint ID.
- Svix manual verification, with the example values used in `scripts/01-vectors.mjs`: https://docs.svix.com/receiving/verifying-payloads/how-manual
- Window: the spec gives no number. `standardwebhooks` 1.4.2 (used by `svix` 2.11.2) sets `WEBHOOK_TOLERANCE_IN_SECONDS = 300` and checks both directions.
- Reference libraries in the spec repo: C#, Elixir, Go, Java, JavaScript, PHP, Python, Ruby, Rust. https://www.standardwebhooks.com/ lists the technical steering committee (Zapier, Twilio, Lob, Mux, ngrok, Supabase, Svix, Kong).
- Svix retry schedule: https://docs.svix.com/retries (immediately, 5 s, 5 min, 30 min, 2 h, 5 h, 10 h, 10 h). Svix docs on replay: https://docs.svix.com/receiving/verifying-payloads/why ("more than five minutes away", either direction).
- Svix rotation: the SDKs' `rotate` doc comment says "The previous secret will remain valid for the specified grace period (default 24 hours)" (e.g. `go/endpoint.go` in https://github.com/svix/svix-webhooks), and the MIT-licensed server signs with the current key plus every unexpired old key (`valid_signing_keys` in `server/svix-server/src/core/message_app.rs`, commit `ced047b`).

## Stripe

- https://docs.stripe.com/webhooks (sections "Verify webhook signatures manually" and "Preventing replay attacks"). Header `Stripe-Signature: t=...,v1=...`; signed payload `timestamp.body`; HMAC-SHA256 hex; "Our libraries have a default tolerance of 5 minutes"; when a secret is rolled "Stripe generates one signature for each secret", for up to 7 days.
- https://docs.stripe.com/events/manage-webhook-endpoints (rolling secrets, raw body, frameworks that change the body). Duplicates: "guard against duplicated event receipts by logging the event IDs you've processed". IP allowlist: Stripe publishes webhook source IPs (https://docs.stripe.com/ips).
- Library: `stripe` 23.4.0, `webhooks.constructEvent`; compare in `cjs/platform/PlatformFunctions.js` (`secureCompare`, XOR loop).

## GitHub

- https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries: `X-Hub-Signature-256: sha256=<hex HMAC-SHA256 of the body>`; test values used in `scripts/01-vectors.mjs`; "Never use a plain == operator".
- https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks: "you can use the X-GitHub-Delivery header to ensure that each delivery is unique per event"; a redelivery keeps the same `X-GitHub-Delivery`.
- GitHub publishes its webhook source IP ranges through the meta API (referenced from the best-practices page).
- https://docs.github.com/en/webhooks/webhook-events-and-payloads: `X-GitHub-Delivery` is "A globally unique identifier (GUID) to identify the event"; the signature is over the body.
- Library: `@octokit/webhooks-methods` 6.0.0, `verify` (uses `crypto.timingSafeEqual`). It also exports `verifyWithFallback(secret, payload, signature, additionalSecrets)`, which tries further secrets: a receiver-side way to rotate.

## Shopify

- https://shopify.dev/docs/apps/build/webhooks/verify-deliveries: base64 HMAC-SHA256 of the raw body with the app's client secret in `X-Shopify-Hmac-Sha256`; constant-time compare; after rotating the client secret "it can take up to an hour for Shopify to generate HMAC digests using the new secret", so check the current secret and fall back to the old one; dedupe on `X-Shopify-Webhook-Id`. The same page describes Web Bot Auth signatures with `created` and `expires`, which this repo does not test.
- Library: `@shopify/shopify-api` 15.2.0, `webhooks.validate`; one `apiSecretKey` per instance; compare in `lib/auth/oauth/safe-compare.mjs` (XOR loop).

## Slack

- https://docs.slack.dev/authentication/verifying-requests-from-slack: basestring `v0:timestamp:body`, HMAC-SHA256 hex, `X-Slack-Signature` and `X-Slack-Request-Timestamp`; reject if the timestamp differs from local time "by more than five minutes"; example values used in `scripts/01-vectors.mjs`. No grace period is documented for a regenerated signing secret.
- https://docs.slack.dev/apis/events-api/: `event_id` is "A unique identifier for this specific event".
- Library: `@slack/bolt` 5.2.1, `verifySlackRequest` (uses `tsscmp`; checks only that the timestamp is not older than 5 minutes).

## Twilio

- https://www.twilio.com/docs/usage/webhooks/webhooks-security: `X-Twilio-Signature`; by default HMAC-SHA1 with the account Auth Token over the URL plus the alphabetically sorted POST parameters; JSON bodies use a `bodySHA256` query parameter; shared keys with HMAC-SHA256 are also offered (not tested here). The page does not mention timestamps or replay.
- https://www.twilio.com/docs/usage/webhooks/webhooks-connection-overrides: "To distinguish retry attempts, use the HTTP header `I-Twilio-Idempotency-Token`." That header is not covered by the signature.
- https://www.twilio.com/docs/messaging/guides/webhook-request: requests are `application/x-www-form-urlencoded`; `MessageSid` is "A 34-character unique identifier for the message". It is a signed parameter, so the simulated receiver dedupes on it for this incoming-message fixture.
- Library: `twilio` 6.4.1, `validateRequest` (uses `crypto.timingSafeEqual`).

## Square

- https://developer.squareup.com/docs/webhooks/step3validate: `x-square-hmacsha256-signature`, HMAC-SHA256 of notification URL + raw body with the subscription's signature key; "If you implement signature validation yourself, use a constant-time comparison", and "constant-time comparison support varies by SDK". The Node.js example values (key `asdf1234`, URL `https://example.com/webhook`, body `{"hello":"world"}`) are used in `scripts/01-vectors.mjs`.
- https://developer.squareup.com/docs/webhooks/build-with-webhooks: `event_id` is "The idempotency (UUID) value that uniquely identifies the event".
- Library: `square` 47.0.0, `WebhooksHelper.verifySignature` in `wrapper/WebhooksHelper.js` compares with `===`.

## Paddle

- https://developer.paddle.com/webhooks/signature-verification: `Paddle-Signature: ts=...;h1=...`; signed payload `ts:body`; HMAC-SHA256 with the notification destination's secret key; "The default tolerance between the timestamp and the current time is five seconds". On rotation: "Signatures contain at least one h1. We may add support for secret rotation in the future. During secret rotation, more than one h1 is returned while secrets are rotated out." The same page says the key "does not expire or rotate automatically". Our two-signature Paddle cases therefore test a described future format, not current behavior.
- https://developer.paddle.com/webhooks/respond-to-webhooks: "Use event_id to skip events you've already processed."
- Library: `@paddle/paddle-node-sdk` 3.13.0, `webhooks.isSignatureValid`; `dist/cjs/notifications/helpers/webhooks-validator.js` keeps only the last `h1` it parses, and compares with an XOR loop.

## Zoom

- https://developers.zoom.us/docs/api/webhooks/: message `v0:{x-zm-request-timestamp}:{body}`, HMAC-SHA256 hex with the secret token, prefixed `v0=` in `x-zm-signature`. The page gives no timestamp window. Its Node.js example builds the message from `JSON.stringify(request.body)` and compares with `===`.
- Library: `@zoom/rivet` 0.4.0, `CommonHttpRequest.isEventVerified` (reached through `AwsLambdaReceiver`) hashes `JSON.stringify(payload)` of the parsed body, compares with `===`, and does not check the timestamp. Our Zoom verifier follows the docs and also hashes the re-serialized body.

## Linear

- https://linear.app/developers/webhooks: also says you can check the source IP address against Linear's published list. `Linear-Signature` is a hex HMAC-SHA256 of the raw body; the body's `webhookTimestamp` (milliseconds) should be "within a minute" of receipt "to guard against replay attacks"; `Linear-Delivery` is "A UUID (v4) that uniquely identifies this payload"; `Linear-Timestamp` is also sent as a header.
- Library: `@linear/sdk` 104.3.0, `LinearWebhookClient.verify` (uses `crypto.timingSafeEqual`, then checks `webhookTimestamp` from the body within 60 s and ignores the header). Its `createHandler` comment says: "The handler accepts a resent copy of a request for up to 1 minute after Linear sent it. If an event must not be processed twice, skip requests with a `linear-signature` you already saw." The simulated receiver dedupes on the signature for that reason.
