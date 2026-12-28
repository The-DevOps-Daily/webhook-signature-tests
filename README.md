# webhook-signature-tests

```bash
npm ci
npm run all
```

Runs offline in under 2 minutes on a Raspberry Pi, needs no accounts or keys, and sends nothing to any provider. All secrets are fake values derived from fixed labels. Tested with Node 24.

This repo checks how ten webhook signature schemes hold up against common attacks: Svix (Standard Webhooks), Stripe, GitHub, Shopify, Slack, Twilio, Square, Paddle, Zoom and Linear. For each one it has a verifier written from the provider's docs, and it runs every case against that verifier and against the provider's own Node library.

## What each stage does

| Script | Output | What it checks |
| --- | --- | --- |
| `scripts/01-vectors.mjs` | `results/vectors.json` | Example values published in the GitHub, Slack, Svix and Square docs verify with our code and with the provider library, and both reject them with one byte changed. The Standard Webhooks `v2a` (ed25519) example verifies with `node:crypto` and the `standardwebhooks` library. |
| `scripts/02-crosscheck.mjs` | `results/crosscheck.json` | 200 seeded random deliveries per provider: the library accepts our signatures, both reject a one-character change, and where we compared signers (Svix, Stripe, GitHub, Shopify, Twilio) the library's signature equals ours. Fails if any count is short. |
| `scripts/03-attacks.mjs` | `results/attacks.json` | 17 cases per provider against our verifier and the library, plus a simulated receiver (our verifier and an ID store). A library exception that is not its own verification error is recorded as `error`, not as a rejection. Refuses to write results if the baseline genuine delivery is not accepted by both. |
| `scripts/04-mistakes.mjs` | `results/mistakes.json` | Breaks our verifiers on purpose (no timestamp check, fail-open on a missing header, HMAC over re-serialized JSON, first signature only, undecoded `whsec_` secret, unsigned timestamp header) and fails unless exactly the predicted cases change verdict. |
| `scripts/05-summary.mjs` | `results/summary.md`, `results/matrix.csv` | Refuses results that failed their own checks, came from different code (each file carries a hash of `lib/`, `scripts/` and the lock file) or from different Node versions, then writes the tables. |

`lib/schemes.mjs` holds the ten verifiers, `lib/sdks.mjs` the library calls, and `lib/cases.mjs` the cases. Every scheme detail is cited in [docs/sources.md](docs/sources.md).

## Results

The full tables are in [results/summary.md](results/summary.md). In short:

- Every scheme rejected a changed body, a wrong secret and a rotated-out secret, in our verifier and in each library. A missing signature header was rejected by all our verifiers; the Slack, Paddle and Linear libraries threw a `TypeError` instead.
- Svix, Stripe, Slack, Paddle and Linear sign a timestamp and check it, and rejected replays 10 minutes and 24 hours later. GitHub, Shopify, Twilio and Square sign no timestamp. Zoom signs one, but its docs and library give no window. Those replays verified.
- A 2-minute replay verified for every scheme except Paddle (5 s window) and Linear (60 s window).
- With an ID store, the only attacks left were a fresh delivery ID for GitHub and Shopify (their documented IDs are unsigned headers) and every replay for Zoom (no ID described).
- Svix and Stripe send several signatures in one header during key rotation. Paddle describes the same for a possible future rotation feature; the Paddle Node SDK 3.13.0 reads only the last `h1`, so it accepted two of our four such deliveries.
- Zoom's docs and its Rivet library verify `JSON.stringify` of the parsed body, so whitespace changes verify for Zoom and for no other scheme.

## Limits

- One run of each deterministic case. These are pass/fail checks, not timings; constant-time comparison is read from library source, not measured.
- The simulated receiver uses our verifiers, an ID store that already holds the original delivery and never expires, and one policy per provider (the dedupe key in `lib/schemes.mjs`). Other policies are possible.
- Classic HMAC webhooks only: Shopify Web Bot Auth, Twilio shared keys with HMAC-SHA256 and Standard Webhooks `v2a` signing beyond the spec example are not covered.
- We test what each provider documents and what its Node library does. We did not observe real deliveries from any provider.
