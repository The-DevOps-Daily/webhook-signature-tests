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
| `scripts/01-vectors.mjs` | `results/vectors.json` | Example values published in the GitHub, Slack, Svix, Square and Standard Webhooks (`v2a`) docs verify with our code and with the provider library, and fail with one byte changed. |
| `scripts/02-crosscheck.mjs` | `results/crosscheck.json` | 200 seeded random deliveries per provider: the library accepts our signatures, both reject a one-character change, and where the library can sign (Svix, Stripe, GitHub, Twilio) its signature equals ours. |
| `scripts/03-attacks.mjs` | `results/attacks.json` | 16 cases per provider (controls, attacks, key rotation, body formatting) against our verifier, the library, and a receiver that also dedupes on the documented unique ID. Refuses to write results if any genuine delivery is rejected. |
| `scripts/04-mistakes.mjs` | `results/mistakes.json` | Breaks our verifiers on purpose (no timestamp check, fail-open on a missing header, HMAC over re-serialized JSON, first signature only, undecoded `whsec_` secret, unsigned timestamp header) and fails unless exactly the predicted cases change verdict. |
| `scripts/05-summary.mjs` | `results/summary.md`, `results/matrix.csv` | Refuses results made by different code (each file carries a hash of `lib/`, `scripts/` and the lock file), then writes the tables. |

`lib/schemes.mjs` holds the ten verifiers, `lib/sdks.mjs` the library calls, and `lib/cases.mjs` the cases. Every scheme detail is cited in [docs/sources.md](docs/sources.md).

## Results

The full tables are in [results/summary.md](results/summary.md). In short:

- Every scheme rejected a changed body, a missing signature header, a wrong secret and a rotated-out secret, in our verifier and in each library.
- Schemes that sign a timestamp and check it (Svix, Stripe, Slack, Paddle, Linear) rejected replays 10 minutes and 24 hours later. GitHub, Shopify, Twilio and Square sign no timestamp, and Zoom signs one but its docs and library give no window, so those replays verified.
- Within the window, replays verified everywhere except Paddle (5 s) and Linear (60 s), which also rejected the 2-minute replay.
- GitHub, Shopify, Twilio and Linear send their unique delivery ID in a header outside the signature, so a replay with a fresh ID passes signature check and an ID-based dedupe (for Linear, only inside its 60-second window).
- Svix, Stripe and Paddle put several signatures in one header during key rotation. Our verifiers accepted all four rotation cases. The Paddle Node SDK 3.13.0 reads only the last `h1`, so it accepted two of four.
- Zoom's Rivet library verifies `JSON.stringify` of the parsed body, so it accepted a body with changed whitespace that every raw-bytes verifier rejected.

## Limits

- One run of each deterministic case. These are pass/fail checks, not timings; constant-time comparison is read from library source, not measured.
- Classic HMAC webhooks only: Shopify Web Bot Auth, Twilio shared keys with HMAC-SHA256 and Standard Webhooks `v2a` signing beyond the spec example are not covered.
- We test what each provider documents and what its Node library does. We did not observe real deliveries from any provider.
