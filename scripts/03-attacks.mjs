// Stage 3: run every case against our documented verifier and the provider's own library.
import { schemes } from '../lib/schemes.mjs';
import { sdks } from '../lib/sdks.mjs';
import { CASES, build, secretsFor, signed } from '../lib/cases.mjs';
import { writeResult } from '../lib/core.mjs';

// The receiver layer: signature check plus a dedupe store keyed on the unique delivery or event
// ID each provider's docs describe. For attack cases the store already holds the original delivery's ID (the attacker
// captured a delivery the receiver processed). The store never expires entries here.
function dedupeKey(scheme, req) {
  if (!scheme.dedupe) return null;
  if (scheme.dedupe.where === 'header') return req.headers[scheme.dedupe.name] ?? null;
  try {
    return JSON.parse(req.body)[scheme.dedupe.name] ?? null;
  } catch {
    return null;
  }
}

const rows = [];
let unexpected = 0;
for (const scheme of schemes) {
  for (const c of CASES) {
    const b = build(scheme, c.id);
    if (!b.applicable) {
      rows.push({ scheme: scheme.id, case: c.id, applicable: false, why: b.why });
      continue;
    }
    const ours = scheme.verify(b.req, { secret: b.secret, now: b.now });
    const sdk = await sdks[scheme.id].verify(b.req, { secret: b.secret, now: b.now });
    const verdict = (r) => (r.ok ? 'accept' : 'reject');
    const seen = new Set();
    if (c.group === 'attack') seen.add(dedupeKey(scheme, signed(scheme, [secretsFor(scheme).current])));
    const key = dedupeKey(scheme, b.req);
    const receiver = !ours.ok ? 'reject' : key !== null && seen.has(key) ? 'reject' : 'accept';
    const row = {
      scheme: scheme.id,
      case: c.id,
      applicable: true,
      expect: c.expect,
      ours: verdict(ours),
      oursReason: ours.reason,
      sdk: verdict(sdk),
      sdkReason: sdk.reason,
      agree: ours.ok === sdk.ok,
      receiver,
      receiverReason: !ours.ok ? ours.reason : receiver === 'reject' ? 'duplicate ID' : scheme.dedupe ? 'new ID' : 'no unique ID in docs',
    };
    if (c.expect && (row.ours !== c.expect || row.sdk !== c.expect)) unexpected++;
    rows.push(row);
  }
}

// The harness must accept every genuine delivery, or a "reject" means nothing.
const controls = rows.filter((r) => r.case === 'valid');
const broken = controls.filter((r) => r.ours !== 'accept' || r.sdk !== 'accept');
if (broken.length) {
  console.error('Control case failed, refusing to write results:', broken);
  process.exit(1);
}

const file = writeResult('attacks.json', {
  cases: Object.fromEntries((await import('../lib/cases.mjs')).CASES.map((c) => [c.id, c])),
  sdks: Object.fromEntries(Object.entries(sdks).map(([k, v]) => [k, { pkg: v.pkg, version: v.version, call: v.call }])),
  rows,
});
const disagree = rows.filter((r) => r.applicable && !r.agree);
console.log(`${rows.length} rows, ${rows.filter((r) => r.applicable).length} applicable, ${disagree.length} where our verifier and the SDK disagree, ${unexpected} rows differing from the safe expectation`);
for (const r of disagree) console.log(`  disagree ${r.scheme} ${r.case}: ours=${r.ours} (${r.oursReason}) sdk=${r.sdk} (${r.sdkReason})`);
console.log(`wrote ${file}`);
