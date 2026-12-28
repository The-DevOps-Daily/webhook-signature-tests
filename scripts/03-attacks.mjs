// Stage 3: run every case against our documented verifier and the provider's own library.
import { schemes } from '../lib/schemes.mjs';
import { sdks } from '../lib/sdks.mjs';
import { CASES, build, secretsFor, signed, dedupeKey } from '../lib/cases.mjs';
import { writeResult } from '../lib/core.mjs';

// The simulated receiver: OUR verifier plus an ID store keyed on the unique ID each provider's
// docs (or, for Linear, its SDK) describe. For attack cases the store already holds the original
// delivery's ID, as if the attacker captured a delivery the receiver processed. Entries never
// expire. Library verdicts are reported separately and do not feed this column.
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
    const verdict = (r) => (r.error ? 'error' : r.ok ? 'accept' : 'reject');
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
      agree: !sdk.error && ours.ok === sdk.ok,
      receiver,
      receiverReason: !ours.ok ? ours.reason : receiver === 'reject' ? 'duplicate ID' : scheme.dedupe ? 'new ID' : 'no unique ID described',
    };
    if (c.expect && (row.ours !== c.expect || row.sdk !== c.expect)) unexpected++;
    if (sdk.error && c.id !== 'sig-missing') {
      console.error(`Unexpected library error outside the missing-header case: ${scheme.id} ${c.id}: ${sdk.reason}`);
      process.exit(1);
    }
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
  passed: true,
  cases: Object.fromEntries((await import('../lib/cases.mjs')).CASES.map((c) => [c.id, c])),
  sdks: Object.fromEntries(Object.entries(sdks).map(([k, v]) => [k, { pkg: v.pkg, version: v.version, call: v.call }])),
  rows,
});
const disagree = rows.filter((r) => r.applicable && !r.agree);
const errors = rows.filter((r) => r.sdk === 'error');
console.log(`${rows.length} rows, ${rows.filter((r) => r.applicable).length} applicable, ${disagree.length} where our verifier and the library differ (${errors.length} of them library errors), ${unexpected} rows differing from the safe expectation`);
for (const r of disagree) console.log(`  disagree ${r.scheme} ${r.case}: ours=${r.ours} (${r.oursReason}) sdk=${r.sdk} (${r.sdkReason})`);
console.log(`wrote ${file}`);
