// Stage 4: break our verifiers on purpose. Each entry is a common receiver mistake, applied to
// the schemes it fits. We predict which cases change verdict, run every case, and fail if the
// prediction and the result differ. This proves the cases can catch each mistake.
import { schemes, byId } from '../lib/schemes.mjs';
import { CASES, build, secretsFor, signed } from '../lib/cases.mjs';
import { T0, writeResult } from '../lib/core.mjs';


const MISTAKES = [
  {
    id: 'skip-timestamp',
    label: 'Signature checked, timestamp age never checked',
    schemes: ['svix', 'stripe', 'slack', 'paddle', 'linear'],
    opts: { skipTimestamp: true },
    // Replays get through. With a 5 s or 60 s window the 2 min replay was already stopped, and
    // Paddle's genuine 30 s skew case starts passing too.
    predict: (s) => ['replay-10m', 'replay-24h', ...(s.tolerance < 120 ? ['replay-2m'] : []), ...(s.id === 'paddle' ? ['clock-skew-30s'] : [])],
  },
  {
    id: 'fail-open',
    label: 'Missing signature header treated as "nothing to check"',
    schemes: schemes.map((s) => s.id),
    opts: { failOpen: true },
    predict: () => ['sig-missing'],
  },
  {
    id: 'parsed-body',
    label: 'HMAC computed over JSON.stringify(parsed body) instead of the raw bytes',
    // Not Zoom: Zoom's docs and library verify the parsed body on purpose.
    schemes: schemes.filter((s) => !s.form && s.id !== 'zoom').map((s) => s.id),
    opts: { parsedBody: true },
    // Pretty-printed bodies: everything the correct verifier accepted now fails, including the
    // replays that schemes without a timestamp accept.
    predict: (s, applicable, accepted) => [...accepted],
  },
  {
    id: 'first-signature-only',
    label: 'Only the first signature in the header is checked',
    schemes: ['svix', 'stripe', 'paddle'],
    opts: { firstSigOnly: true },
    predict: () => ['rotation-new-receiver-oldfirst', 'rotation-old-receiver-newfirst'],
  },
  {
    id: 'secret-not-decoded',
    label: 'whsec_ secret used as text instead of base64-decoding it',
    schemes: ['svix'],
    opts: { rawSecret: true },
    predict: (s, applicable, accepted) => [...accepted],
  },
  {
    id: 'unsigned-timestamp-header',
    label: 'Age checked from the unsigned Linear-Timestamp header, not webhookTimestamp in the body',
    schemes: ['linear'],
    opts: { headerTimestamp: true },
    extraCase: 'header-ts-refreshed',
    predict: () => ['header-ts-refreshed'],
  },
  {
    id: 'zoom-add-window',
    label: 'Fix, not a mistake: Zoom receiver adds its own 300 s window on the signed timestamp',
    schemes: ['zoom'],
    opts: { tolerance: 300 },
    predict: () => ['replay-10m', 'replay-24h'],
  },
];

// Linear only: replay 24 h later with the unsigned header refreshed and the body untouched.
function headerTsRefreshed() {
  const s = byId.linear;
  const { current } = secretsFor(s);
  const req = signed(s, [current]);
  return { applicable: true, req: { ...req, headers: { ...req.headers, 'linear-timestamp': String((T0 + 86400) * 1000) } }, now: T0 + 86400, secret: current };
}

const rows = [];
let mismatches = 0;
for (const m of MISTAKES) {
  for (const sid of m.schemes) {
    const s = byId[sid];
    const caseIds = CASES.map((c) => c.id).concat(m.extraCase ? [m.extraCase] : []);
    const applicable = new Set();
    const accepted = new Set();
    const flipped = [];
    for (const cid of caseIds) {
      const b = cid === 'header-ts-refreshed' ? headerTsRefreshed() : build(s, cid);
      if (!b.applicable) continue;
      applicable.add(cid);
      const base = s.verify(b.req, { secret: b.secret, now: b.now }).ok;
      if (base) accepted.add(cid);
      const broken = s.verify(b.req, { secret: b.secret, now: b.now, ...m.opts }).ok;
      if (base !== broken) flipped.push(cid);
    }
    const predicted = m.predict(s, applicable, accepted).filter((c) => applicable.has(c));
    const match = predicted.length === flipped.length && predicted.every((c) => flipped.includes(c));
    if (!match) mismatches++;
    rows.push({ mistake: m.id, label: m.label, scheme: sid, predicted: predicted.sort(), flipped: flipped.sort(), match });
  }
}

const file = writeResult('mistakes.json', { passed: mismatches === 0, rows, mismatches });
for (const r of rows) console.log(`${r.match ? 'ok  ' : 'FAIL'} ${r.mistake.padEnd(26)} ${r.scheme.padEnd(7)} flipped: ${r.flipped.join(', ') || '(none)'}`);
const fixes = rows.filter((r) => r.mistake === 'zoom-add-window').length;
console.log(`${rows.length - fixes} mistake/scheme pairs and ${fixes} fix, ${mismatches} where the prediction was wrong`);
console.log(`wrote ${file}`);
if (mismatches) process.exit(1);
