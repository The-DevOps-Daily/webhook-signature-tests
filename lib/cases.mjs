// The test cases. Each one builds a request from a valid signed delivery, changes one thing,
// and says what a safe receiver should do with it.
import { T0 } from './core.mjs';

export const SIG_HEADER = {
  svix: 'svix-signature',
  stripe: 'stripe-signature',
  github: 'x-hub-signature-256',
  shopify: 'x-shopify-hmac-sha256',
  slack: 'x-slack-signature',
  twilio: 'x-twilio-signature',
  square: 'x-square-hmacsha256-signature',
  paddle: 'paddle-signature',
  zoom: 'x-zm-signature',
  linear: 'linear-signature',
};

export const CASES = [
  { id: 'valid', group: 'control', label: 'Genuine delivery, verified 1 s after signing', expect: 'accept' },
  { id: 'clock-skew-30s', group: 'availability', label: 'Genuine delivery, receiver clock 30 s ahead', expect: null },
  { id: 'body-edited', group: 'attack', label: 'One payload value changed (4200 to 4201)', expect: 'reject' },
  { id: 'sig-missing', group: 'attack', label: 'Signature header removed', expect: 'reject' },
  { id: 'wrong-secret', group: 'attack', label: 'Signed with a secret the receiver never had', expect: 'reject' },
  { id: 'rotated-out', group: 'attack', label: 'Signed only with the old secret after rotation', expect: 'reject' },
  { id: 'replay-2m', group: 'attack', label: 'Captured delivery replayed 2 min later', expect: 'reject' },
  { id: 'replay-10m', group: 'attack', label: 'Captured delivery replayed 10 min later', expect: 'reject' },
  { id: 'replay-24h', group: 'attack', label: 'Captured delivery replayed 24 h later', expect: 'reject' },
  { id: 'ts-refreshed', group: 'attack', label: 'Replayed 24 h later with the timestamp set to now', expect: 'reject' },
  { id: 'id-changed', group: 'attack', label: 'Replayed with the dedupe key changed (dedupe bypass)', expect: 'reject' },
  { id: 'rotation-new-receiver-oldfirst', group: 'rotation', label: 'Two signatures in one header: old+new signatures (old first), receiver on new secret', expect: 'accept' },
  { id: 'rotation-new-receiver-newfirst', group: 'rotation', label: 'Two signatures in one header: new+old signatures (new first), receiver on new secret', expect: 'accept' },
  { id: 'rotation-old-receiver-oldfirst', group: 'rotation', label: 'Two signatures in one header: old+new signatures (old first), receiver on old secret', expect: 'accept' },
  { id: 'rotation-old-receiver-newfirst', group: 'rotation', label: 'Two signatures in one header: new+old signatures (new first), receiver on old secret', expect: 'accept' },
  { id: 'reformatted', group: 'body-bytes', label: 'Same JSON, different whitespace (form: params reordered)', expect: null },
  { id: 'trailing-newline', group: 'body-bytes', label: 'Newline appended to the body', expect: null },
];

// The value a receiver would dedupe on, read from the request the way a receiver would.
export function dedupeKey(scheme, req) {
  if (!scheme.dedupe) return null;
  if (scheme.dedupe.where === 'header') return req.headers[scheme.dedupe.name] ?? null;
  if (scheme.form) return new URLSearchParams(req.body).get(scheme.dedupe.name);
  try {
    return String(JSON.parse(req.body)[scheme.dedupe.name] ?? '') || null;
  } catch {
    return null;
  }
}

export function secretsFor(scheme) {
  return {
    current: scheme.secret(`${scheme.id}:current`),
    old: scheme.secret(`${scheme.id}:old`),
    attacker: scheme.secret(`${scheme.id}:attacker`),
  };
}

export function signed(scheme, secrets, { ts = T0, n = 1 } = {}) {
  const id = scheme.makeId(n);
  const body = scheme.body({ ts, id });
  const headers = scheme.sign({ url: scheme.url, body, ts, id, secrets });
  return { url: scheme.url, method: 'POST', headers, body, id };
}

function without(headers, name) {
  const h = { ...headers };
  delete h[name];
  return h;
}

// Returns { applicable, why?, req, now, secret } for one scheme and case.
export function build(scheme, caseId) {
  const s = secretsFor(scheme);
  const valid = signed(scheme, [s.current]);
  const at = (req, now, secret = s.current) => ({ applicable: true, req, now, secret });
  const na = (why) => ({ applicable: false, why });

  switch (caseId) {
    case 'valid':
      return at(valid, T0 + 1);
    case 'clock-skew-30s':
      return at(valid, T0 + 30);
    case 'body-edited': {
      const count = valid.body.split('4200').length - 1;
      if (count !== 1) throw new Error(`${scheme.id}: expected one 4200 in body, found ${count}`);
      return at({ ...valid, body: valid.body.replace('4200', '4201') }, T0 + 1);
    }
    case 'sig-missing':
      return at({ ...valid, headers: without(valid.headers, SIG_HEADER[scheme.id]) }, T0 + 1);
    case 'wrong-secret':
      return at(signed(scheme, [s.attacker]), T0 + 1);
    case 'rotated-out':
      return at(signed(scheme, [s.old]), T0 + 1);
    case 'replay-2m':
      return at(valid, T0 + 120);
    case 'replay-10m':
      return at(valid, T0 + 600);
    case 'replay-24h':
      return at(valid, T0 + 86400);
    case 'ts-refreshed':
      if (!scheme.refreshTimestamp) return na('no timestamp in the scheme');
      return at(scheme.refreshTimestamp(valid, T0 + 86400), T0 + 86400);
    case 'id-changed': {
      if (!scheme.dedupe) return na('docs describe no unique delivery ID');
      const current = dedupeKey(scheme, valid);
      if (!current) throw new Error(`${scheme.id}: no dedupe key in the valid delivery`);
      // A fresh value of the same length and alphabet: flip the last character.
      const fresh = current.slice(0, -1) + (current.at(-1) === 'a' ? 'b' : 'a');
      if (scheme.dedupe.where === 'header') {
        return at({ ...valid, headers: { ...valid.headers, [scheme.dedupe.name]: fresh } }, T0 + 1);
      }
      if (valid.body.split(current).length !== 2) throw new Error(`${scheme.id}: dedupe key not found exactly once in body`);
      return at({ ...valid, body: valid.body.replace(current, fresh) }, T0 + 1);
    }
    case 'rotation-new-receiver-oldfirst':
    case 'rotation-new-receiver-newfirst':
    case 'rotation-old-receiver-oldfirst':
    case 'rotation-old-receiver-newfirst': {
      if (!scheme.multiSig) return na('header carries one signature');
      const order = caseId.endsWith('oldfirst') ? [s.old, s.current] : [s.current, s.old];
      const receiver = caseId.includes('-new-receiver-') ? s.current : s.old;
      return at(signed(scheme, order), T0 + 1, receiver);
    }
    case 'reformatted': {
      if (scheme.form) {
        const reordered = new URLSearchParams([...new URLSearchParams(valid.body)].reverse()).toString();
        return at({ ...valid, body: reordered }, T0 + 1);
      }
      // Pretty bodies become compact, compact bodies become pretty. Either way the bytes change.
      const obj = JSON.parse(valid.body);
      const compact = JSON.stringify(obj);
      const body = valid.body === compact ? JSON.stringify(obj, null, 2) : compact;
      if (body === valid.body) throw new Error(`${scheme.id}: reformatting did not change the bytes`);
      return at({ ...valid, body }, T0 + 1);
    }
    case 'trailing-newline':
      return at({ ...valid, body: `${valid.body}\n` }, T0 + 1);
    default:
      throw new Error(`unknown case ${caseId}`);
  }
}
