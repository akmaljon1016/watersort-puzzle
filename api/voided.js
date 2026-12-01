// POST /api/voided  {tokens:[purchaseToken...]}  ->  {voided:[tokens from the request that Google Play voided]}
// Queries the Play Developer API "voidedpurchases" (last 30 days, type=1 = in-app incl. consumables) with the
// service account in env PLAY_SA_JSON. Only tokens sent by the caller are ever returned.
const crypto = require('crypto');

const PACKAGE = 'uz.sotvoldiev.watersort';
const MAX_TOKENS = 50;
const MAX_TOKEN_LEN = 512;
const CACHE_MS = 10 * 60 * 1000;
const WINDOW_MS = 30 * 24 * 60 * 60 * 1000;

let cache = { at: 0, set: null, pending: null };
let auth = { token: null, exp: 0 };

const b64url = (b) => Buffer.from(b).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');

async function accessToken() {
  if (auth.token && Date.now() < auth.exp - 60000) return auth.token;
  const sa = JSON.parse(process.env.PLAY_SA_JSON || '{}');
  if (!sa.client_email || !sa.private_key) throw new Error('missing service account');
  const now = Math.floor(Date.now() / 1000);
  const head = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = b64url(JSON.stringify({
    iss: sa.client_email, scope: 'https://www.googleapis.com/auth/androidpublisher',
    aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600,
  }));
  const sig = b64url(crypto.createSign('RSA-SHA256').update(`${head}.${claim}`).sign(sa.private_key));
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: `${head}.${claim}.${sig}` }),
  });
  if (!r.ok) throw new Error(`token ${r.status}`);
  const j = await r.json();
  auth = { token: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000 };
  return auth.token;
}

async function fetchVoided() {
  const at = await accessToken();
  const set = new Set();
  const start = Date.now() - WINDOW_MS + 60 * 60 * 1000; // API rejects anything older than 30 days (clock skew margin)
  let page = null;
  for (let i = 0; i < 50; i++) {
    const u = new URL(`https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${PACKAGE}/purchases/voidedpurchases`);
    u.searchParams.set('type', '1');
    u.searchParams.set('startTime', String(start));
    u.searchParams.set('maxResults', '1000');
    if (page) u.searchParams.set('token', page);
    const r = await fetch(u, { headers: { authorization: `Bearer ${at}` } });
    if (!r.ok) throw new Error(`voided ${r.status} ${(await r.text()).slice(0, 300)}`);
    const j = await r.json();
    for (const v of j.voidedPurchases || []) if (v.purchaseToken) set.add(v.purchaseToken);
    page = j.tokenPagination && j.tokenPagination.nextPageToken;
    if (!page) break;
  }
  return set;
}

async function voidedSet() {
  if (cache.set && Date.now() - cache.at < CACHE_MS) return cache.set;
  if (!cache.pending) {
    cache.pending = fetchVoided()
      .then((set) => { cache = { at: Date.now(), set, pending: null }; return set; })
      .catch((e) => { cache.pending = null; throw e; });
  }
  return cache.pending;
}

async function readBody(req) {
  if (req.body !== undefined && req.body !== null) {
    if (typeof req.body === 'string') return JSON.parse(req.body);
    if (Buffer.isBuffer(req.body)) return JSON.parse(req.body.toString('utf8'));
    return req.body;
  }
  let raw = '';
  for await (const c of req) { raw += c; if (raw.length > 64 * 1024) throw new Error('too large'); }
  return JSON.parse(raw);
}

module.exports = async (req, res) => {
  res.setHeader('cache-control', 'no-store');
  if (req.method !== 'POST') { res.setHeader('allow', 'POST'); return res.status(405).json({ error: 'method not allowed' }); }
  let body;
  try { body = await readBody(req); } catch { return res.status(400).json({ error: 'invalid json' }); }
  const tokens = body && body.tokens;
  if (!Array.isArray(tokens) || tokens.length > MAX_TOKENS ||
      !tokens.every((t) => typeof t === 'string' && t.length > 0 && t.length <= MAX_TOKEN_LEN)) {
    return res.status(400).json({ error: `tokens must be an array of 0..${MAX_TOKENS} non-empty strings` });
  }
  if (tokens.length === 0) return res.status(200).json({ voided: [] });
  try {
    const set = await voidedSet();
    return res.status(200).json({ voided: [...new Set(tokens)].filter((t) => set.has(t)) });
  } catch (e) {
    console.error('voided lookup failed:', e.message);
    return res.status(502).json({ error: 'upstream unavailable' });
  }
};
