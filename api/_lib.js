const crypto = require('crypto');
const SB = () => process.env.SUPABASE_URL;
const KEY = () => process.env.SUPABASE_SERVICE_KEY;
const sbHeaders = (extra = {}) => ({ apikey: KEY(), Authorization: 'Bearer ' + KEY(), ...extra });

exports.sb = async (path, opts = {}) => {
  const r = await fetch(SB() + path, { ...opts, headers: sbHeaders(opts.headers) });
  return r;
};
exports.latest = async () => {
  const r = await exports.sb('/rest/v1/releases?select=*&order=version_code.desc&limit=1');
  const rows = await r.json();
  return rows[0] || null;
};
const sign = (p) => crypto.createHmac('sha256', process.env.SESSION_SECRET).update(p).digest('hex');
exports.makeToken = () => { const exp = Date.now() + 12 * 3600e3; return exp + '.' + sign(String(exp)); };
exports.checkToken = (req) => {
  const t = (req.headers.authorization || '').replace('Bearer ', '');
  const [exp, sig] = t.split('.');
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  const good = sign(exp);
  return sig.length === good.length && crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good));
};
const OWNER = '/storage/v1/object/chunks/_owner/pw.json';
const hashPw = (pw, salt) => crypto.scryptSync(String(pw), salt, 64).toString('hex');
exports.getOwner = async () => {
  const r = await exports.sb(OWNER);
  if (r.status !== 200) return null;
  try { const o = await r.json(); return o && o.hash ? o : null; } catch (e) { return null; }
};
// create=true: only succeeds if no owner password exists yet (storage refuses overwrite without x-upsert)
exports.saveOwner = async (pw, create) => {
  const salt = crypto.randomBytes(16).toString('hex');
  const r = await exports.sb(OWNER, { method: 'POST', body: JSON.stringify({ salt, hash: hashPw(pw, salt) }),
    headers: { 'Content-Type': 'application/json', 'x-upsert': create ? 'false' : 'true' } });
  return r.ok;
};
exports.passwordOk = async (pw) => {
  const o = await exports.getOwner();
  if (!o || !pw) return false;
  const a = Buffer.from(hashPw(pw, o.salt)), b = Buffer.from(o.hash);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};
exports.readBody = (req) => new Promise((res, rej) => {
  const c = []; req.on('data', d => c.push(d)); req.on('end', () => res(Buffer.concat(c))); req.on('error', rej);
});
