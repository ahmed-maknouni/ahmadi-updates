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
exports.passwordOk = (pw) => {
  const a = Buffer.from(String(pw || '')), b = Buffer.from(process.env.ADMIN_PASSWORD || '');
  return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
};
exports.readBody = (req) => new Promise((res, rej) => {
  const c = []; req.on('data', d => c.push(d)); req.on('end', () => res(Buffer.concat(c))); req.on('error', rej);
});
