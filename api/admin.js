const crypto = require('crypto');
const { verifyApk } = require('./_apk');
const { sb, latest, makeToken, checkToken, passwordOk, getOwner, saveOwner, readBody } = require('./_lib');
const gh = (path, opts = {}) => fetch('https://api.github.com' + path, { ...opts, headers: {
  Authorization: 'Bearer ' + process.env.GITHUB_TOKEN, Accept: 'application/vnd.github+json',
  'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'ahmadi-updates', ...(opts.headers || {}) } });

module.exports = async (req, res) => {
  const action = req.query.action;
  try {
    if (action === 'status') return res.json({ setup: !(await getOwner()) });
    if (action === 'setup') {
      const body = JSON.parse((await readBody(req)).toString() || '{}');
      const pw = String(body.password || '');
      if (pw.length < 8) return res.status(400).json({ error: 'كلمة السر لازم تكون 8 حروف أو أكتر' });
      if (await getOwner()) return res.status(403).json({ error: 'كلمة السر متعيّنة بالفعل' });
      if (!(await saveOwner(pw, true))) return res.status(403).json({ error: 'كلمة السر متعيّنة بالفعل' });
      return res.json({ token: makeToken() });
    }
    if (action === 'login') {
      const body = JSON.parse((await readBody(req)).toString() || '{}');
      if (!(await passwordOk(body.password))) { await new Promise(r => setTimeout(r, 800)); return res.status(401).json({ error: 'كلمة السر غلط' }); }
      return res.json({ token: makeToken() });
    }
    if (!checkToken(req)) return res.status(401).json({ error: 'سجّل الدخول' });

    if (action === 'setpw') {
      const body = JSON.parse((await readBody(req)).toString() || '{}');
      if (!(await passwordOk(body.old))) return res.status(401).json({ error: 'كلمة السر الحالية غلط' });
      if (String(body.password || '').length < 8) return res.status(400).json({ error: 'كلمة السر لازم تكون 8 حروف أو أكتر' });
      await saveOwner(body.password, false);
      return res.json({ ok: true });
    }
    if (action === 'list') {
      const r = await sb('/rest/v1/releases?select=*&order=version_code.desc');
      return res.json(await r.json());
    }
    // Browser sends the APK in <=4MB pieces (Vercel body limit); pieces wait in private Supabase storage.
    if (action === 'chunk') {
      const { upload, i } = req.query;
      if (!/^[a-f0-9-]{8,40}$/.test(upload) || !/^\d{1,5}$/.test(i)) return res.status(400).json({ error: 'bad' });
      const buf = await readBody(req);
      const r = await sb(`/storage/v1/object/chunks/${upload}/${String(i).padStart(5, '0')}`, {
        method: 'POST', body: buf, headers: { 'Content-Type': 'application/octet-stream', 'x-upsert': 'true' } });
      return res.status(r.ok ? 200 : 500).json({ ok: r.ok });
    }
    if (action === 'finalize') {
      const m = JSON.parse((await readBody(req)).toString());
      const { upload, versionName, versionCode, notes, forced } = m;
      if (!/^[a-f0-9-]{8,40}$/.test(upload) || !versionName) return res.status(400).json({ error: 'بيانات ناقصة' });
      if (!Number.isInteger(versionCode) || versionCode < 1) return res.status(400).json({ error: 'رقم الإصدار لازم يكون رقم صحيح من غير كسور أو حروف (مثال: 12)' });
      const cur = await latest();
      if (cur && versionCode <= cur.version_code) return res.status(400).json({ error: `رقم الإصدار لازم يكون أكبر من ${cur.version_code}` });
      const list = await (await sb('/storage/v1/object/list/chunks', { method: 'POST',
        body: JSON.stringify({ prefix: upload, limit: 1000, sortBy: { column: 'name', order: 'asc' } }),
        headers: { 'Content-Type': 'application/json' } })).json();
      if (!list.length) return res.status(400).json({ error: 'مفيش ملف مرفوع' });
      const parts = [];
      for (const o of list) parts.push(Buffer.from(await (await sb(`/storage/v1/object/chunks/${upload}/${o.name}`)).arrayBuffer()));
      const apk = Buffer.concat(parts);
      if (apk.slice(0, 2).toString() !== 'PK') return res.status(400).json({ error: 'الملف مش APK' });
      let fps;
      try { fps = verifyApk(apk).fingerprints; } catch (e) {
        const msg = e.message === 'nosig' ? 'الملف مش موقّع بتوقيع v2 أو v3 (الافتراضي في Gradle). مش هقبله'
          : 'التوقيع بتاع الملف مش سليم أو الملف اتعدّل بعد التوقيع (' + e.message + '). اترفض عشان الأمان';
        return res.status(400).json({ error: msg });
      }
      let known = (process.env.KNOWN_SIGNERS || '').toLowerCase().split(/[\s,]+/).filter(Boolean);
      const sr = await sb('/storage/v1/object/chunks/_owner/signer.json');
      if (sr.status === 200) { try { known = known.concat((await sr.json()).fps || []); } catch (e) {} }
      if (known.length) {
        if (!fps.some(f => known.includes(f))) return res.status(400).json({ error: 'توقيع الملف مش هو توقيع الأحمدي المعتمد. اترفض عشان الأمان: لازم الـ APK يتبني بنفس مفتاح التوقيع بتاع الإصدارات القديمة (الملف ده توقيعه ' + fps[0].slice(0, 16).toUpperCase() + '...)' });
      } else {
        if (!m.trustSigner || !fps.includes(String(m.trustSigner).toLowerCase())) return res.status(409).json({ needConfirm: true, fingerprint: fps[0] });
        await sb('/storage/v1/object/chunks/_owner/signer.json', { method: 'POST', body: JSON.stringify({ fps: [String(m.trustSigner).toLowerCase()] }),
          headers: { 'Content-Type': 'application/json', 'x-upsert': 'false' } });
      }
      const sha256 = crypto.createHash('sha256').update(apk).digest('hex');
      const repo = process.env.GITHUB_REPO; // e.g. owner/ahmadi-releases
      const tag = 'v' + versionCode;
      const rel = await (await gh(`/repos/${repo}/releases`, { method: 'POST',
        body: JSON.stringify({ tag_name: tag, name: 'الأحمدي ' + versionName, body: notes || '' }) })).json();
      if (!rel.upload_url) return res.status(500).json({ error: 'GitHub: ' + (rel.message || 'فشل') });
      const up = await fetch(rel.upload_url.replace('{?name,label}', '') + '?name=ahmadi-' + versionCode + '.apk', {
        method: 'POST', body: apk, headers: { Authorization: 'Bearer ' + process.env.GITHUB_TOKEN,
          'Content-Type': 'application/vnd.android.package-archive', 'User-Agent': 'ahmadi-updates' } });
      const asset = await up.json();
      if (!asset.browser_download_url) return res.status(500).json({ error: 'رفع GitHub فشل' });
      const ins = await sb('/rest/v1/releases', { method: 'POST', body: JSON.stringify({
        version_code: versionCode, version_name: versionName, notes: notes || '', apk_url: asset.browser_download_url,
        sha256, size_bytes: apk.length, forced: forced === true }),
        headers: { 'Content-Type': 'application/json', Prefer: 'return=minimal' } });
      if (!ins.ok) return res.status(500).json({ error: 'قاعدة البيانات رفضت' });
      await sb('/storage/v1/object/chunks', { method: 'DELETE', body: JSON.stringify({ prefixes: list.map(o => `${upload}/${o.name}`) }),
        headers: { 'Content-Type': 'application/json' } });
      return res.json({ ok: true, sha256, apkUrl: asset.browser_download_url });
    }
    res.status(404).json({ error: 'unknown' });
  } catch (e) { res.status(500).json({ error: 'خطأ: ' + e.message }); }
};
