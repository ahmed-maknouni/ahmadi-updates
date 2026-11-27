const { latest } = require('./_lib');
// Public. The app calls this on every open.
module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Access-Control-Allow-Origin', '*');
  const r = await latest();
  if (!r) return res.status(200).json({ versionCode: 0 });
  res.status(200).json({
    versionCode: r.version_code, versionName: r.version_name, notes: r.notes,
    apkUrl: r.apk_url, sha256: r.sha256, sizeBytes: r.size_bytes, forced: r.forced,
  });
};
