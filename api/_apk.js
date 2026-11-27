const crypto = require('crypto');
// SHA-256 fingerprints (hex) of the signing certificates in an APK's v2/v3 signing block.
exports.signerFingerprints = (apk) => {
  let eocd = -1;
  for (let i = apk.length - 22; i >= Math.max(0, apk.length - 70000); i--) if (apk.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('zip');
  const cdOff = apk.readUInt32LE(eocd + 16);
  if (apk.slice(cdOff - 16, cdOff).toString('latin1') !== 'APK Sig Block 42') return [];
  const blockSize = Number(apk.readBigUInt64LE(cdOff - 24));
  const start = cdOff - blockSize - 8;
  let p = start + 8;
  const out = [];
  while (p < cdOff - 24) {
    const len = Number(apk.readBigUInt64LE(p)), id = apk.readUInt32LE(p + 8);
    const val = apk.slice(p + 12, p + 8 + len);
    p += 8 + len;
    if (id !== 0x7109871a && id !== 0xf05368c0) continue;
    const seqLen = val.readUInt32LE(0);
    let q = 4;
    while (q < 4 + seqLen) {
      const sl = val.readUInt32LE(q); const signer = val.slice(q + 4, q + 4 + sl); q += 4 + sl;
      const sdl = signer.readUInt32LE(0); const sd = signer.slice(4, 4 + sdl);
      const dl = sd.readUInt32LE(0);
      const cl = sd.readUInt32LE(4 + dl);
      let c = 8 + dl; const end = c + cl;
      while (c < end) { const l = sd.readUInt32LE(c); out.push(crypto.createHash('sha256').update(sd.slice(c + 4, c + 4 + l)).digest('hex')); c += 4 + l; }
    }
  }
  return [...new Set(out)];
};
