const crypto = require('crypto');
const ALGO = { // signature algorithm id -> [hash, kind]
  0x0101: ['sha256', 'pss'], 0x0102: ['sha512', 'pss'], 0x0103: ['sha256', 'pkcs1'], 0x0104: ['sha512', 'pkcs1'],
  0x0201: ['sha256', 'ec'], 0x0202: ['sha512', 'ec'] };
const DIGEST_HASH = { 0x0101: 'sha256', 0x0103: 'sha256', 0x0201: 'sha256', 0x0102: 'sha512', 0x0104: 'sha512', 0x0202: 'sha512' };
const lp = (b, o) => { const l = b.readUInt32LE(o); return [b.slice(o + 4, o + 4 + l), o + 4 + l]; };

function contentDigest(apk, hash, sbStart, cdOff, eocd) {
  const parts = [];
  const eocdCopy = Buffer.from(apk.slice(eocd)); eocdCopy.writeUInt32LE(sbStart, 16);
  const sections = [apk.slice(0, sbStart), apk.slice(cdOff, eocd), eocdCopy];
  let n = 0;
  for (const sec of sections) {
    for (let i = 0; i < sec.length; i += 1048576) {
      const ch = sec.slice(i, Math.min(sec.length, i + 1048576));
      const h = crypto.createHash(hash); const hd = Buffer.alloc(5); hd[0] = 0xa5; hd.writeUInt32LE(ch.length, 1);
      h.update(hd); h.update(ch); parts.push(h.digest()); n++;
    }
  }
  const top = crypto.createHash(hash); const hd = Buffer.alloc(5); hd[0] = 0x5a; hd.writeUInt32LE(n, 1);
  top.update(hd); for (const p of parts) top.update(p);
  return top.digest();
}

// Verifies the APK Signature Scheme v2/v3 blocks like apksigner: signatures over signed data,
// content digests over the whole file, certificate matches signing key.
// Returns { fingerprints: [sha256 hex of signing certs], verified: true } or throws Error('reason').
exports.verifyApk = (apk) => {
  let eocd = -1;
  for (let i = apk.length - 22; i >= Math.max(0, apk.length - 70000); i--) if (apk.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('zip');
  const cdOff = apk.readUInt32LE(eocd + 16);
  if (apk.slice(cdOff - 16, cdOff).toString('latin1') !== 'APK Sig Block 42') throw new Error('nosig');
  const blockSize = Number(apk.readBigUInt64LE(cdOff - 24));
  const sbStart = cdOff - blockSize - 8;
  if (sbStart < 0 || Number(apk.readBigUInt64LE(sbStart)) !== blockSize) throw new Error('badblock');
  let p = sbStart + 8; const fps = []; let blocks = 0;
  while (p < cdOff - 24) {
    const len = Number(apk.readBigUInt64LE(p)), id = apk.readUInt32LE(p + 8);
    const val = apk.slice(p + 12, p + 8 + len); p += 8 + len;
    if (id !== 0x7109871a && id !== 0xf05368c0) continue;
    blocks++;
    const [seq] = lp(val, 0);
    let q = 0, signers = 0;
    while (q < seq.length) {
      let signer; [signer, q] = lp(seq, q); signers++;
      const [sd, o1] = lp(signer, 0);
      const [sigs, o2] = lp(signer, id === 0xf05368c0 ? o1 + 8 : o1); // v3 has minSdk,maxSdk here
      const [pub] = lp(signer, o2);
      // signatures
      let verifiedSig = false, o = 0, bestAlgo = null;
      while (o < sigs.length) {
        let one; [one, o] = lp(sigs, o);
        const algo = one.readUInt32LE(0); const [sig] = lp(one, 4);
        const a = ALGO[algo]; if (!a) continue;
        const key = crypto.createPublicKey({ key: pub, format: 'der', type: 'spki' });
        const opts = a[1] === 'pss' ? { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: a[0] === 'sha256' ? 32 : 64 }
          : a[1] === 'pkcs1' ? { key, padding: crypto.constants.RSA_PKCS1_PADDING } : { key, dsaEncoding: 'der' };
        if (!crypto.verify(a[0], sd, opts, sig)) throw new Error('badsig');
        verifiedSig = true; bestAlgo = algo;
      }
      if (!verifiedSig) throw new Error('nosupportedsig');
      // signed data: digests, certificates
      const [digests, s1] = lp(sd, 0);
      const [certs] = lp(sd, s1);
      let d = 0, checked = 0;
      while (d < digests.length) {
        let one; [one, d] = lp(digests, d);
        const algo = one.readUInt32LE(0); const [dg] = lp(one, 4);
        const h = DIGEST_HASH[algo]; if (!h) continue;
        if (!contentDigest(apk, h, sbStart, cdOff, eocd).equals(dg)) throw new Error('baddigest');
        checked++;
      }
      if (!checked) throw new Error('nodigest');
      // first cert must hold the signing key
      let c = 0, first = true;
      while (c < certs.length) {
        let der; [der, c] = lp(certs, c);
        if (first) {
          const spki = new crypto.X509Certificate(der).publicKey.export({ type: 'spki', format: 'der' });
          if (!spki.equals(pub)) throw new Error('keymismatch');
          first = false; fps.push(crypto.createHash('sha256').update(der).digest('hex'));
        }
      }
    }
    if (!signers) throw new Error('nosigners');
  }
  if (!blocks) throw new Error('nosig');
  return { fingerprints: [...new Set(fps)], verified: true };
};
exports.signerFingerprints = (apk) => exports.verifyApk(apk).fingerprints;
