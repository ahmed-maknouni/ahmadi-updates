// Reads versionCode / versionName / package from an APK's binary AndroidManifest.xml, in the browser (or node).
async function apkMeta(file) {
  const rd = async (s, e) => new DataView(await file.slice(s, e).arrayBuffer());
  const tailLen = Math.min(file.size, 66000);
  const tail = await rd(file.size - tailLen, file.size);
  let eocd = -1;
  for (let i = tailLen - 22; i >= 0; i--) if (tail.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('zip');
  const cdSize = tail.getUint32(eocd + 12, true), cdOff = tail.getUint32(eocd + 16, true);
  const cd = await rd(cdOff, cdOff + cdSize);
  const dec = new TextDecoder();
  let p = 0, ent = null;
  while (p + 46 <= cd.byteLength && cd.getUint32(p, true) === 0x02014b50) {
    const method = cd.getUint16(p + 10, true), csize = cd.getUint32(p + 20, true);
    const nl = cd.getUint16(p + 28, true), el = cd.getUint16(p + 30, true), cl = cd.getUint16(p + 32, true);
    const lho = cd.getUint32(p + 42, true);
    const name = dec.decode(new Uint8Array(cd.buffer, p + 46, nl));
    if (name === 'AndroidManifest.xml') { ent = { method, csize, lho }; break; }
    p += 46 + nl + el + cl;
  }
  if (!ent) throw new Error('manifest');
  const lh = await rd(ent.lho, ent.lho + 30);
  const start = ent.lho + 30 + lh.getUint16(26, true) + lh.getUint16(28, true);
  let raw = new Uint8Array(await file.slice(start, start + ent.csize).arrayBuffer());
  if (ent.method === 8) raw = new Uint8Array(await new Response(new Blob([raw]).stream().pipeThrough(new DecompressionStream('deflate-raw'))).arrayBuffer());
  else if (ent.method !== 0) throw new Error('method');
  const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  if (v.getUint16(0, true) !== 3) throw new Error('axml');
  let off = 8, strings = [];
  const out = {};
  while (off + 8 <= v.byteLength) {
    const type = v.getUint16(off, true), hs = v.getUint16(off + 2, true), size = v.getUint32(off + 4, true);
    if (type === 1) {
      const n = v.getUint32(off + 8, true), flags = v.getUint32(off + 16, true), sOff = v.getUint32(off + 20, true);
      const utf8 = (flags & 0x100) !== 0;
      for (let i = 0; i < n; i++) {
        let q = off + sOff + v.getUint32(off + hs + i * 4, true);
        if (utf8) {
          let l = v.getUint8(q++); if (l & 0x80) l = ((l & 0x7f) << 8) | v.getUint8(q++);
          let b = v.getUint8(q++); if (b & 0x80) b = ((b & 0x7f) << 8) | v.getUint8(q++);
          strings.push(dec.decode(new Uint8Array(raw.buffer, raw.byteOffset + q, b)));
        } else {
          let l = v.getUint16(q, true); q += 2; if (l & 0x8000) { l = ((l & 0x7fff) << 16) | v.getUint16(q, true); q += 2; }
          let s = ''; for (let k = 0; k < l; k++) s += String.fromCharCode(v.getUint16(q + k * 2, true)); strings.push(s);
        }
      }
    } else if (type === 0x0102) {
      const tag = strings[v.getUint32(off + 20, true)];
      if (tag === 'manifest') {
        const ao = v.getUint16(off + 24, true), cnt = v.getUint16(off + 28, true), asz = v.getUint16(off + 26, true);
        for (let i = 0; i < cnt; i++) {
          const a = off + 16 + ao + i * (asz || 20);
          const nm = strings[v.getUint32(a + 4, true)], rawv = v.getInt32(a + 8, true);
          const ty = v.getUint8(a + 15), data = v.getUint32(a + 16, true);
          const val = ty === 3 ? strings[data] : (rawv >= 0 ? strings[rawv] : data);
          if (nm === 'versionCode') out.versionCode = ty === 0x10 || ty === 0x11 ? data : Number(val);
          if (nm === 'versionName') out.versionName = val;
          if (nm === 'package') out.package = val;
        }
        break;
      }
    }
    off += size;
  }
  if (typeof out.versionCode !== 'number' || isNaN(out.versionCode)) throw new Error('nover');
  return out;
}
if (typeof module !== 'undefined') module.exports = apkMeta;
