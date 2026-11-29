// Passwortschutz: Alle Inhalte liegen AES-GCM-verschlüsselt in x/*.bin.
// Der Schlüssel wird mit PBKDF2 aus dem Passwort abgeleitet und nur für die
// Dauer der Browser-Sitzung (sessionStorage) gemerkt.
const Lock = (() => {
  const CFG = {"salt": "UnGea3TZTFaJVv86vVrbPA==", "iter": 600000, "nameSalt": "63feefcdaf84791810d7cbed7cf30ac7"};
  const BASE = new URL('.', document.currentScript.src).href;
  const te = new TextEncoder();
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const tob64 = u => btoa(String.fromCharCode(...new Uint8Array(u)));
  let key = null;
  const cache = new Map();

  async function fileName(path) {
    const h = new Uint8Array(await crypto.subtle.digest('SHA-256', te.encode(CFG.nameSalt + path)));
    return [...h.slice(0, 12)].map(x => x.toString(16).padStart(2, '0')).join('') + '.bin';
  }
  async function decryptWith(k, buf) {
    const b = new Uint8Array(buf);
    return crypto.subtle.decrypt({name: 'AES-GCM', iv: b.slice(0, 12)}, k, b.slice(12));
  }
  async function fetchBin(path) {
    const r = await fetch(BASE + 'x/' + await fileName(path));
    if (!r.ok) throw new Error('Datei fehlt: ' + path);
    return r.arrayBuffer();
  }
  async function verify(k) {
    try { const t = new TextDecoder().decode(await decryptWith(k, await fetchBin('__check__'))); return t === 'ok'; }
    catch (e) { return false; }
  }
  async function derive(pw) {
    const km = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({name: 'PBKDF2', salt: b64(CFG.salt), iterations: CFG.iter, hash: 'SHA-256'},
      km, {name: 'AES-GCM', length: 256}, true, ['decrypt']);
  }

  function overlay() {
    const css = document.createElement('style');
    css.textContent = `#lockOv{position:fixed;inset:0;z-index:99999;background:#f6f1e7;display:flex;align-items:center;justify-content:center;font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
      #lockOv form{background:#fff;border:1px solid #e4dccd;border-radius:14px;padding:28px;width:min(360px,90vw);box-shadow:0 10px 30px rgba(0,0,0,.08)}
      #lockOv h2{margin:0 0 6px;font-size:22px;color:#2b2620}#lockOv p{margin:0 0 16px;color:#7a6f62;font-size:14px}
      #lockOv input{width:100%;box-sizing:border-box;padding:11px 12px;font-size:16px;border:1px solid #d8cfbf;border-radius:8px}
      #lockOv button{margin-top:12px;width:100%;padding:11px;font-size:16px;border:0;border-radius:8px;background:#2f6f6a;color:#fff;cursor:pointer}
      #lockOv button:disabled{opacity:.6;cursor:wait}#lockOv .err{color:#b3261e;font-size:14px;min-height:20px;margin-top:8px}
      @media (prefers-color-scheme:dark){#lockOv{background:#1b1f22}#lockOv form{background:#1f2427;border-color:#3a4248}#lockOv h2{color:#e4e8eb}#lockOv input{background:#262c30;color:#e4e8eb;border-color:#3a4248}}`;
    document.head.append(css);
    const ov = document.createElement('div'); ov.id = 'lockOv';
    ov.innerHTML = '<form><h2>🔒 Geschützt</h2><p>Bitte Passwort eingeben.</p><input type="password" autocomplete="current-password" placeholder="Passwort" required><button type="submit">Öffnen</button><div class="err"></div></form>';
    document.body.append(ov);
    return ov;
  }

  async function getKey() {
    if (key) return key;
    try {
      const s = sessionStorage.getItem('campertourKey');
      if (s) { const k = await crypto.subtle.importKey('raw', b64(s), 'AES-GCM', true, ['decrypt']); if (await verify(k)) { key = k; return key; } }
    } catch (e) {}
    const ov = overlay(); const form = ov.querySelector('form'), inp = ov.querySelector('input'), btn = ov.querySelector('button'), err = ov.querySelector('.err');
    setTimeout(() => inp.focus(), 50);
    return new Promise(resolve => {
      form.onsubmit = async ev => {
        ev.preventDefault(); btn.disabled = true; err.textContent = 'Prüfe …';
        const k = await derive(inp.value);
        if (await verify(k)) {
          key = k;
          try { sessionStorage.setItem('campertourKey', tob64(await crypto.subtle.exportKey('raw', k))); } catch (e) {}
          ov.remove(); resolve(key);
        } else { err.textContent = 'Falsches Passwort'; btn.disabled = false; inp.select(); }
      };
    });
  }

  async function bytes(path) { await getKey(); return decryptWith(key, await fetchBin(path)); }
  async function json(path) { return JSON.parse(new TextDecoder().decode(await bytes(path))); }
  function url(path, type) {
    if (!cache.has(path)) cache.set(path, bytes(path).then(b => URL.createObjectURL(new Blob([b], {type}))));
    return cache.get(path);
  }
  // Bilder erst entschlüsseln, wenn sie in die Nähe des sichtbaren Bereichs kommen
  const io = 'IntersectionObserver' in window ? new IntersectionObserver(es => es.forEach(e => {
    if (!e.isIntersecting) return; io.unobserve(e.target);
    url(e.target.dataset.enc, 'image/jpeg').then(u => { e.target.src = u; });
  }), {rootMargin: '600px'}) : null;
  function lazyImg(img, path) { img.dataset.enc = path; if (io) io.observe(img); else url(path, 'image/jpeg').then(u => img.src = u); }
  function logout() { try { sessionStorage.removeItem('campertourKey'); } catch (e) {} location.reload(); }

  return {getKey, json, url, lazyImg, logout};
})();
