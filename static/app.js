const $ = id => document.getElementById(id);
const on = (id, ev, fn) => $(id) && $(id).addEventListener(ev, fn);
const show = (id, text) => { $(id).hidden = false; $(id).textContent = text; };

let seen = false;
try { seen = localStorage.getItem('notice_ok'); } catch (e) {}
$('notice').hidden = !!seen;
on('notice-ok', 'click', () => {
  try { localStorage.setItem('notice_ok', '1'); } catch (e) {}
  $('notice').hidden = true;
});

function randomInt(n) {
  const a = new Uint32Array(1), limit = Math.floor(2 ** 32 / n) * n;
  do crypto.getRandomValues(a); while (a[0] >= limit);
  return a[0] % n;
}
on('len', 'input', () => $('len-val').textContent = $('len').value);
on('gen', 'click', () => {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*_-+=';
  $('pass').value = Array.from({ length: +$('len').value }, () => chars[randomInt(chars.length)]).join('');
});
on('qr-go', 'click', () => {
  const text = $('qr-text').value.trim();
  if (!text) return;
  qrcode.stringToBytes = qrcode.stringToBytesFuncs['UTF-8'];
  try {
    const qr = qrcode(0, 'M'); qr.addData(text); qr.make();
    $('qr-out').innerHTML = qr.createSvgTag({ cellSize: 4, margin: 16, scalable: true });
  } catch (e) { $('qr-out').textContent = 'Testo troppo lungo.'; }
});
on('ping', 'click', async () => {
  show('ping-out', 'Misurazione in corso...');
  try {
    let total = 0;
    for (let i = 0; i < 4; i++) {
      const t = performance.now();
      const r = await fetch('/ping', { cache: 'no-store' });
      if (!r.ok) throw new Error();
      total += performance.now() - t;
    }
    show('ping-out', `Latenza media: ${Math.round(total / 4)} ms`);
  } catch (e) { show('ping-out', 'Misurazione non riuscita. Riprova tra un minuto.'); }
});
on('gps', 'click', () => {
  if (!navigator.geolocation) return show('gps-out', 'Geolocalizzazione non disponibile.');
  navigator.geolocation.getCurrentPosition(
    p => show('gps-out', `Latitudine: ${p.coords.latitude.toFixed(5)}\nLongitudine: ${p.coords.longitude.toFixed(5)}`),
    () => show('gps-out', 'Permesso negato o posizione non disponibile.'));
});
