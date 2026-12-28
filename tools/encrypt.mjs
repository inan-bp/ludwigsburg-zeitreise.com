// Verschlüsselt src/ in die veröffentlichten Dateien index.html, content.enc und film.enc.
// Aufruf:  node tools/encrypt.mjs
// Das Passwort kommt aus .site-password (wird nicht committet) oder aus SITE_PASSWORD.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { randomBytes, pbkdf2Sync, createCipheriv } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';

const ITER = 600_000;
const p = f => fileURLToPath(new URL('../' + f, import.meta.url));

const password = (process.env.SITE_PASSWORD ?? (existsSync(p('.site-password')) ? readFileSync(p('.site-password'), 'utf8') : '')).trim().normalize('NFC');
if (password.length < 12) {
  console.error('Passwort fehlt oder ist kürzer als 12 Zeichen (.site-password). Die verschlüsselten Dateien sind öffentlich, kurze Passwörter lassen sich offline erraten.');
  process.exit(1);
}

const salt = randomBytes(16);
const key = pbkdf2Sync(password, salt, ITER, 32, 'sha256');
const encrypt = data => {
  const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([salt, iv, c.update(data), c.final(), c.getAuthTag()]);
};
const swap = (text, from, to) => {
  if (text.split(from).length !== 2) throw new Error(`"${from}" muss genau einmal vorkommen`);
  return text.replace(from, () => to);
};

const page = readFileSync(p('src/index.html'), 'utf8');
// Das Video setzt die Passwortseite nach dem Entschlüsseln ein
const content = swap(page, ' src="film_suess.mp4"', '');
const fonts = page.match(/^@font-face\{.*$/gm).filter(l => /font-weight:(400|600);/.test(l));
if (fonts.length !== 2) throw new Error('Schriften in src/index.html nicht gefunden');

let gate = readFileSync(p('tools/gate.html'), 'utf8');
gate = swap(gate, '/*FONTS*/', fonts.join('\n'));
gate = swap(gate, '/*ITER*/0', String(ITER));

const out = { 'content.enc': encrypt(gzipSync(content, { level: 9 })), 'film.enc': encrypt(readFileSync(p('src/film_suess.mp4'))), 'index.html': gate };
for (const [f, d] of Object.entries(out)) { writeFileSync(p(f), d); console.log(f, (d.length / 1e6).toFixed(2), 'MB'); }
