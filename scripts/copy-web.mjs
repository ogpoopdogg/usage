// Copies the web app (index.html, security.js, the cleanup tab, the alert list and icons) into www/ for the Capacitor
// app, and adds the Capacitor runtime so the page can reach native plugins (push notifications).
// The root index.html stays a plain web page that also works in a browser.
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';

const OUT = 'www';
rmSync(OUT, { recursive: true, force: true });
mkdirSync(OUT + '/functions', { recursive: true });

for (const f of ['security.js', 'cleanup-tab.js', 'functions/cleanup.js', 'manifest.json', 'icon-192.png', 'icon-512.png', 'functions/alert-types.js']) {
  if (!existsSync(f)) throw new Error(f + ' is missing');
  cpSync(f, `${OUT}/${f}`);
}
cpSync('node_modules/@capacitor/core/dist/capacitor.js', `${OUT}/capacitor.js`);

const MARK = '<!-- capacitor runtime -->';
const html = readFileSync('index.html', 'utf8');
if (!html.includes(MARK)) throw new Error(`index.html is missing the "${MARK}" marker`);
// The build number of this copy, so the app can tell when a newer web update is out (see "APP UPDATES" in index.html).
// The Android build sets WEB_BUILD to the workflow's run number; 0 for a local build.
const build = Number(process.env.WEB_BUILD) || 0;
writeFileSync(`${OUT}/index.html`, html.replace(MARK, `<script>window.EC_WEB_BUILD = ${build};</script><script src="capacitor.js"></script>`));
console.log('Web app copied to www/ (web build ' + build + ')');
