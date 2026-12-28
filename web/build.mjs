// Builds the web version: one HTML file that holds everything and may not contact any server.
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { bundle } from './bundle.mjs';

const root = new URL('.', import.meta.url).pathname;
const text = path => readFileSync(root + path, 'utf8');
const version = /version = '([^']+)'/.exec(text('../build.gradle'))[1];

// "</script" and "<!--" would end or confuse the script element. The escaped forms mean the same in JavaScript strings
const forHtml = script => script.replace(/<(\/script|!--)/gi, '<\\$1');

const workerCode = await bundle('src/worker.js');
const script = forHtml(await bundle('src/app.js', {
  plugins: [{
    name: 'worker-code',
    setup({ onResolve, onLoad }) {
      onResolve({ filter: /^worker-code$/ }, ({ path }) => ({ path, namespace: 'worker-code' }));
      onLoad({ filter: /.*/, namespace: 'worker-code' }, () => ({ contents: workerCode, loader: 'text' }));
    }
  }]
}));
const style = text('src/style.css');

const LIBRARIES = ['@noble/ciphers', '@noble/curves', '@noble/hashes', '@noble/post-quantum', '@openpgp/tweetnacl',
  '@openpgp/unbzip2-stream', '@openpgp/web-stream-tools', 'argon2id', 'fflate'];

function notices() {
  const line = '='.repeat(78);
  const parts = LIBRARIES.map(name => {
    const folder = `node_modules/${name}/`;
    const { version: libraryVersion, license } = JSON.parse(text(`${folder}package.json`));
    const file = readdirSync(root + folder).find(entry => /^(licen[cs]e|copying)/i.test(entry));
    return `${line}\n${name} ${libraryVersion} (${license})\n${line}\n\n${file ? text(folder + file).trim() : `Licence: ${license}`}`;
  });
  return [text('NOTICES.txt').trim().replaceAll('%VERSION%', version), ...parts,
    `${line}\nGNU Lesser General Public License\n${line}\n\n${text('vendor/openpgpjs/LICENSE').trim()}`,
    `${line}\nGNU General Public License\n${line}\n\n${text('vendor/GPL-3.txt').trim()}`].join('\n\n');
}

const hash = content => `'sha256-${createHash('sha256').update(content).digest('base64')}'`;
const policy = [
  "default-src 'none'",
  `script-src ${hash(script)} blob: 'wasm-unsafe-eval'`,
  'worker-src blob:',
  `style-src ${hash(style)}`,
  'img-src data:',
  "connect-src 'none'",
  "form-action 'none'",
  "base-uri 'none'"
].join('; ');

const values = {
  CSP: policy,
  STYLE: style,
  VERSION: version,
  NOTICES: notices().replaceAll('&', '&amp;').replaceAll('<', '&lt;'),
  SCRIPT: script
};
const page = text('src/index.html').replace(/%(CSP|STYLE|VERSION|NOTICES|SCRIPT)%/g, (_, name) => values[name]);
mkdirSync(`${root}build`, { recursive: true });
const output = `${root}build/PGP-App-${version}.html`;
writeFileSync(output, page);
console.log(`${output} (${Math.round(page.length / 1024)} KB)`);
