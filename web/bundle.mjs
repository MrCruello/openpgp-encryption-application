// How the OpenPGP library is bundled; shared by the build and the tests.
import { readFileSync } from 'node:fs';
import { build } from 'esbuild';

const root = new URL('.', import.meta.url).pathname;
const libraryVersion = JSON.parse(readFileSync(`${root}vendor/openpgpjs/package.json`)).version;

const library = {
  name: 'library',
  setup({ onResolve, onLoad }) {
    // Imported as .ts, but the source is a .js file next to a .d.ts file
    onResolve({ filter: /\/enums\.ts$/ }, () => ({ path: `${root}vendor/openpgpjs/src/enums.js` }));
    // Only used on Node.js
    onResolve({ filter: /^(node:)?(module|crypto|zlib|buffer|os)$/ }, ({ path }) => ({ path, namespace: 'node-only' }));
    onLoad({ filter: /.*/, namespace: 'node-only' }, () => ({
      contents: 'export const createRequire = () => () => {}; export default {}'
    }));
    // argon2id expects each .wasm file as a function that starts it
    onLoad({ filter: /\.wasm$/ }, ({ path }) => ({
      contents: `const bytes = Uint8Array.from(atob('${readFileSync(path).toString('base64')}'), c => c.charCodeAt(0));
export default imports => WebAssembly.instantiate(bytes, imports);`
    }));
  }
};

export async function bundle(entry, { plugins = [], ...options } = {}) {
  const { outputFiles } = await build({
    entryPoints: [root + entry],
    bundle: true,
    write: false,
    minify: true,
    logLevel: 'error',
    legalComments: 'none', // THIRD-PARTY-NOTICES.txt is part of the page
    charset: 'utf8',
    format: 'iife',
    platform: 'browser',
    target: ['chrome111', 'firefox115', 'safari16.4'],
    define: { 'process.env.NODE_ENV': '"production"', 'import.meta.url': '""' },
    plugins: [library, ...plugins],
    ...options
  });
  return outputFiles[0].text.replaceAll('OpenPGP.js VERSION', `OpenPGP.js ${libraryVersion}`);
}
