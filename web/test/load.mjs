// Loads the same code that goes into the page.
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { bundle } from '../bundle.mjs';

export async function load(entry) {
  const folder = mkdtempSync(join(tmpdir(), 'pgp-app-'));
  try {
    writeFileSync(join(folder, 'module.mjs'), await bundle(entry, { format: 'esm' }));
    return await import(join(folder, 'module.mjs'));
  } finally {
    rmSync(folder, { recursive: true });
  }
}

export const sample = name => readFileSync(new URL(`../../core/src/test/resources/rfc9980/${name}.asc`, import.meta.url), 'utf8');
export const bytes = text => new TextEncoder().encode(text);
export const text = data => new TextDecoder().decode(data);
