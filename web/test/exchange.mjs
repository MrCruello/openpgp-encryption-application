// Exchanges keys, messages and signatures with the Java version, in both directions.
// Run it with: node test/exchange.mjs [more options for Gradle]
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { bytes, load, text } from './load.mjs';

const TEXT = 'Grüße 🔐\nsecond line';
const JAVA_PASSWORD = 'Pässword from Java';
const PASSWORD = 'Pässword from the web';
const project = new URL('../..', import.meta.url).pathname;
const folder = mkdtempSync(join(tmpdir(), 'pgp-exchange-'));
const java = step => execFileSync(`${project}gradlew`, ['-q', ':core:webExchange', `-Pexchange=${step},${folder}`, ...process.argv.slice(2)],
  { cwd: project, stdio: 'inherit' });
const files = pattern => readdirSync(folder).filter(name => pattern.test(name)).sort();
const file = name => join(folder, name);

try {
  const [pgp] = await Promise.all([load('src/pgp.js'), java('write')]);
  const readKeys = names => Promise.all(names.map(async name => (await pgp.readKeys({ data: readFileSync(file(name), 'utf8') }))[0]));
  const javaKeys = await readKeys(files(/^java-.*\.key$/));
  const [javaHigh] = await readKeys(['java-V6_HIGH.key']);
  assert.equal(javaKeys.length, 3);
  assert.equal(javaHigh.hasSlhDsa, true);

  const checkSignatures = (name, signatures) => {
    assert.equal(signatures.length, name.includes('BOTH') ? 2 : 1, name);
    for (const { status } of signatures) assert.equal(status, 'VALID', name);
    if (name.includes('SLH_DSA')) assert.equal(signatures[0].algorithm, 'SLH-DSA-SHAKE-256s');
  };
  const contacts = javaKeys.map(key => ({ ...key, isPrivate: false }));
  let count = 0;
  for (const name of files(/^java-.*\.message$/)) {
    for (const reader of javaKeys) {
      const keys = [reader, ...contacts.filter(key => key.fingerprint !== reader.fingerprint)];
      const result = await pgp.decrypt({ data: readFileSync(file(name), 'utf8'), keys, password: JAVA_PASSWORD });
      assert.equal(text(result.data), TEXT, name);
      checkSignatures(name, result.signatures);
    }
    count++;
  }
  const data = bytes(TEXT);
  for (const name of files(/^java-.*\.signature$/)) {
    checkSignatures(name, await pgp.verifyDetached({ data, signature: new Uint8Array(readFileSync(file(name))), keys: contacts }));
    count++;
  }
  assert.equal(count, 10);
  const opened = await pgp.decrypt({ data: new Uint8Array(readFileSync(file('java-file.binary'))), keys: javaKeys, password: JAVA_PASSWORD });
  assert.deepEqual([text(opened.data), opened.fileName], [TEXT, 'java.txt']);
  console.log('The web version read everything from Java');

  const webKeys = [];
  for (const profile of ['v6High', 'v6Standard', 'v4Classic']) {
    const key = await pgp.generate({ profile, name: `Wéb ${profile}`, email: 'web@example.com', password: PASSWORD });
    writeFileSync(file(`web-${profile}.key`), key.privateKey);
    webKeys.push(key);
  }
  const recipients = [...webKeys, ...contacts];
  for (const signer of webKeys) {
    for (const choice of signer.hasSlhDsa ? ['default', 'slhdsa', 'both'] : ['default']) {
      const name = `web-${webKeys.indexOf(signer)}-${choice}`;
      writeFileSync(file(`${name}.message`), await pgp.encrypt({ data: TEXT, recipients, signer, choice, password: PASSWORD }));
      writeFileSync(file(`${name}.signature`), await pgp.signDetached({ data, signer, choice, password: PASSWORD }));
    }
  }
  writeFileSync(file('web-file.binary'), await pgp.encrypt({ data, fileName: 'Tëst.txt', recipients, signer: null }));
  java('read');
} finally {
  rmSync(folder, { recursive: true });
}
