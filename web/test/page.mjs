// Uses the finished page like a person would, in real browsers, opened as a file from disk.
// Run it with: node test/page.mjs [chromium|firefox|webkit] [folder for screenshots]
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const playwright = createRequire(import.meta.url)('playwright');
const [browserName = 'chromium', screenshots] = process.argv.slice(2);
const buildFolder = new URL('../build/', import.meta.url);
const [name] = readdirSync(buildFolder).filter(file => file.endsWith('.html')).sort().slice(-1);
const url = new URL(name, buildFolder).href;
const folder = mkdtempSync(join(tmpdir(), 'pgp-page-'));

const browser = await playwright[browserName].launch({
  env: { ...process.env, LC_ALL: 'C.UTF-8' } // file names with accents need it on Linux
});
const context = await browser.newContext({ acceptDownloads: true, colorScheme: 'light', viewport: { width: 1000, height: 900 } });
const page = await context.newPage();
page.setDefaultTimeout(120_000);
const problems = [];
const requests = [];
page.on('console', message => { if (message.type() === 'error' || message.type() === 'warning') problems.push(message.text()); });
page.on('pageerror', error => problems.push(error.message));
context.on('request', request => { if (!/^(file|blob|data):/.test(request.url())) requests.push(request.url()); });

const tab = title => page.getByRole('navigation').getByRole('button', { name: title }).click();
const click = title => page.locator('main').getByRole('button', { name: title }).click();
const dialog = id => page.locator(`#${id}[open]`);
const idle = () => page.locator('#busy:not([open])').waitFor({ state: 'attached' });
let shot = 0;
async function picture(title) {
  if (!screenshots) return;
  const before = problems.length;
  await page.screenshot({ path: join(screenshots, `${browserName}-${++shot}-${title}.png`) });
  await page.evaluate(() => {});
  // In WebKit, taking a screenshot adds a style of its own, which the page's policy refuses. Only that is ignored
  problems.push(...problems.splice(before).filter(text => !text.startsWith('Refused to apply a stylesheet')));
}

async function create(profile, person, password, remember) {
  await click('Create key');
  const form = dialog('create-dialog');
  await form.locator(`input[value=${profile}]`).check();
  await form.getByLabel('Name').fill(person);
  await form.getByLabel('Email').fill(`${person.toLowerCase()}@example.com`);
  await form.getByLabel('Password', { exact: true }).fill(password);
  await form.getByLabel('Repeat password').fill(password);
  await form.getByLabel('Remember in this browser').setChecked(remember);
  if (person === 'Alice') await picture('create');
  const start = Date.now();
  await form.getByRole('button', { name: 'Create' }).click();
  await dialog('key-dialog').waitFor();
  console.log(`${browserName}: ${profile} key created in ${Date.now() - start} ms`);
  if (person === 'Alice') await picture('key');
}

async function password(value) {
  await dialog('password-dialog').getByLabel('Password').fill(value);
  await dialog('password-dialog').getByRole('button', { name: 'OK' }).click();
}

async function save(action) {
  const [download] = await Promise.all([page.waitForEvent('download'), action()]);
  const path = join(folder, download.suggestedFilename());
  await download.saveAs(path);
  return path;
}

async function choose(title, ...paths) {
  const [chooser] = await Promise.all([page.waitForEvent('filechooser'), click(title)]);
  await chooser.setFiles(paths);
}

const result = id => page.locator(`#${id}-results`);

try {
  await page.goto(url);
  await picture('start');
  await create('v6High', 'Alice', 'alice pass', true);
  const backup = await save(() => dialog('key-dialog').getByRole('button', { name: 'Back up private key' }).click());
  assert.match(readFileSync(backup, 'utf8'), /BEGIN PGP PRIVATE KEY BLOCK/);
  await dialog('key-dialog').getByRole('button', { name: 'Close' }).click();
  await create('v6Standard', 'Bob', 'bob pass', false);
  await dialog('key-dialog').getByRole('button', { name: 'Close' }).click();
  await create('v4Classic', 'Carol', 'carol pass', false);
  const carolPublic = await save(() => dialog('key-dialog').getByRole('button', { name: 'Save public key' }).click());
  const carolPrivate = await save(() => dialog('key-dialog').getByRole('button', { name: 'Back up private key' }).click());
  await dialog('key-dialog').getByRole('button', { name: 'Close' }).click();
  await picture('keys');
  assert.equal(await page.locator('#key-list li').count(), 3);

  // Text for two people, with both signatures
  await tab('Encrypt / Sign');
  await page.locator('#recipients').getByText('Bob').click();
  assert.match(await page.locator('#quantum').textContent(), /^Quantum-safe/);
  await page.locator('#recipients').getByText('Carol').click();
  assert.match(await page.locator('#quantum').textContent(), /^Not quantum-safe/);
  await page.locator('#own-key').selectOption({ index: 0 });
  await page.locator('#include-me').uncheck();
  await page.locator('#choice').selectOption('both');
  await page.locator('#plain').fill('Grüße 🔐 <b>no HTML</b>');
  await click('Encrypt text');
  await password('wrong');
  await dialog('message-dialog').getByText('Wrong password').waitFor();
  await dialog('message-dialog').getByRole('button', { name: 'Close' }).click();
  await click('Encrypt text');
  await password('alice pass');
  const start = Date.now();
  const encrypted = await result('encrypt').locator('textarea').inputValue();
  console.log(`${browserName}: encrypted with both signatures in ${Date.now() - start} ms`);
  assert.match(encrypted, /^-----BEGIN PGP MESSAGE-----/);
  await picture('encrypted');

  // Two files at once, and a separate signature
  const document = join(folder, 'Bericht ü.bin');
  const second = join(folder, 'second.txt');
  writeFileSync(document, Buffer.from(Array.from({ length: 300_000 }, (_, i) => i * 7 % 256)));
  writeFileSync(second, 'second');
  await page.locator('#choice').selectOption('default');
  await choose('Encrypt files…', document, second);
  await password('alice pass');
  const saveFile = await save(() => result('encrypt').getByRole('button', { name: 'Save Bericht ü.bin.pgp' }).click());
  const saveSecond = await save(() => result('encrypt').getByRole('button', { name: 'Save second.txt.pgp' }).click());
  await choose('Sign files…', document);
  await password('alice pass');
  const signature = await save(() => result('encrypt').getByRole('button', { name: 'Save Bericht ü.bin.sig' }).click());

  // Decrypt as Bob or Carol
  await tab('Decrypt / Verify');
  await page.locator('#cipher').fill(encrypted);
  await click('Decrypt / verify text');
  await password('carol pass');
  await result('decrypt').getByText('SLH-DSA-SHAKE-256s').waitFor();
  assert.equal(await result('decrypt').locator('textarea').inputValue(), 'Grüße 🔐 <b>no HTML</b>');
  assert.equal(await result('decrypt').locator('.valid').count(), 2);
  await picture('decrypted');
  await choose('Decrypt files…', saveFile, saveSecond);
  await password('bob pass');
  const opened = await save(() => result('decrypt').getByRole('button', { name: 'Save Bericht ü.bin' }).click());
  assert.deepEqual(readFileSync(opened), readFileSync(document));

  // Check the separate signature, first with the right file and then with another one
  await page.locator('#decrypt-results').evaluate(results => results.replaceChildren());
  for (const [original, expected] of [[document, '.valid'], [second, '.invalid']]) {
    await choose('Check .sig file…', signature);
    const [chooser] = await Promise.all([page.waitForEvent('filechooser'), dialog('message-dialog').getByRole('button', { name: 'Choose original' }).click()]);
    await chooser.setFiles(original);
    await result('decrypt').getByText(`Signature check of ${original.split('/').pop()}`).waitFor();
    assert.equal(await result('decrypt').locator(expected).count(), 1);
  }

  // Damaged text gives a clear message and no content
  await page.locator('#cipher').fill('hello');
  await click('Decrypt / verify text');
  await dialog('message-dialog').getByText('not a readable OpenPGP message').waitFor();
  await dialog('message-dialog').getByRole('button', { name: 'Close' }).click();

  // After a reload only the remembered key is left
  page.on('dialog', leave => leave.accept());
  await page.reload();
  await page.locator('#key-list li').first().waitFor();
  await idle();
  assert.equal(await page.locator('#key-list li').count(), 1);
  assert.match(await page.locator('#key-list').textContent(), /Alice/);
  const stored = await page.evaluate(() => Object.values(localStorage).join());
  assert.match(stored, /^-----BEGIN PGP PRIVATE KEY BLOCK-----/);

  // Import from file and text, change a password, delete
  await click('Import key');
  await dialog('import-dialog').locator('input[type=file]').setInputFiles(carolPublic);
  await dialog('import-dialog').getByRole('button', { name: 'Import' }).click();
  await dialog('key-dialog').getByText('Compare the fingerprint').waitFor();
  await dialog('key-dialog').getByRole('button', { name: 'Close' }).click();
  assert.match(await page.locator('#key-list').textContent(), /Contact/);
  await click('Import key');
  await dialog('import-dialog').locator('textarea').fill(readFileSync(carolPrivate, 'utf8'));
  await dialog('import-dialog').getByRole('button', { name: 'Import' }).click();
  await dialog('key-dialog').getByRole('button', { name: 'Change password' }).click();
  const change = dialog('change-dialog');
  await change.getByLabel('Current password').fill('nope');
  await change.getByLabel('New password').fill('new pass');
  await change.getByLabel('Repeat password').fill('new pass');
  await change.getByRole('button', { name: 'Change' }).click();
  await change.getByText('Wrong password').waitFor();
  await change.getByLabel('Current password').fill('carol pass');
  await change.getByRole('button', { name: 'Change' }).click();
  await dialog('key-dialog').waitFor();
  await dialog('key-dialog').getByRole('button', { name: 'Delete' }).click();
  await dialog('message-dialog').getByText('PRIVATE').waitFor();
  await dialog('message-dialog').getByRole('button', { name: 'Delete' }).click();
  await page.locator('#key-list li').nth(1).waitFor({ state: 'detached' });
  await page.locator('#key-list button').first().click();
  await dialog('key-dialog').getByLabel('Remember in this browser').uncheck();
  assert.equal(await page.evaluate(() => localStorage.length), 0);
  await dialog('key-dialog').getByRole('button', { name: 'Close' }).click();

  // The page may not contact anything, even if its code tried to
  assert.deepEqual(problems, []);
  assert.deepEqual(requests, []);
  const blockedBy = await page.evaluate(() => new Promise(resolve => {
    document.addEventListener('securitypolicyviolation', event => resolve(event.effectiveDirective));
    fetch('https://example.com/').then(() => resolve('nothing'), () => {});
  }));
  assert.equal(blockedBy, 'connect-src');

  await page.setViewportSize({ width: 375, height: 740 });
  await page.emulateMedia({ colorScheme: 'dark' });
  await tab('Encrypt / Sign');
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, 'The page is too wide for a phone');
  await picture('phone');
  console.log(`${browserName}: the page works`);
} catch (error) {
  await picture('failure');
  console.error('Reported by the page:', problems);
  throw error;
} finally {
  await browser.close();
  rmSync(folder, { recursive: true });
}
