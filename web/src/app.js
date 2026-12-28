// The page: shows the three screens and hands all OpenPGP work to the worker.
import workerCode from 'worker-code';
import { PROFILES } from './profiles.js';

const $ = id => document.getElementById(id);
const STORAGE_PREFIX = 'pgp-app:';

/** Fingerprint -> key as described by the worker, plus "remembered" and "backedUp". */
const keys = new Map();

// ---- Worker ----

const worker = new Worker(URL.createObjectURL(new Blob([workerCode], { type: 'text/javascript' })));
const waiting = new Map();
let nextId = 1;

worker.onmessage = ({ data: { id, result, error, kind } }) => {
  const { resolve, reject } = waiting.get(id);
  waiting.delete(id);
  if (error) reject(Object.assign(new Error(error), { kind }));
  else resolve(result);
};
worker.onerror = event => {
  event.preventDefault();
  for (const { reject } of waiting.values()) reject(new Error('The program stopped unexpectedly. Reload the page.'));
  waiting.clear();
};

function pgp(action, input) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    waiting.set(id, { resolve, reject });
    worker.postMessage({ id, action, input });
  });
}

// ---- Small helpers ----

/** Creates an element. Text always goes in as text, never as HTML. */
function element(tag, properties = {}, ...children) {
  const node = Object.assign(document.createElement(tag), properties);
  node.append(...children.filter(child => child !== null));
  return node;
}

const button = (label, onclick, className = '') => element('button', { type: 'button', onclick, className }, label);

/** Opens a dialog and gives true if it was confirmed. */
function ask(dialog) {
  dialog.returnValue = '';
  dialog.showModal();
  return new Promise(resolve => {
    dialog.addEventListener('close', () => resolve(dialog.returnValue === 'ok'), { once: true });
  });
}

async function show(title, text, { ok = 'Close', cancel = false } = {}) {
  $('message-title').textContent = title;
  $('message-text').textContent = text;
  $('message-ok').textContent = ok;
  $('message-cancel').hidden = !cancel;
  return ask($('message-dialog'));
}

async function busy(text, work) {
  $('busy-text').textContent = text;
  $('busy').showModal();
  try {
    return await work();
  } finally {
    $('busy').close();
  }
}

/** Runs the handler of a button and shows any problem. */
const guarded = handler => async event => {
  try {
    await handler(event);
  } catch (e) {
    if (e !== CANCELLED) await show('Something went wrong', e.message);
  }
};
const CANCELLED = new Error('Cancelled');

/** Shows a form until its work succeeds or the user cancels. Password fields are always emptied. */
async function form(dialog, work) {
  const error = dialog.querySelector('.error');
  error.textContent = '';
  try {
    while (await ask(dialog)) {
      try {
        return await work();
      } catch (e) {
        error.textContent = e.message;
      }
    }
    throw CANCELLED;
  } finally {
    clearPasswords(dialog);
  }
}

function clearPasswords(dialog) {
  for (const input of dialog.querySelectorAll('input[type=password]')) input.value = '';
}

async function askPassword(text) {
  $('password-for').textContent = text;
  try {
    if (!await ask($('password-dialog'))) throw CANCELLED;
    return $('password').value;
  } finally {
    clearPasswords($('password-dialog'));
  }
}

function matchingPasswords(first, second) {
  if ($(first).value !== $(second).value) throw new Error('The passwords are not the same.');
  return $(first).value;
}

function chooseFiles(multiple) {
  return new Promise((resolve, reject) => {
    const input = element('input', { type: 'file', multiple });
    input.onchange = () => resolve([...input.files]);
    input.oncancel = () => reject(CANCELLED);
    input.click();
  });
}

const read = async file => new Uint8Array(await file.arrayBuffer().catch(() => {
  throw new Error(`The file ${file.name} cannot be read. It may be too large for the browser.`);
}));

function download(name, content) {
  const url = URL.createObjectURL(new Blob([content], { type: 'application/octet-stream' }));
  element('a', { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

async function copy(text, source) {
  await navigator.clipboard.writeText(text).catch(() => {
    throw new Error('The browser did not allow copying. Select the text and copy it yourself.');
  });
  const label = source.textContent;
  source.textContent = 'Copied';
  setTimeout(() => { source.textContent = label; }, 1500);
}

// ---- Keys ----

const sortedKeys = () => [...keys.values()].sort((a, b) => b.isPrivate - a.isPrivate || a.userId.localeCompare(b.userId));
const ownKeys = () => sortedKeys().filter(key => key.isPrivate);
const plainKeys = () => sortedKeys().map(({ remembered, backedUp, ...key }) => key);
const fileNameFor = key => key.userId.replace(/[^\p{L}\p{N}@.-]+/gu, '_').replace(/^_|_$/g, '').slice(0, 80);

function store(key) {
  try {
    localStorage.setItem(STORAGE_PREFIX + key.fingerprint, key.privateKey || key.publicKey);
  } catch (e) {
    throw new Error('The browser could not store the key. Back it up as a file instead.', { cause: e });
  }
}

/** Adds or updates a key in the list, and in the browser's storage if it is remembered there. */
async function addKey(found, { remember = false, backedUp = false } = {}) {
  const known = keys.get(found.fingerprint);
  const key = known ? await pgp('merge', { known, update: found }) : found;
  const remembered = remember || Boolean(known?.remembered);
  if (remembered) store(key);
  keys.set(key.fingerprint, { ...key, remembered, backedUp: backedUp || Boolean(known?.backedUp) });
  refresh();
  return keys.get(key.fingerprint);
}

async function loadRemembered() {
  const problems = [];
  let names = [];
  try {
    names = Object.keys(localStorage).filter(name => name.startsWith(STORAGE_PREFIX));
  } catch {
    // Storage is switched off in this browser; keys then live only as long as the page
  }
  for (const name of names) {
    try {
      const [key] = await pgp('readKeys', { data: localStorage.getItem(name) });
      keys.set(key.fingerprint, { ...key, remembered: true, backedUp: false });
    } catch {
      problems.push(name.slice(STORAGE_PREFIX.length));
    }
  }
  if (problems.length) {
    banner(`These remembered keys could not be read and were left untouched:\n${problems.join('\n')}`);
  }
  refresh();
}

function banner(text) {
  $('banner').textContent = text;
  $('banner').hidden = false;
}

function refresh() {
  const all = sortedKeys();
  $('no-keys').hidden = all.length > 0;
  $('key-list').replaceChildren(...all.map(key => {
    const open = button('', guarded(() => showKey(key.fingerprint)));
    const kept = key.remembered ? 'Remembered in this browser' : 'Only until you close this page';
    open.append(
      element('span', { className: 'tag' }, key.isPrivate ? 'Your key' : 'Contact'),
      element('strong', {}, key.userId),
      element('small', {}, key.algorithms),
      element('small', {}, kept)
    );
    return element('li', {}, open);
  }));

  const chosen = new Set(chosenRecipients().map(key => key.fingerprint));
  const possible = all.filter(key => key.canEncrypt);
  $('no-recipients').hidden = possible.length > 0;
  $('recipients').replaceChildren(...possible.map(key => element('label', { className: 'check' },
    element('input', { type: 'checkbox', value: key.fingerprint, checked: chosen.has(key.fingerprint), onchange: refreshOptions }),
    element('span', {}, key.isQuantumSafe ? key.userId : `${key.userId} (not quantum-safe)`))));

  const own = ownKeys();
  const selected = $('own-key').value;
  $('no-own-key').hidden = own.length > 0;
  $('own-key-options').hidden = own.length === 0;
  $('own-key').replaceChildren(...own.map(key => element('option', { value: key.fingerprint }, `${key.userId} (${key.algorithms})`)));
  if (keys.has(selected)) $('own-key').value = selected;
  refreshOptions();
}

const chosenRecipients = () => [...$('recipients').querySelectorAll('input:checked')].map(box => keys.get(box.value)).filter(Boolean);
const ownKey = () => keys.get($('own-key').value) || null;

function allRecipients() {
  const chosen = chosenRecipients();
  const own = ownKey();
  const includeMe = own && own.canEncrypt && $('include-me').checked && !chosen.includes(own);
  return includeMe ? [...chosen, own] : chosen;
}

function refreshOptions() {
  const hasChoice = Boolean(ownKey()?.hasSlhDsa);
  $('choice-row').hidden = !hasChoice || !$('sign').checked;
  if (!hasChoice) $('choice').value = 'default';
  const note = $('quantum');
  note.textContent = '';
  if (!chosenRecipients().length) return;
  const safe = allRecipients().every(key => key.isQuantumSafe);
  note.classList.toggle('warning', !safe);
  note.textContent = safe ? 'Quantum-safe encryption for everyone chosen.'
    : 'Not quantum-safe: at least one chosen key is a classic one. Whoever breaks that key can read the whole message.';
}

async function showKey(fingerprint) {
  const dialog = $('key-dialog');
  const key = keys.get(fingerprint);
  const act = work => guarded(async event => {
    dialog.close();
    await work(event);
    if (keys.has(fingerprint)) await showKey(fingerprint);
  });
  const remember = element('input', { type: 'checkbox', checked: key.remembered });
  remember.onchange = guarded(async () => {
    try {
      if (remember.checked) store(key);
      else localStorage.removeItem(STORAGE_PREFIX + fingerprint);
      key.remembered = remember.checked;
    } catch (e) {
      remember.checked = false;
      throw e;
    } finally {
      refresh();
    }
  });
  $('key-details').replaceChildren(
    element('h2', {}, key.userId),
    element('p', {}, key.algorithms, element('br'), `Created ${new Date(key.created).toLocaleString()}`),
    element('p', {}, 'Fingerprint', element('br'),
      element('span', { className: 'fingerprint' }, key.fingerprint.toUpperCase().match(/.{1,4}/g).join(' '))),
    element('p', { className: 'hint' }, key.isPrivate
      ? 'Give your public key to the people who write to you. Keep the private key to yourself.'
      : 'Compare the fingerprint with the owner, for example by phone, before you trust a key.'),
    element('label', { className: 'check' }, remember, 'Remember in this browser'),
    element('p', { className: 'hint' }, 'Clearing the browser’s data also deletes remembered keys. A backup file is safer.'),
    element('div', { className: 'actions' },
      key.isPrivate ? button('Back up private key', () => {
        download(`${fileNameFor(key)}-PRIVATE.asc`, key.privateKey);
        key.backedUp = true;
      }, 'primary') : null,
      button('Copy public key', guarded(event => copy(key.publicKey, event.target))),
      button('Save public key as file', () => download(`${fileNameFor(key)}-public.asc`, key.publicKey)),
      key.isPrivate ? button('Change password', act(() => changePassword(key))) : null,
      button('Delete', act(() => deleteKey(key)), 'danger'),
      button('Close', () => dialog.close()))
  );
  dialog.showModal();
}

async function createKey() {
  const dialog = $('create-dialog');
  const key = await form(dialog, async () => {
    const password = matchingPasswords('new-password', 'new-password-again');
    const created = await busy('Creating key… This can take up to a minute.', () => pgp('generate', {
      profile: dialog.querySelector('input[name=profile]:checked').value,
      name: $('name').value,
      email: $('email').value,
      password
    }));
    const wanted = $('create-remember').checked;
    try {
      return await addKey(created, { remember: wanted });
    } catch (e) {
      // Do not lose a new key only because the browser refuses to store it
      const added = await addKey(created);
      await show('Not remembered', e.message);
      return added;
    }
  });
  $('name').value = '';
  $('email').value = '';
  await showKey(key.fingerprint);
}

async function importKeys() {
  const added = await form($('import-dialog'), async () => {
    const inputs = [];
    if ($('import-text').value.trim()) inputs.push($('import-text').value);
    for (const file of $('import-files').files) inputs.push(await read(file));
    if (!inputs.length) throw new Error('Paste a key or choose a file.');
    return busy('Importing…', async () => {
      const found = (await Promise.all(inputs.map(data => pgp('readKeys', { data })))).flat();
      const result = [];
      for (const key of found) result.push(await addKey(key, { remember: $('import-remember').checked, backedUp: true }));
      return result;
    });
  });
  $('import-text').value = '';
  $('import-files').value = '';
  if (added.length === 1) await showKey(added[0].fingerprint);
  else await show('Imported', `${added.map(key => key.userId).join('\n')}\n\nCompare the fingerprint with the owner, for example by phone, before you trust a key.`);
}

async function changePassword(key) {
  await form($('change-dialog'), async () => {
    const newPassword = matchingPasswords('changed-password', 'changed-password-again');
    const changed = await busy('Changing password…', () => pgp('changePassword', { key, oldPassword: $('old-password').value, newPassword }));
    if (key.remembered) store(changed);
    keys.set(key.fingerprint, { ...changed, remembered: key.remembered, backedUp: false });
    refresh();
  });
}

async function deleteKey(key) {
  const text = key.isPrivate
    ? 'This deletes your PRIVATE key. Without a backup you can never again read anything encrypted for it.'
    : 'This removes the public key from your list.';
  if (!await show(`Delete the key of ${key.userId}?`, text, { ok: 'Delete', cancel: true })) return;
  if (key.remembered) localStorage.removeItem(STORAGE_PREFIX + key.fingerprint);
  keys.delete(key.fingerprint);
  refresh();
}

// ---- Encrypt and sign ----

function saveButton(name, content) {
  return button(`Save ${name}`, () => download(name, content), 'primary');
}

const signerPassword = signer => askPassword(`To sign, enter the password for\n${signer.userId}`);

async function encryptAll(items) {
  const recipients = allRecipients();
  if (!chosenRecipients().length) throw new Error('Choose at least one recipient.');
  const signer = $('sign').checked ? ownKey() : null;
  const password = signer ? await signerPassword(signer) : null;
  const options = { recipients, signer, choice: $('choice').value, password };
  return eachItem('Encrypting…', items, input => pgp('encrypt', { ...input, ...options }));
}

/** Handles files one after the other. A problem with one file does not lose the others. */
async function eachItem(text, items, work) {
  return busy(text, async () => {
    const results = [];
    for (const [index, item] of items.entries()) {
      if (items.length > 1) $('busy-text').textContent = `${text} ${index + 1} / ${items.length}`;
      try {
        const input = item instanceof File ? { data: await read(item), fileName: item.name } : { data: item };
        results.push({ item, output: await work(input) });
      } catch (e) {
        if (items.length === 1 || e.kind === 'WRONG_PASSWORD') throw e;
        results.push({ item, error: e.message });
      }
    }
    return results;
  });
}

const problem = ({ item, error }) => element('div', { className: 'result' },
  element('strong', {}, item.name), element('p', { className: 'invalid' }, error));

function textResult(text, className = 'mono') {
  return [element('textarea', { className, rows: 8, readOnly: true, value: text, ariaLabel: 'Result' }),
    element('div', { className: 'actions' }, button('Copy', guarded(event => copy(text, event.target))))];
}

function needOwnKey() {
  if (!ownKey()) throw new Error('To sign, first create a key of your own on the Keys page.');
  return ownKey();
}

function requireText(id) {
  if (!$(id).value) throw new Error('There is no text yet.');
  return $(id).value;
}

async function encryptText() {
  const [{ output }] = await encryptAll([requireText('plain')]);
  $('encrypt-results').replaceChildren(element('div', { className: 'result' }, element('strong', {}, 'Encrypted text'), ...textResult(output)));
}

async function signText() {
  const data = requireText('plain');
  const signer = needOwnKey();
  const password = await signerPassword(signer);
  const output = await busy('Signing…', () => pgp('encrypt', { data, recipients: [], signer, choice: $('choice').value, password }));
  $('encrypt-results').replaceChildren(element('div', { className: 'result' },
    element('strong', {}, 'Signed text'), element('p', {}, 'Signed only: anyone can read it.'), ...textResult(output)));
}

async function encryptFiles() {
  if (!chosenRecipients().length) throw new Error('Choose at least one recipient.');
  const results = await encryptAll(await chooseFiles(true));
  $('encrypt-results').replaceChildren(...results.map(result => (result.error ? problem(result)
    : element('div', { className: 'result' }, element('strong', {}, result.item.name),
      element('div', { className: 'actions' }, saveButton(`${result.item.name}.pgp`, result.output))))));
}

async function signFiles() {
  const signer = needOwnKey();
  const files = await chooseFiles(true);
  const password = await signerPassword(signer);
  const results = await eachItem('Signing…', files, ({ data }) => pgp('signDetached', { data, signer, choice: $('choice').value, password }));
  $('encrypt-results').replaceChildren(...results.map(result => (result.error ? problem(result)
    : element('div', { className: 'result' }, element('strong', {}, result.item.name),
      element('p', {}, 'Send the signature together with the unchanged file.'),
      element('div', { className: 'actions' }, saveButton(`${result.item.name}.sig`, result.output))))));
}

// ---- Decrypt and verify ----

function signatureLine({ status, signer, keyId, algorithm }) {
  if (status === 'VALID') return element('p', { className: 'valid' }, `Valid signature by ${signer} (${algorithm})`);
  if (status === 'INVALID') return element('p', { className: 'invalid' }, `INVALID signature claiming to be from ${signer}. Do not trust this content.`);
  return element('p', {}, `Signed by a key you do not have (${keyId}). The signature could not be checked.`);
}

function statusLines({ isEncrypted, signatures }) {
  return [element('p', {}, isEncrypted ? 'Decrypted.' : 'This message was NOT encrypted.'),
    ...(signatures.length ? signatures.map(signatureLine) : [element('p', {}, 'Not signed: the sender is not proven.')])];
}

/** The content as text, or null if it is something else. */
function asReadableText(data) {
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(data);
    return text.includes('\0') ? null : text;
  } catch {
    return null;
  }
}

async function decryptAll(items) {
  const known = plainKeys();
  const needed = new Set();
  await busy('Reading…', async () => {
    for (const item of items) {
      const data = item instanceof File ? await read(item) : item;
      // Problems are reported for each file later
      for (const fingerprint of await pgp('keysFor', { data, keys: known }).catch(() => [])) needed.add(fingerprint);
    }
  });
  const names = [...needed].map(fingerprint => keys.get(fingerprint).userId);
  const password = names.length ? await askPassword(`Password for\n${[...new Set(names)].join('\n')}`) : null;
  return eachItem('Decrypting…', items, async input => {
    const result = await pgp('decrypt', { data: input.data, keys: known, password });
    return { ...result, saveAs: await pgp('decryptedFileName', { nameInMessage: result.fileName, inputName: input.fileName || 'message' }) };
  });
}

async function decryptText() {
  const [{ output }] = await decryptAll([requireText('cipher')]);
  const text = output.fileName ? null : asReadableText(output.data);
  $('decrypt-results').replaceChildren(element('div', { className: 'result' }, ...statusLines(output),
    ...(text === null ? [element('div', { className: 'actions' }, saveButton(output.saveAs, output.data))] : textResult(text, ''))));
}

async function decryptFiles() {
  const results = await decryptAll(await chooseFiles(true));
  $('decrypt-results').replaceChildren(...results.map(result => {
    if (result.error) return problem(result);
    // Text that was encrypted as a message has no file name; show it, and let the user save it too
    const text = result.output.fileName ? null : asReadableText(result.output.data);
    return element('div', { className: 'result' }, element('strong', {}, result.item.name), ...statusLines(result.output),
      ...(text === null || text.length > 1_000_000 ? [] : textResult(text, '')),
      element('div', { className: 'actions' }, saveButton(result.output.saveAs, result.output.data)));
  }));
}

async function verifyFile() {
  const [signatureFile] = await chooseFiles(false);
  if (!await show('Signature chosen', 'Now choose the original file that was signed.', { ok: 'Choose original', cancel: true })) return;
  const [original] = await chooseFiles(false);
  const reports = await busy('Checking signature…', async () => pgp('verifyDetached', {
    data: await read(original), signature: await read(signatureFile), keys: plainKeys()
  }));
  $('decrypt-results').replaceChildren(element('div', { className: 'result' },
    element('strong', {}, `Signature check of ${original.name}`), ...reports.map(signatureLine)));
}

// ---- Start ----

for (const tab of document.querySelectorAll('nav button')) {
  tab.onclick = () => {
    for (const other of document.querySelectorAll('nav button')) {
      if (other === tab) other.setAttribute('aria-current', 'page');
      else other.removeAttribute('aria-current');
      $(other.dataset.page).hidden = other !== tab;
    }
  };
}
for (const [id, { title, algorithms, note }] of Object.entries(PROFILES)) {
  $('profiles').append(element('label', { className: 'check' },
    element('input', { type: 'radio', name: 'profile', value: id, checked: id === 'v6High' }),
    element('span', {}, title, element('br'), element('small', {}, `${algorithms}. ${note}`))));
}
for (const dialog of document.querySelectorAll('dialog')) {
  dialog.querySelector('form')?.addEventListener('submit', event => {
    event.preventDefault();
    dialog.close('ok');
  });
  for (const close of dialog.querySelectorAll('[data-close]')) close.onclick = () => dialog.close();
}
$('busy').oncancel = event => event.preventDefault();
$('show-notices').onclick = () => $('notices-dialog').showModal();
$('own-key').onchange = $('include-me').onchange = $('sign').onchange = refreshOptions;

const handlers = {
  'create-key': createKey, 'import-key': importKeys,
  'encrypt-text': encryptText, 'sign-text': signText, 'encrypt-files': encryptFiles, 'sign-files': signFiles,
  'decrypt-text': decryptText, 'decrypt-files': decryptFiles, 'verify-file': verifyFile
};
for (const [id, handler] of Object.entries(handlers)) $(id).onclick = guarded(handler);

window.onbeforeunload = event => {
  if (ownKeys().some(key => !key.remembered && !key.backedUp)) event.preventDefault();
};

if (!window.isSecureContext) {
  banner('Open this page as a file on your device or over https. The browser blocks encryption here.');
}
guarded(() => loadRemembered())();
