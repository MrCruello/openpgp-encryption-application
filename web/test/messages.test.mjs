// Keys, several recipients and wrong passwords
import assert from 'node:assert/strict';
import { before, test } from 'node:test';
import { bytes, load, text } from './load.mjs';

const pgp = await load('src/pgp.js');
const password = 'pässword';
let high, standard, classic;

before(async () => {
  const create = profile => pgp.generate({ profile, name: `Zoë (${profile})`, email: `${profile}@example.com`, password });
  [high, standard, classic] = [await create('v6High'), await create('v6Standard'), await create('v4Classic')];
});

const kind = expected => error => {
  assert.equal(error.kind, expected, error.message);
  return true;
};

test('kinds of keys', () => {
  assert.equal(high.algorithms, 'v6: ML-DSA-87+Ed448, ML-KEM-1024+X448, SLH-DSA-SHAKE-256s');
  assert.equal(standard.algorithms, 'v6: ML-DSA-65+Ed25519, ML-KEM-768+X25519');
  assert.equal(classic.algorithms, 'v4: Ed25519, X25519');
  assert.deepEqual([high, standard, classic].map(key => key.isQuantumSafe), [true, true, false]);
  assert.deepEqual([high, standard, classic].map(key => key.hasSlhDsa), [true, false, false]);
  assert.equal(high.userId, 'Zoë (v6High) <v6High@example.com>');
});

for (const [choice, expected] of [
  ['default', ['ML-DSA-87+Ed448']], ['slhdsa', ['SLH-DSA-SHAKE-256s']], ['both', ['ML-DSA-87+Ed448', 'SLH-DSA-SHAKE-256s']]
]) {
  test(`text for three recipients, signature: ${choice}`, async () => {
    const data = 'Grüße 🔐\r\nline 2 ';
    const message = await pgp.encrypt({ data, recipients: [high, standard, classic], signer: high, choice, password });
    for (const reader of [high, standard, classic]) {
      const keys = [reader, { ...high, isPrivate: false }].filter((key, i) => i === 0 || reader !== high);
      const result = await pgp.decrypt({ data: message, keys, password });
      assert.equal(text(result.data), data);
      assert.equal(result.fileName, null);
      assert.equal(result.isEncrypted, true);
      assert.deepEqual(result.signatures.map(({ status, algorithm }) => [status, algorithm]).sort(), expected.map(name => ['VALID', name]));
    }
  });
}

test('file, signed only, and unknown signer', async () => {
  const data = crypto.getRandomValues(new Uint8Array(60_000));
  const file = await pgp.encrypt({ data, fileName: '../Bericht ü.pdf', recipients: [classic], signer: standard, password });
  const result = await pgp.decrypt({ data: file, keys: [classic], password });
  assert.deepEqual(result.data, data);
  assert.equal(result.fileName, 'Bericht ü.pdf');
  assert.equal(result.signatures[0].status, 'UNKNOWN_SIGNER');

  const signed = await pgp.encrypt({ data: 'open', recipients: [], signer: classic, password });
  assert.deepEqual(await pgp.keysFor({ data: signed, keys: [classic] }), []);
  const opened = await pgp.decrypt({ data: signed, keys: [classic] });
  assert.equal(opened.isEncrypted, false);
  assert.equal(opened.signatures[0].status, 'VALID');
});

test('separate signature', async () => {
  const signature = bytes(await pgp.signDetached({ data: bytes('data'), signer: standard, password }));
  const check = data => pgp.verifyDetached({ data: bytes(data), signature, keys: [standard] });
  assert.equal((await check('data'))[0].status, 'VALID');
  assert.equal((await check('Data'))[0].status, 'INVALID');
});

test('wrong passwords and wrong keys are told apart', async () => {
  const data = await pgp.encrypt({ data: 'x', recipients: [standard], signer: null });
  await assert.rejects(pgp.decrypt({ data, keys: [standard], password: 'nope' }), kind('WRONG_PASSWORD'));
  await assert.rejects(pgp.decrypt({ data, keys: [classic], password }), kind('NO_MATCHING_KEY'));
  await assert.rejects(pgp.encrypt({ data: 'x', recipients: [classic], signer: standard, password: 'nope' }), kind('WRONG_PASSWORD'));
  await assert.rejects(pgp.encrypt({ data: 'x', recipients: [], signer: null }), kind('BAD_INPUT'));
  await assert.rejects(pgp.encrypt({ data: 'x', recipients: [], signer: classic, choice: 'slhdsa', password }), kind('UNUSABLE_KEY'));
});

test('nonsense is refused', async () => {
  for (const data of ['', 'hello', '-----BEGIN PGP MESSAGE-----\n\nabcd\n-----END PGP MESSAGE-----',
    '-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nhi\n-----BEGIN PGP SIGNATURE-----\n', standard.publicKey]) {
    await assert.rejects(pgp.decrypt({ data, keys: [standard], password }), error => Boolean(error.kind), data.slice(0, 60));
    await assert.rejects(pgp.verifyDetached({ data: new Uint8Array(3), signature: bytes(data), keys: [standard] }), error => Boolean(error.kind));
    if (data !== standard.publicKey) await assert.rejects(pgp.readKeys({ data }), kind('NOT_OPENPGP'));
  }
});

test('changing a password', async () => {
  await assert.rejects(pgp.changePassword({ key: high, oldPassword: 'nope', newPassword: 'new' }), kind('WRONG_PASSWORD'));
  const changed = await pgp.changePassword({ key: high, oldPassword: password, newPassword: 'new' });
  assert.equal(changed.fingerprint, high.fingerprint);
  const data = await pgp.encrypt({ data: 'x', recipients: [high], signer: null });
  assert.equal(text((await pgp.decrypt({ data, keys: [changed], password: 'new' })).data), 'x');
  await assert.rejects(pgp.decrypt({ data, keys: [changed], password }), kind('WRONG_PASSWORD'));
});

test('importing a key again', async () => {
  const [contact] = await pgp.readKeys({ data: standard.publicKey });
  assert.equal(contact.isPrivate, false);
  assert.equal((await pgp.merge({ known: standard, update: contact })).isPrivate, true);
  assert.equal((await pgp.merge({ known: contact, update: standard })).isPrivate, true);
  assert.equal((await pgp.merge({ known: contact, update: contact })).fingerprint, standard.fingerprint);
  assert.equal((await pgp.readKeys({ data: `text\n${classic.publicKey}\nmore\n${standard.privateKey}` })).length, 2);
});

test('names and addresses', async () => {
  for (const [name, email] of [['', 'a@b'], ['a', ''], ['a', 'nobody'], ['a <b>', 'a@b.c'], ['a\u202Eb', 'a@b.c'], ['a', 'a b@c.d'], ['a\nb', 'a@b.c']]) {
    await assert.rejects(pgp.generate({ profile: 'v4Classic', name, email, password }), kind('BAD_INPUT'));
  }
  await assert.rejects(pgp.generate({ profile: 'v4Classic', name: 'a', email: 'a@b.c', password: '' }), kind('BAD_INPUT'));
  for (const email of ['a@localhost', 'jörg@bücher.example', 'o\'neil+x@example.com']) {
    assert.equal((await pgp.generate({ profile: 'v4Classic', name: 'a', email, password })).userId, `a <${email}>`);
  }
});

test('file names from strangers are made safe', () => {
  for (const [name, safe] of [['../../etc/passwd', 'passwd'], ['C:\\Windows\\evil.exe', 'evil.exe'], ['CON.txt', '_CON.txt'],
    ['photo\u202Egnp.exe', 'photognp.exe'], ['a:b. ', 'a_b'], [null, 'x'], ['', 'x'], ['..', 'x'], ['/', 'x'], [' . ', 'x']]) {
    assert.equal(pgp.safeFileName(name, 'x'), safe);
  }
  assert.match(pgp.safeFileName(`${'n'.repeat(500)}.pdf`, 'x'), /^n+\.pdf$/);
  const forDecrypted = (nameInMessage, inputName) => pgp.decryptedFileName({ nameInMessage, inputName });
  assert.equal(forDecrypted('', 'report.pdf.PGP'), 'report.pdf');
  assert.equal(forDecrypted(null, 'data'), 'data.decrypted');
});
