// The published samples of RFC 9980
import assert from 'node:assert/strict';
import test from 'node:test';
import { bytes, load, sample, text } from './load.mjs';

const pgp = await load('src/pgp.js');
const openpgp = await load('vendor/openpgpjs/src/index.js');

for (const [section, signature] of [['A.3', 'ML-DSA-65+Ed25519'], ['A.4', 'ML-DSA-87+Ed448']]) {
  test(`encrypted and signed message, ${section}`, async () => {
    const privateKey = await openpgp.readPrivateKey({ armoredKey: sample(`${section}.1-private-key-block`) });
    await privateKey.validate();
    const message = await openpgp.readMessage({ armoredMessage: sample(`${section}.3-message`) });
    const result = await openpgp.decrypt({ message, decryptionKeys: privateKey, verificationKeys: privateKey.toPublic() });
    assert.equal(result.data, 'Testing\n');
    assert.equal(await result.signatures[0].verified, true);
    const [key] = await pgp.readKeys({ data: sample(`${section}.2-public-key-block`) });
    assert.match(key.algorithms, new RegExp(signature.replaceAll('+', '\\+')));
  });
}

for (const [certificate, signature, algorithm] of [
  ['A.3.2', 'A.3.4', 'ML-DSA-65+Ed25519'], ['A.4.2', 'A.4.4', 'ML-DSA-87+Ed448'], ['A.7.2', 'A.7.3', 'SLH-DSA-SHAKE-256s']
]) {
  test(`separate signature, ${algorithm}`, async () => {
    const keys = await pgp.readKeys({ data: sample(`${certificate}-public-key-block`) });
    const armored = bytes(sample(`${signature}-signature`));
    const [good] = await pgp.verifyDetached({ data: bytes('Testing\n'), signature: armored, keys });
    assert.equal(good.status, 'VALID');
    assert.equal(good.algorithm, algorithm);
    const [bad] = await pgp.verifyDetached({ data: bytes('testing\n'), signature: armored, keys });
    assert.equal(bad.status, 'INVALID');
  });
}

test('SLH-DSA private key, and unprotected keys are refused', async () => {
  const data = sample('A.7.1-private-key-block');
  await (await openpgp.readPrivateKey({ armoredKey: data })).validate();
  await assert.rejects(pgp.readKeys({ data }), /not protected by a password/);
});
