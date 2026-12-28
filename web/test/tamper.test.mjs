// Altered and shortened messages must never give any content
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { load } from './load.mjs';

const pgp = await load('src/pgp.js');
const password = 'pass';
const create = profile => pgp.generate({ profile, name: 'Bob', email: 'bob@example.com', password });
const [standard, classic] = [await create('v6Standard'), await create('v4Classic')];

test('any change to a message is detected', async () => {
  for (const key of [standard, classic]) {
    const message = await pgp.encrypt({ data: new Uint8Array(5000), fileName: 'a', recipients: [key], signer: key, password });
    const positions = [message.length - 1];
    for (let position = 200; position < message.length; position += Math.floor(message.length / 12)) positions.push(position);
    for (const position of positions) {
      const altered = message.slice();
      altered[position] ^= 0x10;
      await assert.rejects(pgp.decrypt({ data: altered, keys: [key], password }), error => error.kind && error.kind !== 'WRONG_PASSWORD', `byte ${position}`);
    }
    for (const length of [message.length - 1, message.length - 40, Math.floor(message.length / 2)]) {
      await assert.rejects(pgp.decrypt({ data: message.slice(0, length), keys: [key], password }), error => Boolean(error.kind), `length ${length}`);
    }
  }
});
