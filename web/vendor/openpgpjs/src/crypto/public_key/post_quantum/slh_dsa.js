/** @access private */

import util from '../../../util.js';

async function getSlhDsa() {
  const { slh_dsa_shake_256s: slhDsa } = await import('./noble_post_quantum.ts');
  return slhDsa;
}

export async function generate() {
  const { secretKey, publicKey } = (await getSlhDsa()).keygen();
  return { secretKey, publicKey };
}

export async function sign(secretKey, dataDigest) {
  return { slhdsaSignature: (await getSlhDsa()).sign(dataDigest, secretKey) };
}

export async function verify(publicKey, dataDigest, { slhdsaSignature }) {
  return (await getSlhDsa()).verify(slhdsaSignature, dataDigest, publicKey);
}

export async function validateParams(publicKey, secretKey) {
  return util.equalsUint8Array(publicKey, (await getSlhDsa()).getPublicKey(secretKey));
}
