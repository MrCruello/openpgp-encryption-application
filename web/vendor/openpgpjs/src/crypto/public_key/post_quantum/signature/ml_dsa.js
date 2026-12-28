/** @access private */

import enums from '../../../../enums.ts';
import util from '../../../../util.js';
import { getRandomBytes } from '../../../random.js';

async function getMlDsa(algo) {
  const { ml_dsa65, ml_dsa87 } = await import('../noble_post_quantum.ts');
  return algo === enums.publicKey.pqc_mldsa_ed448 ? ml_dsa87 : ml_dsa65;
}

export async function generate(algo) {
  switch (algo) {
    case enums.publicKey.pqc_mldsa_ed25519:
    case enums.publicKey.pqc_mldsa_ed448: {
      const mldsaSeed = getRandomBytes(32);
      const { mldsaSecretKey, mldsaPublicKey } = await expandSecretSeed(algo, mldsaSeed);

      return { mldsaSeed, mldsaSecretKey, mldsaPublicKey };
    }
    default:
      throw new Error('Unsupported signature algorithm');
  }
}

/**
 * Expand ML-DSA secret seed and retrieve the secret and public key material
 * @param {module:enums.publicKey} algo - Public key algorithm
 * @param {Uint8Array} seed - secret seed to expand
 * @returns {Promise<{ mldsaPublicKey: Uint8Array, mldsaSecretKey: Uint8Array }>}
 */
export async function expandSecretSeed(algo, seed) {
  switch (algo) {
    case enums.publicKey.pqc_mldsa_ed25519:
    case enums.publicKey.pqc_mldsa_ed448: {
      const mlDsa = await getMlDsa(algo);
      const { secretKey: mldsaSecretKey, publicKey: mldsaPublicKey } = mlDsa.keygen(seed);

      return { mldsaSecretKey, mldsaPublicKey };
    }
    default:
      throw new Error('Unsupported signature algorithm');
  }
}

export async function sign(algo, mldsaSecretKey, dataDigest) {
  switch (algo) {
    case enums.publicKey.pqc_mldsa_ed25519:
    case enums.publicKey.pqc_mldsa_ed448: {
      const mlDsa = await getMlDsa(algo);
      const mldsaSignature = mlDsa.sign(dataDigest, mldsaSecretKey);
      return { mldsaSignature };
    }
    default:
      throw new Error('Unsupported signature algorithm');
  }
}

export async function verify(algo, mldsaPublicKey, dataDigest, mldsaSignature) {
  switch (algo) {
    case enums.publicKey.pqc_mldsa_ed25519:
    case enums.publicKey.pqc_mldsa_ed448: {
      const mlDsa = await getMlDsa(algo);
      return mlDsa.verify(mldsaSignature, dataDigest, mldsaPublicKey);
    }
    default:
      throw new Error('Unsupported signature algorithm');
  }
}

export async function validateParams(algo, mldsaPublicKey, mldsaSeed) {
  switch (algo) {
    case enums.publicKey.pqc_mldsa_ed25519:
    case enums.publicKey.pqc_mldsa_ed448: {
      const { mldsaPublicKey: expectedPublicKey } = await expandSecretSeed(algo, mldsaSeed);
      return util.equalsUint8Array(mldsaPublicKey, expectedPublicKey);
    }
    default:
      throw new Error('Unsupported signature algorithm');
  }
}
