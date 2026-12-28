/** @access private */

import enums from '../../../../enums.ts';
import util from '../../../../util.js';
import { getRandomBytes } from '../../../random.js';

async function getMlKem(algo) {
  const { ml_kem768, ml_kem1024 } = await import('../noble_post_quantum.ts');
  return algo === enums.publicKey.pqc_mlkem_x448 ? ml_kem1024 : ml_kem768;
}

export async function generate(algo) {
  switch (algo) {
    case enums.publicKey.pqc_mlkem_x25519:
    case enums.publicKey.pqc_mlkem_x448: {
      const mlkemSeed = getRandomBytes(64);
      const { mlkemSecretKey, mlkemPublicKey } = await expandSecretSeed(algo, mlkemSeed);

      return { mlkemSeed, mlkemSecretKey, mlkemPublicKey };
    }
    default:
      throw new Error('Unsupported KEM algorithm');
  }
}

/**
 * Expand ML-KEM secret seed and retrieve the secret and public key material
 * @param {module:enums.publicKey} algo - Public key algorithm
 * @param {Uint8Array} seed - secret seed to expand
 * @returns {Promise<{ mlkemPublicKey: Uint8Array, mlkemSecretKey: Uint8Array }>}
 */
export async function expandSecretSeed(algo, seed) {
  switch (algo) {
    case enums.publicKey.pqc_mlkem_x25519:
    case enums.publicKey.pqc_mlkem_x448: {
      const mlKem = await getMlKem(algo);
      const { publicKey: encapsulationKey, secretKey: decapsulationKey } = mlKem.keygen(seed);

      return { mlkemPublicKey: encapsulationKey, mlkemSecretKey: decapsulationKey };
    }
    default:
      throw new Error('Unsupported KEM algorithm');
  }
}

export async function encaps(algo, mlkemRecipientPublicKey) {
  switch (algo) {
    case enums.publicKey.pqc_mlkem_x25519:
    case enums.publicKey.pqc_mlkem_x448: {
      const mlKem = await getMlKem(algo);
      const { cipherText: mlkemCipherText, sharedSecret: mlkemKeyShare } = mlKem.encapsulate(mlkemRecipientPublicKey);

      return { mlkemCipherText, mlkemKeyShare };
    }
    default:
      throw new Error('Unsupported KEM algorithm');
  }
}

export async function decaps(algo, mlkemCipherText, mlkemSecretKey) {
  switch (algo) {
    case enums.publicKey.pqc_mlkem_x25519:
    case enums.publicKey.pqc_mlkem_x448: {
      const mlKem = await getMlKem(algo);
      const mlkemKeyShare = mlKem.decapsulate(mlkemCipherText, mlkemSecretKey);

      return mlkemKeyShare;
    }
    default:
      throw new Error('Unsupported KEM algorithm');
  }
}

export async function validateParams(algo, mlkemPublicKey, mlkemSeed) {
  switch (algo) {
    case enums.publicKey.pqc_mlkem_x25519:
    case enums.publicKey.pqc_mlkem_x448: {
      const { mlkemPublicKey: expectedPublicKey } = await expandSecretSeed(algo, mlkemSeed);
      return util.equalsUint8Array(mlkemPublicKey, expectedPublicKey);
    }
    default:
      throw new Error('Unsupported KEM algorithm');
  }
}
