/** @access private */

import * as ecdhX from '../../elliptic/ecdh_x.js';
import enums from '../../../../enums.ts';

const getCurveAlgo = algo => (algo === enums.publicKey.pqc_mlkem_x448 ? enums.publicKey.x448 : enums.publicKey.x25519);

export async function generate(algo) {
  switch (algo) {
    case enums.publicKey.pqc_mlkem_x25519:
    case enums.publicKey.pqc_mlkem_x448: {
      const { A, k } = await ecdhX.generate(getCurveAlgo(algo));
      return {
        eccPublicKey: A,
        eccSecretKey: k
      };
    }
    default:
      throw new Error('Unsupported KEM algorithm');
  }
}

export async function encaps(eccAlgo, eccRecipientPublicKey) {
  switch (eccAlgo) {
    case enums.publicKey.pqc_mlkem_x25519:
    case enums.publicKey.pqc_mlkem_x448: {
      const { ephemeralPublicKey: eccCipherText, sharedSecret: eccKeyShare } = await ecdhX.generateEphemeralEncryptionMaterial(getCurveAlgo(eccAlgo), eccRecipientPublicKey);

      return {
        eccCipherText,
        eccKeyShare
      };
    }
    default:
      throw new Error('Unsupported KEM algorithm');
  }
}

export async function decaps(eccAlgo, eccCipherText, eccSecretKey, eccPublicKey) {
  switch (eccAlgo) {
    case enums.publicKey.pqc_mlkem_x25519:
    case enums.publicKey.pqc_mlkem_x448: {
      const eccKeyShare = await ecdhX.recomputeSharedSecret(getCurveAlgo(eccAlgo), eccCipherText, eccPublicKey, eccSecretKey);
      return eccKeyShare;
    }
    default:
      throw new Error('Unsupported KEM algorithm');
  }
}

export async function validateParams(algo, eccPublicKey, eccSecretKey) {
  switch (algo) {
    case enums.publicKey.pqc_mlkem_x25519:
    case enums.publicKey.pqc_mlkem_x448:
      return ecdhX.validateParams(getCurveAlgo(algo), eccPublicKey, eccSecretKey);
    default:
      throw new Error('Unsupported KEM algorithm');
  }
}
