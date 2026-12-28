/** @access private */

import * as eddsa from '../../elliptic/eddsa.js';
import enums from '../../../../enums.ts';

const getCurveAlgo = algo => (algo === enums.publicKey.pqc_mldsa_ed448 ? enums.publicKey.ed448 : enums.publicKey.ed25519);

export async function generate(algo) {
  switch (algo) {
    case enums.publicKey.pqc_mldsa_ed25519:
    case enums.publicKey.pqc_mldsa_ed448: {
      const { A, seed } = await eddsa.generate(getCurveAlgo(algo));
      return {
        eccPublicKey: A,
        eccSecretKey: seed
      };
    }
    default:
      throw new Error('Unsupported signature algorithm');
  }
}

export async function sign(signatureAlgo, hashAlgo, eccSecretKey, eccPublicKey, dataDigest) {
  switch (signatureAlgo) {
    case enums.publicKey.pqc_mldsa_ed25519:
    case enums.publicKey.pqc_mldsa_ed448: {
      const { RS: eccSignature } = await eddsa.sign(getCurveAlgo(signatureAlgo), hashAlgo, null, eccPublicKey, eccSecretKey, dataDigest);

      return { eccSignature };
    }
    default:
      throw new Error('Unsupported signature algorithm');
  }
}

// eslint-disable-next-line @typescript-eslint/require-await
export async function verify(signatureAlgo, hashAlgo, eccPublicKey, dataDigest, eccSignature) {
  switch (signatureAlgo) {
    case enums.publicKey.pqc_mldsa_ed25519:
    case enums.publicKey.pqc_mldsa_ed448:
      return eddsa.verify(getCurveAlgo(signatureAlgo), hashAlgo, { RS: eccSignature }, null, eccPublicKey, dataDigest);
    default:
      throw new Error('Unsupported signature algorithm');
  }
}

export async function validateParams(algo, eccPublicKey, eccSecretKey) {
  switch (algo) {
    case enums.publicKey.pqc_mldsa_ed25519:
    case enums.publicKey.pqc_mldsa_ed448:
      return eddsa.validateParams(getCurveAlgo(algo), eccPublicKey, eccSecretKey);
    default:
      throw new Error('Unsupported signature algorithm');
  }
}
