// All OpenPGP work. Keys and results are plain data, so that they can pass between the page and its worker.
import * as openpgp from '../vendor/openpgpjs/src/index.js';

const { enums, config } = openpgp;
config.showVersion = false;
config.showComment = false;
config.aeadProtect = true;
config.s2kType = enums.s2k.argon2;
// Keys made by other software can need up to 2 GiB to unlock
config.maxArgon2MemoryExponent = 21;

// Every OpenPGP v6 program must support OCB, so private keys are protected with it
const KEY_PROTECTION = { preferredAEADAlgorithm: enums.aead.ocb };

const KEY_OPTIONS = {
  v6High: { type: 'pqc-high', subkeys: [{ type: 'pqc-high' }, { type: 'pqc-high', sign: true }, { type: 'slhdsa', sign: true }] },
  v6Standard: { type: 'pqc' },
  v4Classic: { type: 'curve25519' }
};

const ALGORITHM_NAMES = {
  1: 'RSA', 2: 'RSA', 3: 'RSA', 16: 'Elgamal', 17: 'DSA', 18: 'ECDH', 19: 'ECDSA', 22: 'EdDSA (legacy)',
  25: 'X25519', 26: 'X448', 27: 'Ed25519', 28: 'Ed448',
  30: 'ML-DSA-65+Ed25519', 31: 'ML-DSA-87+Ed448', 34: 'SLH-DSA-SHAKE-256s',
  35: 'ML-KEM-768+X25519', 36: 'ML-KEM-1024+X448'
};
const QUANTUM_SAFE_ENCRYPTION = [35, 36];
const SLH_DSA = 34;

/** A problem whose message can be shown to the user. */
export class PgpAppError extends Error {
  constructor(kind, message, cause) {
    super(message, { cause });
    this.kind = kind;
  }
}

// ---- Names ----

/** Removes control and text-direction characters, which can disguise a name on screen. */
export function cleanText(text) {
  return text.replace(/[\p{Cc}\p{Cf}]/gu, '');
}

/** A plain file name. Names inside messages come from strangers and must not be used directly. */
export function safeFileName(untrusted, fallback) {
  let name = cleanText((untrusted || '').split(/[/\\]/).pop()).replace(/[<>:"|?*]/g, '_').trim().replace(/[. ]+$/, '');
  if (name.length > 150) {
    const dot = name.lastIndexOf('.');
    const extension = dot > 0 && name.length - dot <= 12 ? name.slice(dot) : '';
    name = name.slice(0, 150 - extension.length) + extension;
  }
  if (!name.replace(/\./g, '')) return fallback;
  return /^(con|prn|aux|nul|com\d|lpt\d)(\..*)?$/i.test(name) ? `_${name}` : name;
}

export function decryptedFileName({ nameInMessage, inputName }) {
  const stripped = inputName.replace(/(.)\.(pgp|gpg|asc)$/i, '$1');
  return safeFileName(nameInMessage, safeFileName(stripped === inputName ? `${inputName}.decrypted` : stripped, 'decrypted'));
}

function userId(name, email) {
  const cleanName = name.trim();
  const cleanEmail = email.trim();
  if (!cleanName) throw new PgpAppError('BAD_INPUT', 'Enter a name.');
  if (cleanName !== cleanText(cleanName) || /[<>]/.test(cleanName)) {
    throw new PgpAppError('BAD_INPUT', 'The name contains characters that are not allowed.');
  }
  if (cleanEmail !== cleanText(cleanEmail) || !/^[^\s@<>]+@[^\s@<>]+$/.test(cleanEmail)) {
    throw new PgpAppError('BAD_INPUT', 'Enter a valid email address.');
  }
  return `${cleanName} <${cleanEmail}>`;
}

// ---- Keys ----

/** Creates a key pair whose private part is encrypted with the password (Argon2id and AES-256). */
export async function generate({ profile, name, email, password }) {
  const id = userId(name, email);
  if (!password) throw new PgpAppError('BAD_INPUT', 'Enter a password.');
  // The library builds "Name <email>" itself; text it does not accept is kept out by userId()
  const { privateKey } = await openpgp.generateKey({
    ...structuredClone(KEY_OPTIONS[profile]),
    userIDs: { name: id.slice(0, id.lastIndexOf(' <')), email: email.trim() },
    passphrase: password,
    format: 'object',
    config: { ...KEY_PROTECTION, v6Keys: profile !== 'v4Classic' }
  });
  return describe(privateKey);
}

/** Reads every key in a text or in the bytes of a file. */
export async function readKeys({ data }) {
  const keys = await parseKeys(data);
  if (!keys.length) throw new PgpAppError('NOT_OPENPGP', 'No OpenPGP key was found.');
  for (const key of keys) {
    if (key.isPrivate() && key.getKeys().some(part => part.keyPacket.isDecrypted())) {
      throw new PgpAppError('UNUSABLE_KEY', `The private key of ${nameOf(key)} is not protected by a password, so it is not accepted.`);
    }
  }
  return Promise.all(keys.map(describe));
}

export async function changePassword({ key, oldPassword, newPassword }) {
  if (!newPassword) throw new PgpAppError('BAD_INPUT', 'Enter a password.');
  const unlocked = await unlock(key, oldPassword);
  return describe(await openpgp.encryptKey({ privateKey: unlocked, passphrase: newPassword, config: KEY_PROTECTION }));
}

/**
 * Joins a key that was imported again with the known one. A public key never replaces a private one;
 * new signatures on a public key, such as a revocation, are added to it.
 */
export async function merge({ known, update }) {
  if (update.isPrivate) return update;
  if (known.isPrivate) return known;
  const [knownKey, updateKey] = await Promise.all([known, update].map(key => openpgp.readKey({ armoredKey: key.publicKey })));
  return describe(await knownKey.update(updateKey));
}

async function parseKeys(data) {
  try {
    const text = asText(data);
    if (text === null) return await openpgp.readKeys({ binaryKeys: data });
    const blocks = text.match(/-----BEGIN PGP (PUBLIC|PRIVATE) KEY BLOCK-----[\s\S]*?-----END PGP \1 KEY BLOCK-----/g) || [];
    return (await Promise.all(blocks.map(armoredKeys => openpgp.readKeys({ armoredKeys })))).flat();
  } catch (e) {
    throw new PgpAppError('NOT_OPENPGP', 'This is not a readable OpenPGP key.', e);
  }
}

async function describe(key) {
  const parts = key.getKeys();
  const encryptionKey = await key.getEncryptionKey().catch(() => null);
  const signing = await signingParts(key);
  return {
    fingerprint: key.getFingerprint(),
    userId: nameOf(key),
    version: key.keyPacket.version,
    created: key.getCreationTime().getTime(),
    algorithms: `v${key.keyPacket.version}: ${[...new Set(parts.map(algorithmOf))].join(', ')}`,
    isPrivate: key.isPrivate(),
    canEncrypt: encryptionKey !== null,
    isQuantumSafe: encryptionKey !== null && QUANTUM_SAFE_ENCRYPTION.includes(encryptionKey.keyPacket.algorithm),
    hasSlhDsa: signing.some(isSlhDsa),
    publicKey: key.toPublic().armor(),
    privateKey: key.isPrivate() ? key.armor() : null
  };
}

function nameOf(key) {
  const [first] = key.getUserIDs();
  return first ? cleanText(first) : '(no name)';
}

const algorithmOf = part => ALGORITHM_NAMES[part.keyPacket.algorithm] || `algorithm ${part.keyPacket.algorithm}`;
const isSlhDsa = part => part.keyPacket.algorithm === SLH_DSA;

/** The parts of a key that may sign messages, newest first. */
async function signingParts(key) {
  const usable = [];
  for (const part of key.getKeys()) {
    if (await key.getSigningKey(part.getKeyID()).then(() => true, () => false)) usable.push(part);
  }
  // Among parts of the same age, a subkey made for signing goes before the primary key
  return usable.sort((a, b) => b.getCreationTime() - a.getCreationTime() || (a === key) - (b === key));
}

async function unlock(key, password) {
  const privateKey = await openpgp.readPrivateKey({ armoredKey: key.privateKey });
  try {
    return await openpgp.decryptKey({ privateKey, passphrase: password || '' });
  } catch (e) {
    if (e.name === 'Argon2OutOfMemoryError' || /Argon2/.test(e.message)) {
      throw new PgpAppError('UNUSABLE_KEY', 'This key needs more memory to unlock than this browser allows.', e);
    }
    throw new PgpAppError('WRONG_PASSWORD', `Wrong password for ${key.userId}.`, e);
  }
}

/** Which parts of the signer's key to use for a choice: "default", "slhdsa" or "both". */
async function signers(signer, choice, password) {
  const key = await unlock(signer, password);
  const parts = await signingParts(key);
  const regular = parts.find(part => !isSlhDsa(part));
  const slhDsa = parts.find(isSlhDsa);
  const chosen = { default: [regular || slhDsa], slhdsa: [slhDsa], both: [regular, slhDsa] }[choice || 'default'];
  if (chosen.some(part => !part)) {
    throw new PgpAppError('UNUSABLE_KEY', `The key of ${signer.userId} cannot make this kind of signature.`);
  }
  return { signingKeys: chosen.map(() => key), signingKeyIDs: chosen.map(part => part.getKeyID()) };
}

// ---- Encrypting and signing ----

/**
 * Encrypts for all recipients and/or signs. Without recipients the result is signed but readable by anyone.
 * Text gives armored text; bytes give bytes, with the file name stored in the message.
 */
export async function encrypt({ data, fileName, recipients, signer, choice, password }) {
  if (!recipients.length && !signer) {
    throw new PgpAppError('BAD_INPUT', 'Choose at least one recipient, or a key to sign with.');
  }
  const isText = typeof data === 'string';
  const message = await openpgp.createMessage({
    binary: isText ? new TextEncoder().encode(data) : data,
    filename: isText ? '' : safeFileName(fileName, 'file'),
    date: new Date(0) // do not reveal when the content was made
  });
  const signing = signer ? await signers(signer, choice, password) : {};
  const format = isText ? 'armored' : 'binary';
  if (!recipients.length) return openpgp.sign({ message, format, ...signing });
  const encryptionKeys = await Promise.all(recipients.map(key => openpgp.readKey({ armoredKey: key.publicKey })));
  return openpgp.encrypt({ message, encryptionKeys, format, ...signing });
}

/** An armored signature to send next to the unchanged original. */
export async function signDetached({ data, signer, choice, password }) {
  const message = await openpgp.createMessage({ binary: data });
  return openpgp.sign({ message, detached: true, ...await signers(signer, choice, password) });
}

// ---- Decrypting and verifying ----

/** The fingerprints of the user's keys that can open a message. Empty if it is not encrypted or for somebody else. */
export async function keysFor({ data, keys }) {
  const ids = (await parseMessage(data)).getEncryptionKeyIDs();
  const own = await Promise.all(keys.filter(key => key.isPrivate).map(async key => ({
    fingerprint: key.fingerprint,
    parts: (await openpgp.readKey({ armoredKey: key.publicKey })).getKeyIDs()
  })));
  return own.filter(({ parts }) => ids.some(id => id.isWildcard() || parts.some(part => part.equals(id))))
    .map(({ fingerprint }) => fingerprint);
}

/** Decrypts and checks a message. It returns only if the content is complete and was not altered. */
export async function decrypt({ data, keys, password }) {
  const message = await parseMessage(data);
  const verificationKeys = await Promise.all(keys.map(key => openpgp.readKey({ armoredKey: key.publicKey })));
  const isEncrypted = message.getEncryptionKeyIDs().length > 0;
  let result;
  if (isEncrypted) {
    const matching = new Set(await keysFor({ data, keys }));
    if (!matching.size) {
      throw new PgpAppError('NO_MATCHING_KEY', 'This message is not encrypted for any of your keys.');
    }
    const decryptionKeys = [];
    let problem;
    for (const key of keys.filter(({ fingerprint }) => matching.has(fingerprint))) {
      await unlock(key, password).then(unlocked => decryptionKeys.push(unlocked), e => { problem = e; });
    }
    if (!decryptionKeys.length) {
      throw problem.kind === 'WRONG_PASSWORD' ? new PgpAppError('WRONG_PASSWORD', 'Wrong password.', problem) : problem;
    }
    result = await openpgp.decrypt({ message, decryptionKeys, verificationKeys, format: 'binary' }).catch(damaged);
  } else {
    if (!message.getLiteralData()) damaged();
    result = await openpgp.verify({ message, verificationKeys, format: 'binary' }).catch(damaged);
    result.filename = message.getFilename();
  }
  return {
    data: result.data,
    fileName: result.filename || null,
    isEncrypted,
    signatures: await reports(result.signatures, verificationKeys)
  };
}

/** Checks a separate signature file against the original data. */
export async function verifyDetached({ data, signature, keys }) {
  const text = asText(signature);
  const parsed = await openpgp.readSignature(text === null ? { binarySignature: signature } : { armoredSignature: text })
    .catch(e => { throw new PgpAppError('NOT_OPENPGP', 'This file does not contain an OpenPGP signature.', e); });
  if (!parsed.packets.length) throw new PgpAppError('NOT_OPENPGP', 'This file does not contain an OpenPGP signature.');
  const verificationKeys = await Promise.all(keys.map(key => openpgp.readKey({ armoredKey: key.publicKey })));
  const message = await openpgp.createMessage({ binary: data });
  const result = await openpgp.verify({ message, signature: parsed, verificationKeys, format: 'binary' }).catch(damaged);
  return reports(result.signatures, verificationKeys);
}

async function reports(signatures, keys) {
  return Promise.all(signatures.map(async ({ keyID, verified }) => {
    const key = keys.find(candidate => candidate.getKeyIDs().some(id => id.equals(keyID)));
    const valid = await verified.then(() => true, () => false);
    if (!key) return { status: 'UNKNOWN_SIGNER', keyId: keyID.toHex() };
    const [part] = key.getKeys(keyID);
    return { status: valid ? 'VALID' : 'INVALID', keyId: keyID.toHex(), signer: nameOf(key), algorithm: algorithmOf(part) };
  }));
}

async function parseMessage(data) {
  const text = asText(data);
  if (text !== null && /^\s*-----BEGIN PGP SIGNED MESSAGE-----/.test(text)) {
    throw new PgpAppError('NOT_OPENPGP', 'Cleartext-signed messages are not supported.');
  }
  try {
    const message = await openpgp.readMessage(text === null ? { binaryMessage: data } : { armoredMessage: text.trim() });
    if (!message.packets.length) throw new Error('Empty message');
    return message;
  } catch (e) {
    throw new PgpAppError('NOT_OPENPGP', 'This is not a readable OpenPGP message.', e);
  }
}

function damaged(e) {
  throw new PgpAppError('DAMAGED', 'This message is damaged, was altered, or is not a readable OpenPGP message.', e);
}

/** The text of a string or of an armored file, or null for binary OpenPGP data. */
function asText(data) {
  if (typeof data === 'string') return data;
  // Binary OpenPGP data always starts with a byte of 128 or more
  return data.length && data[0] < 128 ? new TextDecoder().decode(data) : null;
}
