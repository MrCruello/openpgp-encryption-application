// The kinds of keys a user can create
export const PROFILES = {
  v6High: {
    title: 'OpenPGP v6, high security',
    algorithms: 'ML-DSA-87+Ed448, SLH-DSA-SHAKE-256s, ML-KEM-1024+X448',
    note: 'Strongest choice. Creating the key takes longer.'
  },
  v6Standard: {
    title: 'OpenPGP v6, standard',
    algorithms: 'ML-DSA-65+Ed25519, ML-KEM-768+X25519',
    note: 'Good for everyday use.'
  },
  v4Classic: {
    title: 'OpenPGP v4, classic',
    algorithms: 'Ed25519, X25519',
    note: 'Not safe against quantum computers. GnuPG 2.4 cannot use this kind of v4 key.'
  }
};
