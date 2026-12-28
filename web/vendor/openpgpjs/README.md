# OpenPGP.js, Proton edition

Source of OpenPGP.js 6.3.1 from https://github.com/ProtonMail/openpgpjs,
commit 36198c3. Licence: GNU Lesser General Public License, version 3 or later (see `LICENSE`).

Changed for PGP App (see the history of this folder for the exact changes):

- added ML-DSA-87+Ed448 (ID 31), SLH-DSA-SHAKE-256s (ID 34) and ML-KEM-1024+X448 (ID 36) from RFC 9980,
  with the key types `pqc-high` and `slhdsa`
- moved to a newer version of `@noble/post-quantum`, which takes the arguments of `sign` and `verify`
  in another order
