First release. PGP App encrypts, signs and decrypts text and files with OpenPGP, for any number of recipients.

| Your device | Download |
|---|---|
| Windows (64-bit) | the `.msi` file |
| Android 8 or newer | the `.apk` file |

**Key types**
- OpenPGP v6, high security: ML-DSA-87+Ed448, SLH-DSA-SHAKE-256s, ML-KEM-1024+X448
- OpenPGP v6, standard: ML-DSA-65+Ed25519, ML-KEM-768+X25519
- OpenPGP v4, classic: Ed25519, X25519 (not quantum-safe)

**Before you use it**
- The automated tests pass, but the apps have not yet been tried on real Windows PCs or phones.
- The code has not had an independent security audit.
- Windows warns about an unknown publisher, because the installer has no paid certificate.
- GnuPG 2.4 cannot use these keys, including the v4 type.
- Back up your private keys. Uninstalling the Android app deletes the keys stored in it.

To check a download, compare it with `SHA256SUMS.txt`. The
[README](https://github.com/MrCruello/openpgp-encryption-application#readme) explains how to use the app.
