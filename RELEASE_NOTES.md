PGP App encrypts, signs and decrypts text and files with OpenPGP, for any number of recipients.

**New in 1.2.0:** a web version. It is one HTML file that works in your browser, without internet and without installing.
The other versions work as in 1.1.0.

| Download | For |
|---|---|
| `PGP-App-1.2.0.msi` | Windows (64-bit), installed |
| `PGP-App-1.2.0-portable.zip` | Windows (64-bit), without installing: unpack it and start `PGP App.exe` |
| `PGP-App-1.2.0.jar` | Windows and Linux (64-bit), with Java 17 or newer: `java -jar PGP-App-1.2.0.jar` |
| `PGP-App-1.2.0.apk` | Android 8 or newer |
| `PGP-App-1.2.0.html` | Any system with a recent browser: save it, then open it |

**Updating:** install the new `.msi` or `.apk` over the earlier version. Your keys are kept.

**Before you use it**
- The portable version keeps your keys in the `data` folder next to the program. Deleting the program's folder
  deletes them. To update later, unpack the new version over the old one.
- The web version forgets your keys when you close it, unless you tick "Remember in this browser" or back them up.
- Back up your private keys. Uninstalling the Android app deletes the keys stored in it.
- Automated tests pass, and the desktop versions are installed and started on real systems for every release.
  They have not yet been tried by many people.
- The code has not had an independent security audit.
- Windows warns about an unknown publisher, because the programs have no paid certificate.
- GnuPG 2.4 cannot use these keys, including the v4 type.

To check a download, compare it with `SHA256SUMS.txt`. The
[README](https://github.com/MrCruello/openpgp-encryption-application#readme) explains how to use the app.
