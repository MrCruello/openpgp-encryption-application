# PGP App

Encrypts, signs and decrypts text and files with OpenPGP, on Windows, Android and Linux, or in a web browser.
The installed versions share the same code for keys and messages (`core`). The web version (`web`) is written in
JavaScript. All of them exchange keys and messages with each other.

## Key types

| Type | Signing | Encryption | Quantum-safe |
|---|---|---|---|
| OpenPGP v6, high security | ML-DSA-87+Ed448 and SLH-DSA-SHAKE-256s | ML-KEM-1024+X448 | yes |
| OpenPGP v6, standard | ML-DSA-65+Ed25519 | ML-KEM-768+X25519 | yes |
| OpenPGP v4, classic | Ed25519 | X25519 | no |

You choose the name, email and password when you create a key. With a high security key you choose
for each message whether to sign with ML-DSA, SLH-DSA or both.

The formats follow RFC 9580 (OpenPGP) and RFC 9980 (post-quantum algorithms). The other person's
program must support them too. In particular, **GnuPG 2.4 cannot use any of these keys**, including
the v4 type, which uses the newer RFC 9580 encoding of Ed25519 and X25519.

## Using it

1. **Keys**: create your key. Back up the private key and keep the password somewhere safe:
   neither can be recovered.
2. Give people your *public* key and import theirs. Compare fingerprints another way, such as by phone.
3. **Encrypt / Sign**: choose any number of recipients, then encrypt text or files.
   "Sign only" does not hide the content. For files it makes a separate `.sig` file.
4. **Decrypt / Verify**: paste text or choose a file.

If one recipient has a classic v4 key, the message is not quantum-safe for anyone. The app shows a warning.

## Good to know

- Private keys are stored encrypted with your password (Argon2id and AES-256).
- Where the keys are:

  | Version | Keys |
  |---|---|
  | Windows installer, or Java on Windows | `%APPDATA%\PgpApp` |
  | Java on Linux | `.pgp-app` in your home folder |
  | Windows portable | the `data` folder next to the program: **deleting the program's folder deletes them** |
  | Android | the app's private storage: **uninstalling the app deletes them** |
  | Web | nowhere, unless you tick "Remember in this browser": **clearing the browser's data deletes them** |

- To move keys to another version, use "Back up private key" and import the file there.
- A decrypted file is released only after its integrity check has passed.
- Names, emails, recipients' key IDs, and the approximate size of a message are not secret.
- The web version is one HTML file. Its security policy blocks every connection, so it cannot send anything out.
  Browser add-ons can still read what is on the page, and remembered keys (encrypted with your password) can be read
  by other people who use the same browser and, in some browsers, by other HTML files you open from your disk.
- The Android app has no internet permission, is left out of backups and blocks screenshots.
- Not supported: "cleartext signed" messages (`BEGIN PGP SIGNED MESSAGE`), key servers,
  revoking keys and expiry dates for new keys.
- The code has not had an independent security audit.

## Getting the installers

Download them from the [Releases page](https://github.com/MrCruello/openpgp-encryption-application/releases/latest):

| File | For |
|---|---|
| `PGP-App-….msi` | Windows, installed |
| `PGP-App-…-portable.zip` | Windows, without installing, for example on a USB stick |
| `PGP-App-….jar` | 64-bit Windows and Linux, if Java 17 or newer is installed |
| `PGP-App-….apk` | Android 8 or newer |
| `PGP-App-….html` | Any system with a recent Chrome, Edge, Firefox or Safari, also without internet |

- **Portable**: unpack the `.zip` and start `PGP App.exe`. To update, unpack the new version over the old one,
  or copy the `data` folder. Anyone who finds a lost USB stick can try to guess your password, so use a long one.
- **Java**: start it with `java -jar PGP-App-1.2.0.jar` (use the name of your file). It does not run on a Mac.
- **Web**: save the `.html` file and open it in your browser. Nothing is installed. Files are held in memory,
  so use another version for files of several hundred MB or more. An SLH-DSA signature, or creating a
  high security key, takes about 5 seconds in Chrome, Edge and Safari and 20 to 30 seconds in Firefox.

- **Windows** will show a SmartScreen warning, because the program is not signed with a paid certificate.
- **Android** will ask you to allow installing apps from this source. Android 8 or newer is needed.

To check a download, compare its SHA-256 checksum with `SHA256SUMS.txt` from the same page. With the
[GitHub CLI](https://cli.github.com) you can also check that GitHub built it from this repository:

```bash
gh attestation verify PGP-App-1.2.0.msi --repo MrCruello/openpgp-encryption-application
```

### Make a new release

1. Raise `version` in `build.gradle` and `versionCode` in `android/build.gradle`, and update `RELEASE_NOTES.md`.
2. Push to `main`.
3. Open **Actions → Build → Run workflow**, tick **Publish a release** and start it.
   The release is public as soon as all tests pass.

Every push to `main` also builds all files without releasing them. They are under **Artifacts** of that build.

### Set up a permanent Android signing key first

Without one, each build is signed with a different temporary key. Android then refuses to update the app,
and you would have to uninstall it, **which deletes your keys**. (If that happens, first use
"Back up private key" for each key.)

Create the signing key once, on your own computer (needs Java):

```bash
keytool -genkeypair -keystore release.keystore -alias pgpapp -keyalg RSA -keysize 4096 -validity 10000
```

Keep that file and its password safe, and never add it to the repository. In GitHub, under
**Settings → Secrets and variables → Actions**, add:

| Secret | Value |
|---|---|
| `ANDROID_KEYSTORE_BASE64` | the file as base64 text |
| `ANDROID_KEYSTORE_PASSWORD` | its password |
| `ANDROID_KEY_ALIAS` | `pgpapp` |

To get the base64 text in Windows PowerShell:

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes("$PWD\release.keystore")) | Set-Clipboard
```

A release also checks the certificate's fingerprint. If you use another key, change `CERTIFICATE` in
`.github/workflows/build.yml`.

## Building it yourself

You need JDK 21, plus the Android SDK (`ANDROID_HOME`) for the Android app and WiX 3 for the `.msi`.
On Windows, use `gradlew.bat` in place of `./gradlew`.

| Command | Result |
|---|---|
| `./gradlew test` | runs all tests (desktop tests need a screen; use `xvfb-run` on a server) |
| `./gradlew :desktop:run` | starts the desktop app |
| `./gradlew :desktop:packageApp -PpackageType=msi` | `desktop/build/package/msi/*.msi` (on Windows only) |
| `./gradlew :desktop:packageApp -PpackageType=portable` | `desktop/build/package/portable/*.zip` for the system it is built on |
| `./gradlew :desktop:javaApp` | `desktop/build/java-app/*.jar` |
| `./gradlew :android:assembleRelease` | `android/build/outputs/apk/release/*.apk` |
| `npm ci && npm test` in `web` (Node.js 22) | tests and builds `web/build/*.html` |
| `node test/exchange.mjs` in `web` | exchanges keys and messages between the web and Java versions |

The tests include the sample messages, keys and signatures published in RFC 9980.

The web version uses [OpenPGP.js in Proton's edition](https://github.com/ProtonMail/openpgpjs), extended here with
ML-DSA-87+Ed448, SLH-DSA-SHAKE-256s and ML-KEM-1024+X448. Its source is in `web/vendor/openpgpjs` under the LGPL,
version 3 or later.
