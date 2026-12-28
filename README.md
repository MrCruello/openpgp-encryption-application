# PGP App

Encrypts, signs and decrypts text and files with OpenPGP, on Windows and Android.
Both apps use the same code for keys and messages (`core`) and exchange keys and messages with each other.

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
- Windows keeps keys in `%APPDATA%\PgpApp`. Android keeps them in the app's private storage:
  **uninstalling the app deletes them.**
- A decrypted file is released only after its integrity check has passed.
- Names, emails, recipients' key IDs, and the approximate size of a message are not secret.
- The Android app has no internet permission, is left out of backups and blocks screenshots.
- Not supported: "cleartext signed" messages (`BEGIN PGP SIGNED MESSAGE`), key servers,
  revoking keys and expiry dates for new keys.
- The code has not had an independent security audit.

## Getting the installers

GitHub builds both on every push to `main`. Open **Actions**, choose the latest **Build**, and download
`windows-installer` (`.msi`) or `android-apk` (`.apk`) under **Artifacts**.

- **Windows** will show a SmartScreen warning, because the installer is not signed with a paid certificate.
- **Android** will ask you to allow installing apps from this source. Android 8 or newer is needed.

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

For each new version, raise `version` in `build.gradle` and `versionCode` in `android/build.gradle`.

## Building it yourself

You need JDK 21, plus the Android SDK (`ANDROID_HOME`) for the Android app and WiX 3 for the `.msi`.
On Windows, use `gradlew.bat` in place of `./gradlew`.

| Command | Result |
|---|---|
| `./gradlew test` | runs all tests (desktop tests need a screen; use `xvfb-run` on a server) |
| `./gradlew :desktop:run` | starts the desktop app |
| `./gradlew :desktop:packageApp -PpackageType=msi` | `desktop/build/package/*.msi` (on Windows only) |
| `./gradlew :android:assembleRelease` | `android/build/outputs/apk/release/*.apk` |

The tests include the sample messages, keys and signatures published in RFC 9980.
