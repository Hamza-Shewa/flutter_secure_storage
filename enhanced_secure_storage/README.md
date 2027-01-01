# enhanced_secure_storage

[![Pub Version](https://img.shields.io/pub/v/enhanced_secure_storage.svg?include_prereleases)](https://pub.dev/packages/enhanced_secure_storage)
[![Build Status](https://github.com/Hamza-Shewa/flutter_secure_storage/actions/workflows/ci.yml/badge.svg)](https://github.com/Hamza-Shewa/flutter_secure_storage/actions/workflows/ci.yml)
[![Code Quality: Very Good Analysis](https://img.shields.io/badge/style-very_good_analysis-B22C89.svg)](https://pub.dev/packages/very_good_analysis)

A Flutter plugin to securely store sensitive data in a key-value pair format using platform-specific secure storage solutions. It supports Android, iOS, macOS, Windows, Linux, and Web.

**This is a community fork of [flutter_secure_storage](https://pub.dev/packages/flutter_secure_storage), based on its version 11.2.0.** It is not an official update of that package, and its authors are not involved in it. They wrote most of the code: thank you!

What the fork adds:

- **Reads the data of versions 9, 10 and 11**, and migrates it where needed. On Android, flutter_secure_storage 11 can't read data that version 9 wrote, unless the app ran version 10 in between.
- **Switching takes two changes** in most apps: the dependency and the import. See [Coming from flutter_secure_storage](#coming-from-flutter_secure_storage).
- **Fewer ways to lose data**: a cancelled prompt, a locked device or an interrupted migration returns an error and keeps the data.

The [changelog](https://pub.dev/packages/enhanced_secure_storage/changelog) lists all differences.

## Coming from flutter_secure_storage

1. Replace the dependency in `pubspec.yaml`. Also remove any `flutter_secure_storage_*` packages that you added yourself.

   ```yaml
   dependencies:
     enhanced_secure_storage: ^1.0.0-beta.1 # was: flutter_secure_storage
   ```

2. Replace the import:

   ```dart
   import 'package:enhanced_secure_storage/enhanced_secure_storage.dart';
   ```

The rest of your code stays the same: the class is still called `FlutterSecureStorage`, and the options of versions 9, 10 and 11 are accepted. Some are deprecated, and the analyzer tells you what to use instead. One combination is refused, because it never protected anything: use `AndroidOptions.biometric(enforceBiometrics: true)` instead of `AndroidOptions(enforceBiometrics: true)`. Keep the options that decide where data is stored, such as `sharedPreferencesName`, `preferencesKeyPrefix`, `accountName` and `groupId`, as they are.

The data that your app stored is found under the same names as before:

| Platform   | Data of versions 9, 10 and 11 |
|------------|-------------------------------|
| Android    | Read. Data in an older format, including `encryptedSharedPreferences` of version 9, is migrated on first use. See [Upgrading from version 9](#upgrading-from-version-9). |
| iOS, macOS | Read from the same keychain items. |
| Windows    | Read from the same file. |
| Linux      | Read from the same keyring. Entries that an older version stored under a wrong schema name are copied on the first read. |
| Web        | Read from the same browser storage. |

Check these points before you release:

- **`resetOnError` is `true` by default**, as in versions 10 and 11. It was `false` in version 9. Android data that can never be decrypted again is then deleted instead of returning an error every time. See [When data is deleted](#when-data-is-deleted-resetonerror).
- **Minimum versions**: Android 7.0 (API 24) and iOS 13.
- **More errors, less silence**: data that can't be read returns an error where older versions returned `null`. Catch `PlatformException` around your calls.
- **There is no way back to version 9.** It can't read data that was migrated. Test an update on a device with real data first, and read [Going back to an older version](#going-back-to-an-older-version).
- **One extra prompt on Android.** If your app already stores data with biometrics, the first call after the update can ask the user twice: once for the old key, and once for the new key that replaces it. Later calls ask as before. If the user cancels the second prompt, the data stays readable, and the key is replaced another time.
- **Don't use both packages for the same data.** If another package in your app depends on `flutter_secure_storage`, it keeps using the original, and both open the same store by default. Opening that store on Android with this package migrates everything in it, and version 9 of the original can then no longer read its own values. `deleteAll` of one also deletes the values of the other. So give this package its own store from the first call on: `storageNamespace` on Android, `accountName` on iOS and macOS, `publicKey` on the web. Windows and Linux have no such option. A new store is empty. To keep your values, read them once with the original package and write them with this one.
- **macOS with `groupId`**: older versions ignored this option on macOS. It is used now, so the group must be in the `keychain-access-groups` entitlement of the macOS app, otherwise every call fails. See the [README of enhanced_secure_storage_darwin](https://pub.dev/packages/enhanced_secure_storage_darwin).
- **Native code**: if your own Kotlin or Java code uses the classes of the plugin, their package is now `io.github.hamzashewa.enhancedsecurestorage`.
- **Tests that mock the method channel** need its new name, `io.github.hamzashewa/enhanced_secure_storage`. `FlutterSecureStorage.setMockInitialValues` works as before.

## Features

- **Secure Data Storage**: Uses Keychain for iOS/macOS, custom secure ciphers with optional biometric authentication for Android, and platform-specific secure mechanisms for Windows, Linux, and Web.
- **Encryption**: Encrypts data before storing it using platform-specific encryption (RSA OAEP + AES-GCM on Android by default).
- **Cross-Platform**: Works seamlessly across Android, iOS, macOS, Windows, Linux, and Web.
- **Biometric Authentication**: Optional biometric authentication support on Android (API 28+) and iOS/macOS.
- **Customizable Options**: Configure encryption algorithms, accessibility attributes, biometric requirements, and more.

## Important notice for Android
- Data is encrypted with AES-GCM. By default its key is protected by RSA OAEP, and with `AndroidOptions.biometric()` by a key that can require authentication.
- The minimum Android version is 7.0 (API 24).
- Data of flutter_secure_storage 9 is migrated automatically, also without installing version 10 first. See [Upgrading from version 9](#upgrading-from-version-9).
- Going back to an older version can delete data. See [Going back to an older version](#going-back-to-an-older-version).

## Important notice for Web
enhanced_secure_storage only works on HTTPS or localhost environments. [Please see this issue for more information.](https://github.com/juliansteenbakker/flutter_secure_storage/issues/320#issuecomment-976308930)

## Installation

If not present already, please call WidgetsFlutterBinding.ensureInitialized() in your main before you do anything with the MethodChannel. [Please see this issue  for more info.](https://github.com/juliansteenbakker/flutter_secure_storage/issues/336)

Add the dependency in your `pubspec.yaml` file:

```
dependencies:
  enhanced_secure_storage: ^1.0.0-beta.1
```

Then run:

`flutter pub get`

### Using this package from git

The platform code for iOS, macOS, Linux, Windows and Web is in separate packages. A git dependency on `enhanced_secure_storage` alone still gets those from pub.dev, without the changes in the repository. Override them with the same `ref`:

```yaml
dependencies:
  enhanced_secure_storage:
    git: {url: "https://github.com/Hamza-Shewa/flutter_secure_storage.git", ref: "<commit>", path: enhanced_secure_storage}

dependency_overrides:
  enhanced_secure_storage_darwin:
    git: {url: "https://github.com/Hamza-Shewa/flutter_secure_storage.git", ref: "<commit>", path: enhanced_secure_storage_darwin}
  enhanced_secure_storage_linux:
    git: {url: "https://github.com/Hamza-Shewa/flutter_secure_storage.git", ref: "<commit>", path: enhanced_secure_storage_linux}
  enhanced_secure_storage_platform_interface:
    git: {url: "https://github.com/Hamza-Shewa/flutter_secure_storage.git", ref: "<commit>", path: enhanced_secure_storage_platform_interface}
  enhanced_secure_storage_web:
    git: {url: "https://github.com/Hamza-Shewa/flutter_secure_storage.git", ref: "<commit>", path: enhanced_secure_storage_web}
  enhanced_secure_storage_windows:
    git: {url: "https://github.com/Hamza-Shewa/flutter_secure_storage.git", ref: "<commit>", path: enhanced_secure_storage_windows}
```

`dependency_overrides` only work in the `pubspec.yaml` of the app itself. Check `pubspec.lock` afterwards: all six packages must have `source: git` and the same `resolved-ref`.

## Usage

### Import the Package


`import 'package:enhanced_secure_storage/enhanced_secure_storage.dart';`

### Create an Instance

```dart
// Default secure storage - Uses RSA OAEP + AES-GCM (recommended)
final storage = FlutterSecureStorage();

// Or with explicit Android options
final storage = FlutterSecureStorage(
  aOptions: AndroidOptions(),
);

// Biometric storage with graceful degradation
final storage = FlutterSecureStorage(
  aOptions: AndroidOptions.biometric(
    enforceBiometrics: false, // Works without biometrics
    biometricPromptTitle: 'Authenticate to access data',
  ),
);

// Strict biometric enforcement (requires device security)
final storage = FlutterSecureStorage(
  aOptions: AndroidOptions.biometric(
    enforceBiometrics: true, // Requires biometric/PIN/pattern
    biometricPromptTitle: 'Authentication Required',
  ),
);
```

### Write Data

`await storage.write(key: 'username', value: 'flutter_user');`

### Read Data

`String? username = await storage.read(key: 'username');`

### Delete Data

`await storage.delete(key: 'username');`

### Delete All Data

`await storage.deleteAll();`

### Check for Key Existence

`bool containsKey = await storage.containsKey(key: 'username');`

## Configuration

Each platform provides its own set of configuration options to tailor secure storage behavior. For example, on iOS, the `IOSOptions` class includes an `accessibility` option that determines when the app can access secure values stored in the Keychain.

The `accessibility` option allows you to specify conditions under which secure values are accessible. For instance:

- `first_unlock`: Enables access to secure values after the device is unlocked for the first time after a reboot.
- `first_unlock_this_device`: Allows access to secure values only after the device is unlocked for the first time since installation on this device.
- `unlocked` (default): Values are accessible only when the device is unlocked.

Here’s an example of configuring the accessibility option on iOS:

```dart
final options = IOSOptions(accessibility: KeychainAccessibility.first_unlock);
await storage.write(key: key, value: value, iOptions: options);
```

By setting `accessibility`, you can control when secure values are accessible, enhancing security and usability for your app on iOS. Similar platform-specific options are available for other platforms as well.

### Android

#### Disabling Auto Backup

_Note_ By default Android backups data on Google Drive. It can cause exception `java.security.InvalidKeyException: Failed to unwrap key`.
You need to:

- [Disable autobackup](https://developer.android.com/guide/topics/data/autobackup#EnablingAutoBackup), [details](https://github.com/juliansteenbakker/flutter_secure_storage/issues/13#issuecomment-421083742)
- [Exclude sharedprefs](https://developer.android.com/guide/topics/data/autobackup#IncludingFiles) used by `FlutterSecureStorage`, [details](https://github.com/juliansteenbakker/flutter_secure_storage/issues/43#issuecomment-471642126)

Add the following to your `android/app/src/main/AndroidManifest.xml`:

```xml
<application
  android:allowBackup="false"
  ...>
</application>
```

#### Encryption options

Choose the configuration that fits your security requirements:

| Constructor                                                                                              | Key Cipher                            | Storage Cipher    | Biometric Support | Description                                                                                                                                          |
|----------------------------------------------------------------------------------------------------------|---------------------------------------|-------------------|-------------------|------------------------------------------------------------------------------------------------------------------------------------------------------|
| `AndroidOptions()`                                                                                       | RSA/ECB/OAEPWithSHA-256AndMGF1Padding | AES/GCM/NoPadding | No                | **Default.** Standard secure storage with RSA OAEP key wrapping. Strong authenticated encryption without biometrics. Recommended for most use cases. |
| `AndroidOptions.biometric(enforceBiometrics: false)`                                                     | AES/GCM/NoPadding                     | AES/GCM/NoPadding | Optional          | KeyStore-based with optional biometric authentication. Stores data without it if the device can't do it.                                             |
| `AndroidOptions.biometric(enforceBiometrics: true)`                                                      | AES/GCM/NoPadding                     | AES/GCM/NoPadding | Required          | KeyStore-based requiring biometric/PIN authentication. Throws error if device security not available. Requires API 28+.    |
| `AndroidOptions.biometric(enforceBiometrics: true, biometricType: AndroidBiometricType.strongBiometricOnly)` | AES/GCM/NoPadding                 | AES/GCM/NoPadding | Required (strong) | Same as above but restricts authentication to Class 3 (strong) biometrics only. Device credentials (PIN/pattern/password) are rejected.              |

#### Custom Cipher Combinations (Advanced)

For advanced users, all combinations below are supported using the `AndroidOptions()` constructor with custom parameters:

| Key Cipher Algorithm                    | Storage Cipher Algorithm | Implementation  | Biometric Support                  |
|-----------------------------------------|--------------------------|-----------------|------------------------------------|
| `RSA_ECB_OAEPwithSHA_256andMGF1Padding` | `AES_GCM_NoPadding`      | RSA-wrapped AES | No                                 |
| `AES_GCM_NoPadding`                     | `AES_GCM_NoPadding`      | KeyStore AES    | Optional (via `enforceBiometrics`) |

**Notes:**
- **RSA key ciphers** wrap the AES encryption key with RSA. No biometric support.
- **AES key cipher** stores the key directly in Android KeyStore. Supports optional biometric authentication.
- **`enforceBiometrics` parameter** (default: `false`):
    - `false`: Stores the data without biometric protection if the device can't do the authentication that is asked for
    - `true`: Returns an error in that case, and stores nothing
    - Only works with `AndroidOptions.biometric()` or `KeyCipherAlgorithm.AES_GCM_NoPadding`. `AndroidOptions(enforceBiometrics: true)` uses the RSA key cipher, which **never asks for authentication**. As a `const` this does not compile, otherwise it fails an assertion in debug builds.

#### Changing the encryption or biometric options

When the key algorithm changes, for example from `AndroidOptions()` to `AndroidOptions.biometric()`, existing data is migrated on the next `read`, `readAll` or `write` (`migrateOnAlgorithmChange`, on by default). All entries are re-encrypted and saved in one step after both keys are unlocked. If the user cancels a prompt or the app is stopped halfway, the data stays readable with the old key and the migration runs again on the next call.

A change of `enforceBiometrics` or `biometricType` is also applied on the next call. An existing key then gets the new protection, which can take two prompts: one for the old key and one for the new key.

Use one set of options per store. Instances with different options on the same store migrate it back and forth. Give each its own `storageNamespace` instead, which separates the data, the keys and the settings.

> **Warning:** A new `storageNamespace` is a new, empty store. Values that are already saved stay in the old store and are not found any more, so move them before the first use:

```dart
const shared = FlutterSecureStorage();
const pinStorage = FlutterSecureStorage(
  aOptions: AndroidOptions.biometric(storageNamespace: 'pin'),
);

/// Call this on startup, before using [pinStorage].
Future<void> movePin() async {
  // On other platforms both are the same store, and this would delete the value.
  if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) return;

  final pin = await shared.read(key: 'pin');
  if (pin == null) return; // Moved already, or never saved.
  await pinStorage.write(key: 'pin', value: pin);
  await shared.delete(key: 'pin');
}
```

The deprecated `sharedPreferencesName` option is the exception: the same name as `storageNamespace` opens the same data.

`migrateWithBackup` is still accepted but no longer needed, because every migration now works as described above. Backups that an older version left behind are still restored.

#### When data is deleted (`resetOnError`)

With `resetOnError: true` (the default) the plugin deletes data that can never be decrypted again:

- the whole store, when its key is lost, for example after a backup was restored on another phone;
- a single entry, when only that entry is damaged.

The call then continues with what is left, so reading a deleted value returns `null` and no error. Call `checkUpgradeStatus()` to find out whether data was discarded.

Temporary problems, such as a cancelled prompt, a lockout or a locked phone, always return an error and never delete anything. The same goes for errors that don't prove the key is lost, also with the default options. If such an error doesn't go away, call `deleteAll()` to start over.

If the new key can't be used after the store was deleted, you get a `PlatformException` whose message starts with `STORAGE_RESET_FAILED`. The data is gone by then.

With `resetOnError: false` nothing is deleted and you get the error. Call `deleteAll()` to start over.

### Android biometrics

#### Biometric Authentication

This plugin supports biometric authentication (fingerprint, face recognition, etc.) on Android 9 (API 28) and higher.

##### Required Permissions

To use biometric authentication, add the following permission to your `android/app/src/main/AndroidManifest.xml`:

```xml
<uses-permission android:name="android.permission.USE_BIOMETRIC"/>
```

##### Using Biometric Authentication

You can enable biometric authentication using the `AndroidOptions.biometric()` constructor:

```dart
// Optional biometric authentication (graceful degradation)
final storage = FlutterSecureStorage(
  aOptions: AndroidOptions.biometric(
    enforceBiometrics: false, // Default - works without biometrics
    biometricPromptTitle: 'Unlock to access your data',
    biometricPromptSubtitle: 'Use fingerprint or face unlock',
  ),
);

// Strict biometric enforcement (requires device security)
final storage = FlutterSecureStorage(
  aOptions: AndroidOptions.biometric(
    enforceBiometrics: true, // Requires biometric/PIN/pattern
    biometricPromptTitle: 'Biometric authentication required',
  ),
);

// Strong biometric only — device credentials (PIN/pattern/password) rejected
final storage = FlutterSecureStorage(
  aOptions: AndroidOptions.biometric(
    enforceBiometrics: true,
    biometricType: AndroidBiometricType.strongBiometricOnly,
    biometricPromptTitle: 'Fingerprint required',
  ),
);
```

**Note:** With `enforceBiometrics: true`, reads and writes return an error if the device can't do the authentication you ask for. On Android 11+ a PIN, pattern or password is enough, unless you use `strongBiometricOnly`. On Android 9 and 10 a fingerprint or face must be enrolled.

With `enforceBiometrics: false`, a store that was created without biometrics gets the protection once the user sets them up. A store that is already protected is never opened without authentication.

`delete`, `deleteAll` and `containsKey` don't decrypt anything and never show a prompt, so logging out always works. (`containsKey` can show one the first time after an upgrade from version 9 with `encryptedSharedPreferences`.)

**When the user adds a fingerprint or face**, Android permanently invalidates keys that only accept biometrics. That is the case with `strongBiometricOnly`, and on Android 9 and 10. The stored data is then lost: with `resetOnError: true` the store starts over empty, otherwise you get an error. Removing the screen lock has this effect on every biometric key. Don't keep the only copy of important data in such a store.

**`biometricType`** controls which authentication methods satisfy the biometric prompt (only applies when using `AES_GCM_NoPadding` key cipher):

| Value                                       | Accepted methods                                        |
|---------------------------------------------|---------------------------------------------------------|
| `AndroidBiometricType.biometricOrDeviceCredential` | Class 3 biometrics **or** PIN / pattern / password (default) |
| `AndroidBiometricType.strongBiometricOnly`  | Class 3 (strong) biometrics only — credentials rejected |

> **Note:** On Android 10 (API 29) and lower only Class 3 (strong) biometrics are accepted, regardless of `biometricType`.

##### Requirements

- **Encryption**: Android 7.0 (API 24)
- **Biometric authentication**: Android 9 (API 28)
- **PIN, pattern or password in the prompt**: Android 11 (API 30)
- **Permissions**: `USE_BIOMETRIC` permission in AndroidManifest.xml

#### Upgrading from version 9

This is about version 9 of flutter_secure_storage. You can go straight from it to this package. Existing data is migrated on the first `read`, `readAll`, `write` or `containsKey`:

- Data that was saved with the default options of version 9 (RSA PKCS1 and AES-CBC) is encrypted again with the current ciphers. This needs `migrateOnAlgorithmChange: true`, the default. With `false` the old data is not migrated, and is **deleted** if `resetOnError` is `true`. Only with one of the old ciphers in the options it is migrated anyway.
- Data that was saved with `encryptedSharedPreferences: true` is copied while the current store is still empty. Use `legacyEncryptedPrefsRecovery` to change that.

The options of version 9 are still accepted, but deprecated. `encryptedSharedPreferences`, `RSA_ECB_PKCS1Padding` and `AES_CBC_PKCS7Padding` no longer have an effect, because old data is recognised without them, and you can remove them. `sharedPreferencesName` still opens the same file. Replace it by `storageNamespace` with the same name.

#### Going back to an older version

This is about going back to flutter_secure_storage on Android. On iOS and macOS, older versions can't read values that this package wrote with `useSecureEnclave`.

Version 9 can't read data that this package wrote or migrated.

Versions 10 and 11 can't read a biometric key that this package replaced. With `resetOnError: true` they then **delete that store**. This package replaces a biometric key when its protection changes, and once for keys that were made by flutter_secure_storage 11.2.0 or older. Test a rollback before you need one, and don't keep the only copy of important data in a biometric store.

### macOS & iOS

#### Biometrics

Protect an item with `accessControlFlags`:

```dart
const storage = FlutterSecureStorage(
  iOptions: IOSOptions(
    accessibility: KeychainAccessibility.passcode,
    accessControlFlags: [AccessControlFlag.biometryCurrentSet],
  ),
);
```

Add `NSFaceIDUsageDescription` to `ios/Runner/Info.plist`. Without it, Face ID can't be used:

```xml
<key>NSFaceIDUsageDescription</key>
<string>Unlock your stored data</string>
```

With `biometryCurrentSet`, an item can no longer be read after the user adds or removes a finger or face. The [README of enhanced_secure_storage_darwin](https://github.com/Hamza-Shewa/flutter_secure_storage/tree/develop/enhanced_secure_storage_darwin) describes all flags, the Secure Enclave, and which options can't be combined.

#### Keychain Sharing

You also need to add Keychain Sharing as capability to your macOS runner. To achieve this, please add the following in *both* your `macos/Runner/DebugProfile.entitlements` *and* `macos/Runner/Release.entitlements` for macOS or for iOS `ios/Runner/DebugProfile.entitlements` *and* `ios/Runner/Release.entitlements`.

```
<key>keychain-access-groups</key>
<array/>
```

If you have set your application up to use App Groups then you will need to add the name of the App Group to the `keychain-access-groups` argument above. Failure to do so will result in values appearing to be written successfully but never actually being written at all. For example if your app has an App Group named "aoeu" then your value for above would instead read:

```
<key>keychain-access-groups</key>
<array>
	<string>$(AppIdentifierPrefix)aoeu</string>
</array>
```

If you are configuring this value through XCode then the string you set in the Keychain Sharing section would simply read "aoeu" with XCode appending the `$(AppIdentifierPrefix)` when it saves the configuration.

#### macOS: Keychain Sharing requires provisioning

Adding `keychain-access-groups` enables Keychain Sharing, which requires a provisioning profile. On a free (non-Program) Apple Developer account, Xcode responds by embedding a machine-specific development provisioning profile, so the built app will only launch on the Mac that built it, and can't be distributed to other Macs (for example as a signed `.app`/`.dmg` outside the App Store).

If your app doesn't actually need Keychain Sharing (no App Group, no sharing items with another app of yours), you can avoid the entitlement entirely by disabling the data protection keychain on macOS instead:

```dart
final storage = Platform.isMacOS
    ? const FlutterSecureStorage(
        mOptions: MacOsOptions(usesDataProtectionKeychain: false),
      )
    : const FlutterSecureStorage();
```

This falls back to the legacy (non-data-protection) Keychain, which doesn't require `keychain-access-groups` or a provisioning profile.

#### Troubleshooting: Key lookup returns null after hot restart on iOS

If your app returns `null` when reading keys after a hot restart on a physical iOS device, this is typically caused by missing or incorrectly configured Keychain Sharing entitlements across all build modes.

**Step 1 — Add Keychain Sharing capability in Xcode**

Open your project in Xcode. Click on **Runner** in the left bar, then click **Runner** under Targets. Go to **Signing and Capabilities**, click **+ Capability**, search for **Keychain Sharing** and add it. Click on each sub-tab (**Debug**, **Profile**, **Release**) and make sure the capability is present. If it is not, press **+** in **Keychain Groups** and a prompt will appear to create the entitlements file.

This generates the following entitlement files:
- `Runner/Runner.entitlements`
- `Runner/RunnerDebug.entitlements`
- `Runner/RunnerProfile.entitlements`

**Step 2 — Set Code Signing Entitlements paths in Build Settings**

In Xcode, click **Runner** in the left bar, then click **Runner** under **Project** (not Targets). Go to **Build Settings** and search for **Code Signing Entitlements**. Manually enter the relative path for all three build modes:

- Debug: `Runner/RunnerDebug.entitlements`
- Profile: `Runner/RunnerProfile.entitlements`
- Release: `Runner/Runner.entitlements`

**Step 3 — Clean and rebuild**

```bash
flutter clean
rm -Rf ios/Pods
flutter pub get
cd ios && pod install && cd ..
flutter run
```

After completing these steps, key lookups should work correctly after hot restart on physical iOS devices.

### Web

#### Configure Web Version

This plugin uses an experimental implementation using WebCrypto. Use at your own risk at this time. Feedback welcome to improve it. The intent is that the browser is creating the private key, and as a result, the encrypted strings in local_storage are not portable to other browsers or other machines and will only work on the same domain.

**It is VERY important that you have HTTP Strict Forward Secrecy enabled and the proper headers applied to your responses or you could be subject to a javascript hijack.**

Please see:

- https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security
- https://www.netsparker.com/blog/web-security/http-security-headers/

Good to know:

- `WebOptions.publicKey` is the name of the store. `WebOptions.dbName` is not used: stores that differ only in `dbName` share their data.
- `read` throws a `PlatformException` with code `decryption_failed` if a value can't be decrypted, for example after the key in the browser storage was changed. `readAll` leaves such values out and logs them, and only throws if it can't decrypt any value. Neither deletes them.

#### application-specific key option

On the web, all keys are stored in LocalStorage. enhanced_secure_storage has an option for the web to wrap this stored key with an application-specific key to make it more difficult to analyze. Both values are Base64: an AES key of 16, 24 or 32 bytes, and an IV of 12 bytes.

```dart
final _storage = const FlutterSecureStorage(
  webOptions: WebOptions(
    wrapKey: '${your_application_specific_key}',
    wrapKeyIv: '${your_application_specific_iv}',
  ),
);
```

### Windows

You need the C++ ATL libraries installed along with the rest of Visual Studio Build Tools. Download them from [here](https://visualstudio.microsoft.com/downloads/?q=build+tools) and make sure the C++ ATL under optional is installed as well.

### Linux

#### Requirements

These requirements are typically already satisfied by default on most Linux desktop environments.

- A Linux desktop operating system with D-Bus support.
- A running Secret Service implementation (e.g., [GNOME Keyring](https://wiki.gnome.org/Projects/GnomeKeyring), [KDE Wallet](https://wiki.archlinux.org/title/KDE_Wallet) or another implementation of the `org.freedesktop.secrets` D-Bus service).
- [GNOME libsecret](https://github.com/GNOME/libsecret) library.

#### GNOME libsecret installation

The installation steps for the development package (to build the app) and the runtime package (to run the app)
depend on how the app is packaged.

<details>
	<summary>Apt / Dnf / Pacman</summary>

For Ubuntu / Debian-based distros (e.g., Linux Mint, PopOS):

```shell
sudo apt install libsecret-1-0 libsecret-1-dev
```

For Fedora / RHEL / CentOS distros:

```shell
sudo dnf install libsecret libsecret-devel
```

For Arch-based distros (a single package containing both development and runtime modules):

```shell
sudo pacman -S libsecret
```

	
</details>

<details>
	<summary>Flatpak / Flathub</summary>

[Libsecret supports](https://github.com/GNOME/libsecret#libsecret) both `org.freedesktop.Secret` and `org.freedesktop.portal.Secret` 
and is compatible with Flatpak or sandboxed apps.

Freedesktop runtime version 25.08 (also GNOME runtime 49, KDE runtime 6.10 and 5.15-25.08) provides libsecret; therefore, it no longer needs to be compiled ([flathub/shared-modules/#424](https://github.com/flathub/shared-modules/issues/424)) in your app manifest:

```yaml
runtime: org.freedesktop.Platform
runtime-version: '25.08' # Should be at least 25.08 (or newer)
```

> However, if you are still using an older runtime, you may use [Flathub Shared Modules](https://docs.flathub.org/docs/for-app-authors/shared-modules)
and add `shared-modules/libsecret/libsecret.json` (**no longer recommended** and will be removed).
	
</details>

<details>
	<summary>Snapcraft</summary>

If you are using snapcraft to build the project, use the following:

```yaml
parts:
  your-app:
    plugin: flutter
    flutter-target: lib/main.dart
    build-packages:
      - libsecret-1-dev
    stage-packages:
      - libsecret-1-0
```

</details>

#### GNOME libsecret implementation details

libsecret provides a convenient wrapper around two different storage mechanisms: If available, secrets are
stored in the Freedesktop [Secret Service](https://specifications.freedesktop.org/secret-service/latest/) (D-Bus `org.freedesktop.secrets`). Otherwise, secrets are stored in a
file that is encrypted using a master secret that was provided by the [Secret
Portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Secret.html) (suitable for sandboxed environments, such as Flatpak/Snap).

For more details, including known issues and CI setup, see the [`enhanced_secure_storage_linux` README](https://pub.dev/packages/enhanced_secure_storage_linux).

## Integration Tests

To run the integration tests, navigate to the `example` directory and execute the following command:

`flutter drive --target=test_driver/app.dart`

This will launch the integration tests specified in the `test_driver` directory.

## Contributing

We welcome contributions to this project! To set up your workspace after cloning the repository, follow these steps:

1. Fetch the Flutter dependencies:
   `flutter pub get`

2. Activate `melos`:
   `dart pub global activate melos`

3. (Optional) Add pub executables to your path:
   `export PATH="$PATH":"$HOME/.pub-cache/bin"`

4. Bootstrap the workspace with `melos`:
   `melos bootstrap`

This will prepare the project for development by linking and configuring all required dependencies.

## API Reference

For a complete list of available methods and configuration options, refer to the [API documentation](https://pub.dev/documentation/enhanced_secure_storage/latest/).

## License

This project is licensed under the BSD 3 License, like flutter_secure_storage, which it is based on. See the [LICENSE](LICENSE) file for details and for the copyright of the original authors.
