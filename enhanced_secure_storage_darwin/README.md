# enhanced_secure_storage_darwin

This is the platform-specific implementation of `enhanced_secure_storage` for iOS macOS.

## Features

- Secure storage using the Keychain API.
- Fully integrated with iOS and macOS security features.

## Installation

Add the dependency in your `pubspec.yaml` and run `flutter pub get`.

## Configuration

You also need to add Keychain Sharing as capability to your iOS or macOS runner. To achieve this, please add the following in *both* your `(ios/macos)/Runner/DebugProfile.entitlements` *and* `(ios/macos)/Runner/Release.entitlements`.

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

### macOS: Keychain Sharing requires provisioning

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

That keychain is shared by all apps of the user. Set your own `accountName` in `MacOsOptions`: with the default one, `readAll` and `deleteAll` also find the items of other apps that use this plugin. `deleteAll` returns an error when it can't delete an item it finds.

### iOS: Face ID

If you use `accessControlFlags` or `useSecureEnclave`, add a reason for using Face ID to `ios/Runner/Info.plist`:

```xml
<key>NSFaceIDUsageDescription</key>
<string>Used to unlock your saved data.</string>
```

### macOS: `groupId`

flutter_secure_storage_darwin 0.4.3 and older ignored `groupId` on macOS and stored items in the app's default access group. This version uses it. The app must list the group in `keychain-access-groups` for macOS too, or every call fails with `errSecMissingEntitlement` (-34018).

Items from older versions are still found: when `groupId` is set, the default group is searched after the configured one, and `delete` and `deleteAll` cover both. The next write of a key moves it to the configured group. If a storage with `groupId` and one without it must hold different values on macOS, give them different `accountName`s.

## Access control and Secure Enclave

- A write either applies the requested `accessControlFlags` or fails and leaves the existing value as it was. It never stores a value with less protection than requested.
- `accessControlFlags` cannot be combined with `synchronizable: true`, or on macOS with `usesDataProtectionKeychain: false`. Writes with such options fail.
- `AccessControlFlag.watch` needs iOS 18 or macOS 10.15. On iOS the app must also be built with Xcode 16 or newer. Without them, `watch` is ignored when it is only an alternative, as in `[biometryAny, or, watch]`: the item then needs biometry, which is stricter. In every other combination the write fails. The next write after an update to iOS 18 adds the watch.
- When you add or change flags, existing items get them the next time they are written.
- `useSecureEnclave` always uses access control (`userPresence` by default) and ignores `synchronizable`. On macOS it also needs `usesDataProtectionKeychain: true`. Without a Secure Enclave, as on some simulators and older Macs, the value is stored in the Keychain with the same access control.
- With `useSecureEnclave`, values that were stored earlier with `synchronizable: true` are not found: `read` returns `null` for them, and a write leaves the iCloud copy as it was. `delete` and `deleteAll` delete the local data and then return an error if an iCloud copy remains. To delete that copy from all devices of the user, call them with `useSecureEnclave: false`. For `deleteAll`, that deletes every item with the same `accountName`.
- Secure Enclave keys never leave the device. A value that was restored on another device cannot be decrypted: `read` gives an error for it, and `containsKey` still returns `true`. Write or delete the key to solve it.
- `readAll` fails when something cannot be read right now, for example because the device is locked or the prompt was cancelled. It leaves out Secure Enclave values that are proven to be lost, because their key is gone or their data is damaged. Otherwise one of them would block all other values for ever. Without `useSecureEnclave`, it also leaves out all values that were stored with that option, and values that are not UTF-8 text.
- Overwriting an item that is protected by access control can show the biometric or passcode prompt, because the item is updated in place.
- A failed write never deletes the existing item.
- While the device is locked, an item stored as `unlocked` can be overwritten with `first_unlock` or `first_unlock_this_device`, unless the write uses access control. The Keychain can't update such an item in place, so it is deleted and added again after a check that adding works. The item is only lost if the app is killed between those two steps.
- A value stored with `biometryCurrentSet` is lost when the enrolled biometrics change. By Apple's published source, the item then reads as missing and the next write replaces it. This has not been tested on a device: if writing such a key keeps failing, call `delete` for it first.
- Calls run one at a time. While one call waits for a biometric or passcode prompt, later calls wait as well.

## Usage

Refer to the main [enhanced_secure_storage README](../README.md) for common usage instructions.

## License

This project is licensed under the BSD 3 License. See the [LICENSE](../LICENSE) file for details.
