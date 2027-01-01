# Changelog

## 1.0.0-beta.1

First version of this community fork of [flutter_secure_storage_darwin](https://pub.dev/packages/flutter_secure_storage_darwin), based on its version 0.4.3. The changes below are relative to that version. Its own history follows further down.

### ⚠ Behavior changes

* **darwin:** values written with `useSecureEnclave` are now stored in one keychain item instead of two. This version reads both formats, but older plugin versions cannot read values written by this version.
* **darwin:** a write fails instead of storing the value with less protection when `accessControlFlags` cannot be applied, are combined with `synchronizable: true`, or are used on macOS with `usesDataProtectionKeychain: false`. The last one also applies to `useSecureEnclave`.
* **darwin:** `AccessControlFlag.watch` is no longer silently ignored. It is applied on iOS 18 and macOS 10.15 or newer. On older versions it is an error, unless `or` joins it with another constraint, as in `[biometryAny, or, watch]`. Then only the other constraint applies.
* **darwin:** `groupId` is now used on macOS when the data protection keychain is on. Items that were written while it was ignored are in the app's default access group. They are still found with `groupId`, and move to that group when they are written. The app needs the group in its macOS `keychain-access-groups` entitlement, otherwise every call fails with `errSecMissingEntitlement`.
* **darwin:** reading a Secure Enclave value that cannot be decrypted returns an error instead of `null`. Values stored without the Secure Enclave can be read with `useSecureEnclave: true`, which used to return `null`.
* **darwin:** `readAll` returns an error when a part of the items cannot be read, for example because the device is locked, instead of leaving them out. Secure Enclave values that can never be decrypted again, such as after a restore on another device, are still left out. `read` returns an error for those. Without `useSecureEnclave`, `readAll` also still leaves out all values that were stored with that option, and values that are not UTF-8 text.
* **darwin:** overwriting an item that is protected by `accessControlFlags` or `useSecureEnclave` can now show the authentication prompt. The item is updated in place, while it used to be deleted and added again. If the prompt is cancelled, the write fails and the old value stays.
* **darwin:** authentication is no longer skipped when the device was unlocked in the last 30 seconds. With `useSecureEnclave`, the keychain queries of one call still share one authentication. With only `accessControlFlags` they don't, so one call can prompt more than once.
* **darwin:** `delete` and `deleteAll` with `useSecureEnclave: true` return an error when an iCloud copy remains, for example from before that option was used. They used to report success. The local data is deleted, but the iCloud copy is kept, because deleting it removes it from all devices. To delete it too, call them with `useSecureEnclave: false`.
* **darwin:** on macOS with `usesDataProtectionKeychain: false`, `deleteAll` returns an error when an item could not be deleted, for example because another app with the same `accountName` stored it. That keychain is shared by all apps of the user, so set your own `accountName`.


### Bug Fixes

* **darwin:** never delete the existing item when a write fails. An item stored as `unlocked` can still be overwritten with `first_unlock` while the device is locked
* **darwin:** apply newly requested or changed `accessControlFlags` to existing items when they are written
* **darwin:** `readAll` works on macOS with `usesDataProtectionKeychain: false`. It always failed, because that keychain cannot return the data of all items in one query
* **darwin:** keep the iCloud copy of an item when writing with `synchronizable: false`
* **darwin:** keep the Secure Enclave key of other access groups on `deleteAll`, and never create a new key while reading
* **darwin:** read a value with `useSecureEnclave: true` that an older version first stored with and then without that option
* **darwin:** `deleteAll` deletes all items on macOS with `usesDataProtectionKeychain: false`. That keychain deletes only one item per call by default, so the others stayed behind while `deleteAll` reported success
* **darwin:** `delete` and `deleteAll` return an error when a local or iCloud copy could not be deleted, instead of success when only one of them was
* **darwin:** apply `isInvisible` and `isNegative`, which were ignored
* **darwin:** find items after `label`, `description` or `comment` changes
* **darwin:** return an error for invalid options instead of crashing

# History of flutter_secure_storage_darwin

## [0.4.3](https://github.com/juliansteenbakker/flutter_secure_storage/compare/flutter_secure_storage_darwin-v0.4.2...flutter_secure_storage_darwin-v0.4.3) (2026-09-16)


### Bug Fixes

* **darwin:** find keychain items across accessibility levels ([#1269](https://github.com/juliansteenbakker/flutter_secure_storage/issues/1269)) ([9ae0e42](https://github.com/juliansteenbakker/flutter_secure_storage/commit/9ae0e422d6ad6376ddf7960186d42342b0370baf))

## [0.4.2](https://github.com/juliansteenbakker/flutter_secure_storage/compare/flutter_secure_storage_darwin-v0.4.1...flutter_secure_storage_darwin-v0.4.2) (2026-09-11)


### Bug Fixes

* **darwin:** skip synchronizable keychain queries when the data protection keychain is off ([0606cb4](https://github.com/juliansteenbakker/flutter_secure_storage/commit/0606cb4e6cfa04dca440b7d3208e2aec2278f1a3))

## 0.4.1
- Fixed items written by versions prior to 0.3.0 becoming unreadable (and subsequent writes failing with `errSecDuplicateItem`) when no `accessControlFlags` are set. The 0.3.0 fix for `kSecAttrSynchronizable` being dropped caused `read`, `readAll` and `containsKey` to stop querying the legacy `kSecAttrAccessControl` storage envelope that those items were written under; they now fall back to it automatically. ([#1158](https://github.com/juliansteenbakker/flutter_secure_storage/issues/1158))

## 0.4.0
- Raised minimum iOS deployment target from 12.0 to 13.0 to fix Swift compiler errors when building with Swift Package Manager. CryptoKit (used for Secure Enclave support) requires iOS 13.0+.

## 0.3.2
- Fixed `secStoreAvailabilitySink` not being called when protected data availability changes.
- Fixed `kSecUseDataProtectionKeychain` being added to Keychain queries unconditionally; it is now only set when `useDataProtectionKeychain` is explicitly enabled.

## 0.3.1
- Fixed iOS build by updating availability annotation for Secure Enclave methods from `iOS 11.3` to `iOS 13.0`.

## 0.3.0
- Added `useSecureEnclave` support for iOS and macOS to store encryption keys in the device's Secure Enclave for hardware-backed security.
- Use shared `LAContext` to reuse biometric authentication across Secure Enclave operations, avoiding double authentication prompts.
- Secure Enclave keys now use hardcoded `.privateKeyUsage` access control, preventing "ACL operation is not allowed" errors.

**Fixes:**
- Fixed `kSecAttrSynchronizable` being silently dropped when no access control flags are set.
- Fixed `readAll` to correctly return Secure Enclave items.
- Fixed macOS options keys alignment with iOS options.
- Added plain-text fallback when a Secure Enclave wrapped key is missing.

## 0.2.0
- Remove keys regardless of synchronizable state or accessibility constraints.

## 0.1.1
 - Fix warnings with Privacy Manifest

## 0.1.0
This package combines flutter_secure_storage_macos together with the ios part of flutter_secure_storage.

Other changes:
- Code has been rebuild from the ground up
- Lots of missing attributes have been added to the IOSOptions and MacOsOptions classes.
