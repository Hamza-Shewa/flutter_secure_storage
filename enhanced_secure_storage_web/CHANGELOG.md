# Changelog

## 1.0.0-beta.1

First version of this community fork of [flutter_secure_storage_web](https://pub.dev/packages/flutter_secure_storage_web), based on its version 2.1.1. The changes below are relative to that version. Its own history follows further down.

### ⚠ Behavior changes

* **web:** `read` throws a `PlatformException` with code `decryption_failed` if a value can't be decrypted. It used to throw an error of the browser, or return `null` for a value that wasn't valid Base64. The value is not deleted.
* **web:** `readAll` leaves out values that can't be decrypted and logs them, instead of failing on the first one. It throws the same exception as `read` if it can't decrypt any value.


### Bug Fixes

* **web:** use one encryption key when the first values are written at the same time, also from several tabs. The last key used to replace the others, and their values were lost.
* **web:** never store a value whose key was removed by a `deleteAll` during the write
* **web:** `deleteAll` for `publicKey: 'app'` no longer deletes a store named `app.sub`, and `readAll` no longer fails on it
* **web:** don't create an encryption key when only reading

# History of flutter_secure_storage_web

## 2.1.1
- Fix potential key skipping in `readAll` when storage is modified concurrently during async decryption by collecting keys synchronously before awaiting.

## 2.1.0
- Updated code style
- Add check for secure context, since operations are only allowed with secure context.

## 2.0.0
Stable release containing all changes from beta releases, which are:
- This plugin requires a minimum dart sdk of 3.3.0 or higher and a minimum flutter version of 3.19.0.
- Migrate away from `html` to `web`
- Remove `js` in favor of using js-interop
- Update web dependency support to support <2.0.0 instead of <1.0.0.

Other changes:
- Migrated from lint to very_good_analysis and clean-up code.

## 2.0.0-beta.2
Update web dependency support to support <2.0.0 instead of <1.0.0.

## 2.0.0-beta.1
- Migrate away from `html` to `web`
- Remove `js` in favor of using js-interop

## 1.2.1
Reverts onCupertinoProtectedDataAvailabilityChanged and isCupertinoProtectedDataAvailable.

## 1.2.0
Updated flutter_secure_storage_platform_interface to latest version.

## 1.2.0
Updated flutter_secure_storage_platform_interface to latest version.

## 1.1.2
- Update Dart SDK Constraint to support <4.0.0 instead of <3.0.0.

## 1.1.1
Updated flutter_secure_storage_platform_interface to latest version.

## 1.1.0
- Migrated from flutter_lints to lint and applied suggestions.
- Remove pubspec.lock according to https://dart.dev/guides/libraries/private-files#pubspeclock

## 1.0.2
- Fix issue with delete key

## 1.0.1
- Fix issue with containsKey

## 1.0.0
- Initial Release of Web Implementation
- Migrated to flutter_lints
