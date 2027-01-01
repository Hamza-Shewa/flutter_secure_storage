import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// Names under which flutter_secure_storage 9, 10 and 11 stored data. When one
/// of them changes, apps no longer find the data of their users.
///
/// The names are in the native code of six packages, so this test looks for
/// them in the source files.
const _java =
    'enhanced_secure_storage/android/src/main/java/'
    'io/github/hamzashewa/enhancedsecurestorage';
const _swift =
    'enhanced_secure_storage_darwin/darwin/enhanced_secure_storage_darwin/'
    'Sources/enhanced_secure_storage_darwin';
const _web = 'enhanced_secure_storage_web/lib/enhanced_secure_storage_web.dart';
const _windows =
    'enhanced_secure_storage_windows/lib/src/'
    'enhanced_secure_storage_windows_ffi.dart';
const _linux =
    'enhanced_secure_storage_linux/linux/'
    'enhanced_secure_storage_linux_plugin.cc';

const _windowsPlugin =
    'enhanced_secure_storage_windows/windows/'
    'enhanced_secure_storage_windows_plugin.cpp';
const _dartChannel =
    'enhanced_secure_storage_platform_interface/lib/src/'
    'method_channel_enhanced_secure_storage.dart';

const _storedNames = <String, List<String>>{
  '$_java/FlutterSecureStorageConfig.java': [
    'DEFAULT_PREF_NAME = "FlutterSecureStorage";',
    '"VGhpcyBpcyB0aGUgcHJlZml4IGZvciBhIHNlY3VyZSBzdG9yYWdlCg"',
    '? "FlutterSecureKeyStorage:" + storageNamespace',
    ': "FlutterSecureKeyStorage";',
  ],
  '$_java/NamespacedConfigSource.java': [
    '"FlutterSecureStorageConfiguration"',
    '"FlutterSecureStorageConfiguration:"',
  ],
  '$_java/MigrationBackup.java': ['"FlutterSecureStorageBackupStatus"'],
  '$_java/StoreMigration.java': ['"FlutterSecureStorageMigratedTo"'],
  '$_java/UpgradeInspector.java': ['"FlutterSecureStorageLegacyDataDiscarded"'],
  '$_java/ciphers/StorageCipherFactory.java': ['"FlutterSecureSAlgorithm"'],
  '$_java/ciphers/KeyCipherImplementationAES23.java': [
    '".FlutterSecureStoragePluginKey"',
  ],
  '$_java/ciphers/KeyCipherImplementationRSA18.java': [
    '".FlutterSecureStoragePluginKey"',
  ],
  '$_java/ciphers/KeyCipherImplementationRSAOAEP.java': [
    '".FlutterSecureStoragePluginKeyOAEP"',
  ],
  'enhanced_secure_storage/lib/options/apple_options.dart': [
    "defaultAccountName = 'flutter_secure_storage_service';",
  ],
  '$_swift/FlutterSecureStorage.swift': [
    '"fss.enclave." + (service ?? "flutter_secure_storage_service")',
    '"fss.wrapped."',
  ],
  _windows: ["encryptedJsonFileName = 'flutter_secure_storage.dat';"],
  'enhanced_secure_storage_windows/windows/CMakeLists.txt': [
    r'"${BINARY_NAME}_VGhpcyBpcyB0aGUgcHJlZml4IGZv_"',
  ],
  _linux: [
    '"%s/FlutterSecureStorage", APPLICATION_ID',
    '"%s.secureStorage", APPLICATION_ID',
  ],
  'enhanced_secure_storage/lib/options/web_options.dart': [
    "dbName = 'FlutterEncryptedStorage'",
    "publicKey = 'FlutterSecureStorage'",
  ],
  // Tabs that still run an older version of the app use the same lock.
  _web: [r"'flutter_secure_storage.$name'"],
};

String _source(String path) => File('../$path').readAsStringSync();

void main() {
  for (final MapEntry(key: path, value: names) in _storedNames.entries) {
    test('${path.split('/').last} keeps the names of stored data', () {
      final source = _source(path);
      for (final name in names) {
        expect(source, contains(name));
      }
    });
  }

  test('Dart and all native plugins use the same channel', () {
    const channel = 'io.github.hamzashewa/enhanced_secure_storage';
    for (final path in [
      _dartChannel,
      '$_java/EnhancedSecureStoragePlugin.java',
      '$_swift/EnhancedSecureStorageDarwinPlugin.swift',
      _windowsPlugin,
      _linux,
    ]) {
      expect(
        _source(path),
        matches(RegExp('["\']${RegExp.escape(channel)}["\']')),
        reason: path,
      );
    }
  });
}
