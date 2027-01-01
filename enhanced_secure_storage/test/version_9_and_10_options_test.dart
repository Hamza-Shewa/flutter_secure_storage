// These options are deprecated, and have to keep working.
// ignore_for_file: deprecated_member_use_from_same_package

import 'package:enhanced_secure_storage/enhanced_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';

/// Apps that come from flutter_secure_storage 9 or 10 change the dependency and
/// the import. Everything those versions accepted must still compile, and must
/// open the same store.
void main() {
  final defaults = AndroidOptions.defaultOptions.toMap();

  group('AndroidOptions', () {
    test('encryptedSharedPreferences changes nothing', () {
      for (final value in [true, false]) {
        expect(
          AndroidOptions(encryptedSharedPreferences: value).toMap(),
          defaults,
        );
        expect(
          AndroidOptions.biometric(encryptedSharedPreferences: value).toMap(),
          const AndroidOptions.biometric().toMap(),
        );
        expect(
          AndroidOptions.defaultOptions
              .copyWith(encryptedSharedPreferences: value)
              .toMap(),
          defaults,
        );
      }
    });

    test('sharedPreferencesName is passed on under its own name', () {
      const options = AndroidOptions(sharedPreferencesName: 'App');

      expect(options.sharedPreferencesName, 'App');
      expect(options.toMap(), {...defaults, 'sharedPreferencesName': 'App'});
      expect(
        const AndroidOptions.biometric(sharedPreferencesName: 'App').toMap(),
        {
          ...const AndroidOptions.biometric().toMap(),
          'sharedPreferencesName': 'App',
        },
      );
    });

    test('copyWith keeps or replaces sharedPreferencesName', () {
      const options = AndroidOptions(sharedPreferencesName: 'App');

      expect(
        options.copyWith(resetOnError: false).toMap(),
        {...options.toMap(), 'resetOnError': 'false'},
      );
      expect(
        options.copyWith(sharedPreferencesName: 'Other').toMap(),
        {...defaults, 'sharedPreferencesName': 'Other'},
      );
    });

    test('the old ciphers select the current ones', () {
      const options = AndroidOptions(
        keyCipherAlgorithm: KeyCipherAlgorithm.RSA_ECB_PKCS1Padding,
        storageCipherAlgorithm: StorageCipherAlgorithm.AES_CBC_PKCS7Padding,
      );

      expect(options.toMap(), defaults);
      expect(options.copyWith().toMap(), defaults);
      expect(
        AndroidOptions.defaultOptions
            .copyWith(
              keyCipherAlgorithm: KeyCipherAlgorithm.RSA_ECB_PKCS1Padding,
              storageCipherAlgorithm:
                  StorageCipherAlgorithm.AES_CBC_PKCS7Padding,
            )
            .toMap(),
        defaults,
      );
    });

    // With migration off, native code deletes a store in another cipher.
    // Version 10 kept the store of an app that selected the old ciphers.
    test('an old cipher always migrates, because it can not be kept', () {
      for (final options in [
        const AndroidOptions(
          migrateOnAlgorithmChange: false,
          keyCipherAlgorithm: KeyCipherAlgorithm.RSA_ECB_PKCS1Padding,
        ),
        const AndroidOptions(
          migrateOnAlgorithmChange: false,
          storageCipherAlgorithm: StorageCipherAlgorithm.AES_CBC_PKCS7Padding,
        ),
      ]) {
        expect(options.toMap()['migrateOnAlgorithmChange'], 'true');
        expect(options.copyWith().toMap(), options.toMap());
      }
      expect(
        const AndroidOptions(
          migrateOnAlgorithmChange: false,
        ).toMap()['migrateOnAlgorithmChange'],
        'false',
      );
    });

    test('the old storage cipher keeps a biometric key cipher', () {
      const options = AndroidOptions(
        keyCipherAlgorithm: KeyCipherAlgorithm.AES_GCM_NoPadding,
        storageCipherAlgorithm: StorageCipherAlgorithm.AES_CBC_PKCS7Padding,
      );

      expect(options.toMap()['keyCipherAlgorithm'], 'AES_GCM_NoPadding');
      expect(options.toMap()['storageCipherAlgorithm'], 'AES_GCM_NoPadding');
    });
  });

  group('MacOsOptions', () {
    test('useDataProtectionKeyChain sets usesDataProtectionKeychain', () {
      for (final value in [true, false]) {
        expect(
          MacOsOptions(useDataProtectionKeyChain: value).toMap(),
          MacOsOptions(usesDataProtectionKeychain: value).toMap(),
        );
        expect(
          MacOsOptions.defaultOptions
              .copyWith(useDataProtectionKeyChain: value)
              .usesDataProtectionKeychain,
          value,
        );
      }
    });

    test('copyWith replaces the given fields and keeps all others', () {
      final options = MacOsOptions(
        accountName: 'account',
        groupId: 'group',
        accessibility: KeychainAccessibility.first_unlock,
        synchronizable: true,
        label: 'label',
        description: 'description',
        comment: 'comment',
        isInvisible: true,
        isNegative: true,
        creationDate: DateTime(2026),
        lastModifiedDate: DateTime(2027),
        resultLimit: 3,
        shouldReturnPersistentReference: true,
        authenticationUIBehavior: 'ui',
        accessControlFlags: const [AccessControlFlag.userPresence],
        usesDataProtectionKeychain: false,
        useSecureEnclave: true,
      );

      expect(options.copyWith().toMap(), options.toMap());
      expect(
        options
            .copyWith(
              accountName: 'a',
              groupId: 'g',
              accessibility: KeychainAccessibility.passcode,
              synchronizable: false,
              useDataProtectionKeyChain: true,
            )
            .toMap(),
        {
          ...options.toMap(),
          'accountName': 'a',
          'groupId': 'g',
          'accessibility': 'passcode',
          'synchronizable': 'false',
          'usesDataProtectionKeychain': 'true',
        },
      );
    });
  });

  test('IOSOptions.copyWith replaces the given fields, keeps all others', () {
    final options = IOSOptions(
      accountName: 'account',
      groupId: 'group',
      accessibility: KeychainAccessibility.first_unlock,
      synchronizable: true,
      label: 'label',
      description: 'description',
      comment: 'comment',
      isInvisible: true,
      isNegative: true,
      creationDate: DateTime(2026),
      lastModifiedDate: DateTime(2027),
      resultLimit: 3,
      shouldReturnPersistentReference: true,
      authenticationUIBehavior: 'ui',
      accessControlFlags: const [AccessControlFlag.userPresence],
      useSecureEnclave: true,
    );

    expect(options.copyWith().toMap(), options.toMap());
    expect(
      options
          .copyWith(
            accountName: 'a',
            groupId: 'g',
            accessibility: KeychainAccessibility.passcode,
            synchronizable: false,
          )
          .toMap(),
      {
        ...options.toMap(),
        'accountName': 'a',
        'groupId': 'g',
        'accessibility': 'passcode',
        'synchronizable': 'false',
      },
    );
  });

  test('UNSUPPORTED_PLATFORM still exists', () {
    expect(FlutterSecureStorage.UNSUPPORTED_PLATFORM, 'unsupported_platform');
  });
}
