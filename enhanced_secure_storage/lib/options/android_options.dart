// Ignore name convention for constants for backwards compatibility
// ignore_for_file: constant_identifier_names
// The options of versions 9 and 10 keep working.
// ignore_for_file: deprecated_member_use_from_same_package

part of '../enhanced_secure_storage.dart';

/// Algorithm used to encrypt/wrap the secret key in Android KeyStore.
enum KeyCipherAlgorithm {
  /// RSA/ECB/OAEPWithSHA-256AndMGF1Padding (default).
  RSA_ECB_OAEPwithSHA_256andMGF1Padding,

  /// AES/GCM/NoPadding for KeyStore-based key wrapping (supports biometrics).
  AES_GCM_NoPadding,

  /// The default of version 9. Selects [RSA_ECB_OAEPwithSHA_256andMGF1Padding]:
  /// existing data is read with the old cipher and moved to the current one.
  @Deprecated('Remove it. Existing data is migrated automatically.')
  RSA_ECB_PKCS1Padding,
}

/// Algorithm used to encrypt stored data.
enum StorageCipherAlgorithm {
  /// AES/GCM/NoPadding (default).
  AES_GCM_NoPadding,

  /// The default of version 9. Selects [AES_GCM_NoPadding]: existing data is
  /// read with the old cipher and moved to the current one.
  @Deprecated('Remove it. Existing data is migrated automatically.')
  AES_CBC_PKCS7Padding,
}

/// Controls which authentication methods are accepted when biometric
/// authentication is used.
enum AndroidBiometricType {
  /// Only Class 3 (strong) biometrics are accepted — e.g. fingerprint or
  /// hardware-backed face recognition. Device credentials (PIN, pattern,
  /// password) are explicitly rejected.
  ///
  /// Android invalidates the key when the user enrolls a new fingerprint or
  /// face. The stored data is then lost.
  strongBiometricOnly,

  /// Strong biometrics **or** device credentials (PIN, pattern, password) are
  /// accepted. This is the default.
  ///
  /// Android 9 and 10 can't accept device credentials for this, so there it is
  /// the same as [strongBiometricOnly].
  biometricOrDeviceCredential,
}

/// What to do with data that v9 wrote with `encryptedSharedPreferences: true`
/// and that was never migrated (v9 straight to v11, or the v10.3.2+ skip in
/// issue #1293).
enum LegacyEncryptedPrefsRecovery {
  /// Copy the legacy data only while current storage is still empty, i.e. on
  /// the first start after upgrading from v9. Once the app has written its
  /// own data, legacy data is left untouched (default).
  emptyStoreOnly,

  /// Copy every legacy key that current storage doesn't have. Keys the app
  /// deleted after upgrading come back from the legacy copy.
  fillMissing,

  /// Never read legacy data.
  off,
}

/// Specific options for Android platform.
class AndroidOptions extends Options {
  /// Standard secure storage using AES-GCM with RSA OAEP key wrapping.
  ///
  /// This is the default constructor with strong security:
  /// - RSA/ECB/OAEPWithSHA-256AndMGF1Padding for key protection
  /// - AES/GCM/NoPadding for data encryption
  /// - No biometric authentication required
  /// - API 24+ (Android 7.0+)
  ///
  /// For biometric authentication, use `AndroidOptions.biometric()`. With the
  /// default RSA key cipher, [enforceBiometrics] would protect nothing, so an
  /// assertion fails.
  ///
  /// Advanced users can customize cipher algorithms for specific use cases:
  /// - AES_GCM_NoPadding storage + RSA key ciphers (standard RSA wrapping)
  /// - AES_GCM_NoPadding storage + AES_GCM_NoPadding key
  ///   (KeyStore-based, supports biometrics)
  const AndroidOptions({
    @Deprecated('Remove it. Existing data is migrated automatically.')
    bool? encryptedSharedPreferences,
    bool resetOnError = true,
    bool migrateOnAlgorithmChange = true,
    bool migrateWithBackup = false,
    bool enforceBiometrics = false,
    bool requireBiometricsPerOperation = false,
    KeyCipherAlgorithm keyCipherAlgorithm =
        KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding,
    StorageCipherAlgorithm storageCipherAlgorithm =
        StorageCipherAlgorithm.AES_GCM_NoPadding,
    AndroidBiometricType biometricType =
        AndroidBiometricType.biometricOrDeviceCredential,
    bool requireBiometricConfirmation = true,
    LegacyEncryptedPrefsRecovery legacyEncryptedPrefsRecovery =
        LegacyEncryptedPrefsRecovery.emptyStoreOnly,
    @Deprecated('Use storageNamespace with the same name instead.')
    this.sharedPreferencesName,
    this.preferencesKeyPrefix,
    this.storageNamespace,
    this.biometricPromptTitle,
    this.biometricPromptSubtitle,
    this.biometricPromptNegativeButton,
  }) : assert(
         !enforceBiometrics ||
             keyCipherAlgorithm == KeyCipherAlgorithm.AES_GCM_NoPadding,
         'enforceBiometrics does nothing with an RSA key cipher. '
         'Use AndroidOptions.biometric().',
       ),
       _resetOnError = resetOnError,
       _migrateOnAlgorithmChange = migrateOnAlgorithmChange,
       _migrateWithBackup = migrateWithBackup,
       _enforceBiometrics = enforceBiometrics,
       _requireBiometricsPerOperation = requireBiometricsPerOperation,
       _keyCipherAlgorithm = keyCipherAlgorithm,
       _storageCipherAlgorithm = storageCipherAlgorithm,
       _biometricType = biometricType,
       _requireBiometricConfirmation = requireBiometricConfirmation,
       _legacyEncryptedPrefsRecovery = legacyEncryptedPrefsRecovery;

  /// Maximum security storage with optional biometric authentication.
  /// - Optionally requires biometric authentication
  ///   (set enforceBiometrics=true)
  /// - Strong authenticated encryption (AES/GCM/NoPadding 256-bit)
  /// - Hardware-backed AES key with optional user presence requirement
  /// - API 28+ (Android 9.0+)
  /// - When enforceBiometrics=false, gracefully degrades if biometrics
  ///   unavailable
  const AndroidOptions.biometric({
    @Deprecated('Remove it. Existing data is migrated automatically.')
    bool? encryptedSharedPreferences,
    bool resetOnError = true,
    bool migrateOnAlgorithmChange = true,
    bool migrateWithBackup = false,
    bool enforceBiometrics = false,
    bool requireBiometricsPerOperation = false,
    AndroidBiometricType biometricType =
        AndroidBiometricType.biometricOrDeviceCredential,
    bool requireBiometricConfirmation = true,
    LegacyEncryptedPrefsRecovery legacyEncryptedPrefsRecovery =
        LegacyEncryptedPrefsRecovery.emptyStoreOnly,
    @Deprecated('Use storageNamespace with the same name instead.')
    this.sharedPreferencesName,
    this.preferencesKeyPrefix,
    this.storageNamespace,
    this.biometricPromptTitle,
    this.biometricPromptSubtitle,
    this.biometricPromptNegativeButton,
  }) : _resetOnError = resetOnError,
       _migrateOnAlgorithmChange = migrateOnAlgorithmChange,
       _migrateWithBackup = migrateWithBackup,
       _enforceBiometrics = enforceBiometrics,
       _requireBiometricsPerOperation = requireBiometricsPerOperation,
       _keyCipherAlgorithm = KeyCipherAlgorithm.AES_GCM_NoPadding,
       _storageCipherAlgorithm = StorageCipherAlgorithm.AES_GCM_NoPadding,
       _biometricType = biometricType,
       _requireBiometricConfirmation = requireBiometricConfirmation,
       _legacyEncryptedPrefsRecovery = legacyEncryptedPrefsRecovery;

  /// Whether to PERMANENTLY delete data that can never be decrypted again: the
  /// whole store when its key is lost, or a single entry when only that one is
  /// damaged. The call then continues, so a read of deleted data returns null.
  ///
  /// Temporary problems, such as a cancelled prompt, a lockout or a locked
  /// device, always return an error and never delete anything. So do errors
  /// that don't prove that the key is lost. If those don't go away, call
  /// `deleteAll` to start over.
  ///
  /// If the new key can't be used after the store was deleted, the call throws
  /// a [PlatformException] whose message starts with `STORAGE_RESET_FAILED`.
  ///
  /// When `false`, nothing is deleted and the error is returned. Call
  /// `deleteAll` to start over.
  ///
  /// Defaults to true.
  final bool _resetOnError;

  /// When the encryption algorithm changes, automatically migrate existing data
  /// to the new algorithm. The data stays readable with the old key until the
  /// migration has succeeded, also when a prompt is cancelled.
  /// If false, the old data is deleted when [_resetOnError] is true, and
  /// otherwise every call returns an error. Selecting a deprecated cipher of
  /// version 9 always migrates.
  ///
  /// Defaults to true.
  final bool _migrateOnAlgorithmChange;

  /// No longer needed: every migration is now saved in one step, so a failure
  /// or crash leaves the old data as it was. Backups that older versions left
  /// behind are restored whether this is set or not.
  ///
  /// Defaults to false.
  final bool _migrateWithBackup;

  /// Whether to enforce biometric/PIN authentication.
  ///
  /// Only works with `AndroidOptions.biometric()` or
  /// [KeyCipherAlgorithm.AES_GCM_NoPadding]. With the default RSA key cipher
  /// there is no authentication at all. As a `const` that combination does not
  /// compile. Otherwise it fails an assertion in debug builds, and release
  /// builds ignore this option.
  ///
  /// When `true`, reads and writes return an error if the device can't do the
  /// authentication that [_biometricType] asks for.
  ///
  /// When `false` (default), a new store is created without biometric
  /// protection in that case, and gets the protection on a later call once the
  /// device supports it. A store that is already protected is never opened
  /// without authentication.
  ///
  /// `delete`, `deleteAll` and `containsKey` never need authentication.
  ///
  /// **Security note:** For data that must never be stored without
  /// authentication, use `AndroidOptions.biometric(enforceBiometrics: true)`.
  ///
  /// Defaults to false.
  final bool _enforceBiometrics;

  /// Whether a fresh biometric/PIN authentication is required for every
  /// `read`/`readAll`/`write` call, instead of only the first one.
  ///
  /// By default, once the app key has been unlocked (on the first call after
  /// the app starts), it is kept in memory and reused for later calls
  /// without prompting again. Setting this to `true` disables that reuse:
  /// the app key is decrypted fresh for each call and never cached, so a
  /// biometric prompt appears every time.
  ///
  /// Only takes effect when biometric authentication is actually active
  /// (i.e. combined with `AndroidOptions.biometric()` on a device that has
  /// biometrics/device credentials enrolled); otherwise this is a no-op.
  ///
  /// Defaults to false.
  final bool _requireBiometricsPerOperation;

  /// Algorithm used to encrypt the secret key.
  /// By default RSA/ECB/OAEPWithSHA-256AndMGF1Padding is used.
  final KeyCipherAlgorithm _keyCipherAlgorithm;

  /// Algorithm used to encrypt stored data.
  /// By default AES/GCM/NoPadding is used.
  final StorageCipherAlgorithm _storageCipherAlgorithm;

  /// Controls which authentication methods are accepted during biometric
  /// prompts.
  final AndroidBiometricType _biometricType;

  /// Whether the user must press an explicit confirmation button after
  /// passive biometric authentication (e.g. face recognition) succeeds.
  ///
  /// When `false`, passive biometrics can authenticate without requiring
  /// an additional button press, enabling lower-friction implicit flows.
  /// See [setConfirmationRequired](https://developer.android.com/identity/sign-in/biometric-auth#no-explicit-user-action).
  ///
  /// Only takes effect on Android 10 (API 29) and higher.
  ///
  /// Defaults to true.
  final bool _requireBiometricConfirmation;

  /// How to recover v9 EncryptedSharedPreferences data that was never
  /// migrated. See [LegacyEncryptedPrefsRecovery].
  ///
  /// Defaults to [LegacyEncryptedPrefsRecovery.emptyStoreOnly].
  final LegacyEncryptedPrefsRecovery _legacyEncryptedPrefsRecovery;

  /// The name of the SharedPreferences file with the data.
  ///
  /// Only the data is separate: the keys are shared with other instances.
  /// The same name as [storageNamespace] opens the same data and separates the
  /// keys too. If both are set, [storageNamespace] is used.
  @Deprecated('Use storageNamespace with the same name instead.')
  final String? sharedPreferencesName;

  /// The prefix for a shared preference key. The prefix is used to make sure
  /// the key is unique to your application. An underscore (_) is added to the
  /// end of the prefix automatically. If not provided, a default prefix will
  /// be used.
  ///
  /// Example: preferencesKeyPrefix: "my_app" will result in a key like
  /// "my_app_key1".
  ///
  /// WARNING: If you change this you can't retrieve already saved preferences.
  final String? preferencesKeyPrefix;

  /// Provides full namespace isolation for this storage instance.
  ///
  /// When set, **all** storage artifacts are namespaced:
  /// - Data SharedPreferences
  /// - Config/algorithm markers
  /// - Android KeyStore aliases
  /// - Wrapped-key SharedPreferences
  ///
  /// This allows multiple `FlutterSecureStorage` instances to use different
  /// cipher algorithms without conflicting KeyStore entries or key storage.
  /// Instances with different options that share a store migrate it back and
  /// forth.
  ///
  /// WARNING: A new namespace is a new, empty store. Values that are already
  /// saved stay in the old one and are not found any more. Move them first:
  /// read them with the old options, write them with the new ones, and then
  /// delete the old ones. Do that on Android only, because on other platforms
  /// both are the same store. The README has an example.
  ///
  /// The deprecated [sharedPreferencesName] is the exception: the same name as
  /// [storageNamespace] opens the same data.
  final String? storageNamespace;

  /// The title shown in the biometric authentication prompt.
  final String? biometricPromptTitle;

  /// The subtitle shown in the biometric authentication prompt.
  final String? biometricPromptSubtitle;

  /// The label for the negative (cancel) button shown in the biometric prompt.
  ///
  /// Required when [AndroidBiometricType.strongBiometricOnly] is used, or on
  /// Android 10 (API level 29) and lower, because device-credential fallback
  /// is unavailable and the system needs an explicit dismiss action.
  final String? biometricPromptNegativeButton;

  /// Default Android options with standard secure configuration.
  static const AndroidOptions defaultOptions = AndroidOptions();

  /// Whether a cipher of version 9 was selected. New data can't be written with
  /// it, and without migration the store would be deleted instead.
  bool get _oldCipher =>
      _keyCipherAlgorithm == KeyCipherAlgorithm.RSA_ECB_PKCS1Padding ||
      _storageCipherAlgorithm == StorageCipherAlgorithm.AES_CBC_PKCS7Padding;

  @override
  Map<String, String> toMap() => <String, String>{
    'resetOnError': '$_resetOnError',
    'migrateOnAlgorithmChange': '${_migrateOnAlgorithmChange || _oldCipher}',
    'migrateWithBackup': '$_migrateWithBackup',
    'enforceBiometrics': '$_enforceBiometrics',
    'requireBiometricsPerOperation': '$_requireBiometricsPerOperation',
    'keyCipherAlgorithm': switch (_keyCipherAlgorithm) {
      KeyCipherAlgorithm.AES_GCM_NoPadding => 'AES_GCM_NoPadding',
      KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding ||
      KeyCipherAlgorithm.RSA_ECB_PKCS1Padding =>
        'RSA_ECB_OAEPwithSHA_256andMGF1Padding',
    },
    'storageCipherAlgorithm': StorageCipherAlgorithm.AES_GCM_NoPadding.name,
    'biometricType': _biometricType.name,
    'requireBiometricConfirmation': '$_requireBiometricConfirmation',
    'legacyEncryptedPrefsRecovery': _legacyEncryptedPrefsRecovery.name,
    'sharedPreferencesName': ?sharedPreferencesName,
    'preferencesKeyPrefix': preferencesKeyPrefix ?? '',
    'storageNamespace': storageNamespace ?? '',
    'biometricPromptTitle': biometricPromptTitle ?? 'Authenticate to access',
    'biometricPromptSubtitle':
        biometricPromptSubtitle ?? 'Use biometrics or device credentials',
    'biometricPromptNegativeButton': biometricPromptNegativeButton ?? 'Cancel',
  };

  /// Creates a copy of this AndroidOptions with the given fields replaced.
  AndroidOptions copyWith({
    @Deprecated('Remove it. Existing data is migrated automatically.')
    bool? encryptedSharedPreferences,
    bool? resetOnError,
    bool? migrateOnAlgorithmChange,
    bool? migrateWithBackup,
    bool? enforceBiometrics,
    bool? requireBiometricsPerOperation,
    KeyCipherAlgorithm? keyCipherAlgorithm,
    StorageCipherAlgorithm? storageCipherAlgorithm,
    AndroidBiometricType? biometricType,
    bool? requireBiometricConfirmation,
    LegacyEncryptedPrefsRecovery? legacyEncryptedPrefsRecovery,
    @Deprecated('Use storageNamespace with the same name instead.')
    String? sharedPreferencesName,
    String? preferencesKeyPrefix,
    String? storageNamespace,
    String? biometricPromptTitle,
    String? biometricPromptSubtitle,
    String? biometricPromptNegativeButton,
  }) => AndroidOptions(
    resetOnError: resetOnError ?? _resetOnError,
    migrateOnAlgorithmChange:
        migrateOnAlgorithmChange ?? _migrateOnAlgorithmChange,
    migrateWithBackup: migrateWithBackup ?? _migrateWithBackup,
    enforceBiometrics: enforceBiometrics ?? _enforceBiometrics,
    requireBiometricsPerOperation:
        requireBiometricsPerOperation ?? _requireBiometricsPerOperation,
    keyCipherAlgorithm: keyCipherAlgorithm ?? _keyCipherAlgorithm,
    storageCipherAlgorithm: storageCipherAlgorithm ?? _storageCipherAlgorithm,
    biometricType: biometricType ?? _biometricType,
    requireBiometricConfirmation:
        requireBiometricConfirmation ?? _requireBiometricConfirmation,
    legacyEncryptedPrefsRecovery:
        legacyEncryptedPrefsRecovery ?? _legacyEncryptedPrefsRecovery,
    sharedPreferencesName: sharedPreferencesName ?? this.sharedPreferencesName,
    preferencesKeyPrefix: preferencesKeyPrefix ?? this.preferencesKeyPrefix,
    storageNamespace: storageNamespace ?? this.storageNamespace,
    biometricPromptTitle: biometricPromptTitle ?? this.biometricPromptTitle,
    biometricPromptSubtitle:
        biometricPromptSubtitle ?? this.biometricPromptSubtitle,
    biometricPromptNegativeButton:
        biometricPromptNegativeButton ?? this.biometricPromptNegativeButton,
  );
}
