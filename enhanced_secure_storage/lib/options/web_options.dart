part of '../enhanced_secure_storage.dart';

/// Specific options for web platform.
class WebOptions extends Options {
  /// Creates an instance of `WebOptions` with configurable parameters
  /// for secure storage behavior on web platforms.
  ///
  /// Parameters:
  /// - [dbName]: Not used.
  /// - [publicKey]: The name of the store. Defaults to
  ///   `'FlutterSecureStorage'`.
  /// - [wrapKey]: The key used to wrap the encryption key, in Base64.
  /// - [wrapKeyIv]: The initialization vector (IV) used for the wrap key, in
  ///   Base64.
  /// - [useSessionStorage]: Whether to use session storage instead of local
  ///   storage.
  ///   Defaults to `false`.
  const WebOptions({
    this.dbName = 'FlutterEncryptedStorage',
    this.publicKey = 'FlutterSecureStorage',
    this.wrapKey = '',
    this.wrapKeyIv = '',
    this.useSessionStorage = false,
  });

  /// A predefined `WebOptions` instance with default settings.
  ///
  /// This can be used as a fallback or when no specific options are required.
  static const WebOptions defaultOptions = WebOptions();

  /// Not used: there is no database, and different names share the same data.
  /// Use [publicKey] to keep stores apart.
  final String dbName;

  /// The name of the store. This is not a cryptographic key.
  ///
  /// The encryption key is saved in the browser under this name, and each value
  /// under this name, a dot and its key. After a change, existing values are
  /// not found any more.
  ///
  /// Avoid names like `app` and `app.user` together. The key `user`, and keys
  /// that start with `user.`, would then mean the same items in both stores.
  ///
  /// Defaults to `'FlutterSecureStorage'`.
  final String publicKey;

  /// The AES key used to wrap the encryption key, in Base64.
  final String wrapKey;

  /// The initialization vector (IV) used for the wrap key, in Base64.
  final String wrapKeyIv;

  /// Whether to use session storage instead of local storage.
  /// Defaults to `false`.
  final bool useSessionStorage;

  /// Converts the `WebOptions` instance into a map representation,
  /// including all web-specific properties.
  @override
  Map<String, String> toMap() => <String, String>{
    'dbName': dbName,
    'publicKey': publicKey,
    'wrapKey': wrapKey,
    'wrapKeyIv': wrapKeyIv,
    'useSessionStorage': useSessionStorage.toString(),
  };
}
