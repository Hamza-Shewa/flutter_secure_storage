/// Web library for enhanced_secure_storage
library;

import 'dart:convert';
import 'dart:js_interop' as js_interop;
import 'dart:js_interop_unsafe' as js_interop;

import 'package:enhanced_secure_storage_platform_interface/enhanced_secure_storage_platform_interface.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_web_plugins/flutter_web_plugins.dart';
import 'package:web/web.dart' as web;

/// Web implementation of FlutterSecureStorage
class EnhancedSecureStorageWeb extends FlutterSecureStoragePlatform {
  static const _publicKey = 'publicKey';
  static const _wrapKey = 'wrapKey';
  static const _wrapKeyIv = 'wrapKeyIv';
  static const _useSessionStorage = 'useSessionStorage';

  /// Registrar for EnhancedSecureStorageWeb
  static void registerWith(Registrar registrar) {
    FlutterSecureStoragePlatform.instance = EnhancedSecureStorageWeb();
  }

  web.Crypto get _crypto {
    if (web.window.isSecureContext) {
      return web.window.crypto;
    }

    throw UnsupportedError(
      'EnhancedSecureStorageWeb only works in secure contexts '
      'Refer to the documentation for more information: '
      'https://pub.dev/packages/enhanced_secure_storage#configure-web-version',
    );
  }

  web.Storage _getStorage(Map<String, String> options) {
    return options[_useSessionStorage] == 'true'
        ? web.window.sessionStorage
        : web.window.localStorage;
  }

  /// Returns true if the storage contains the given [key].
  @override
  Future<bool> containsKey({
    required String key,
    required Map<String, String> options,
  }) =>
      Future.value(
        _getStorage(options).has('${options[_publicKey]!}.$key'),
      );

  /// Deletes associated value for the given [key].
  ///
  /// If the given [key] does not exist, nothing will happen.
  @override
  Future<void> delete({
    required String key,
    required Map<String, String> options,
  }) async {
    _getStorage(options).removeItem('${options[_publicKey]!}.$key');
  }

  /// Deletes all keys with associated values.
  @override
  Future<void> deleteAll({
    required Map<String, String> options,
  }) async {
    final storage = _getStorage(options);
    final publicKey = options[_publicKey]!;
    final names = [publicKey, ..._getEntries(options).keys];

    // ignore: prefer_foreach, tearoffs of interop members are disallowed
    for (final name in names) {
      storage.removeItem(name);
    }
  }

  /// The encrypted values of this store, by their name in the browser storage.
  Map<String, String> _getEntries(Map<String, String> options) {
    final storage = _getStorage(options);
    final prefix = '${options[_publicKey]!}.';
    final entries = <String, String>{};
    for (var j = 0; j < storage.length; j++) {
      final name = storage.key(j) ?? '';
      final value = storage.getItem(name);
      if (name.startsWith(prefix) && value != null) entries[name] = value;
    }

    // The items of a store `app.user` also start with `app.`. Such a store has
    // a key, which unlike a value contains no dot: 32 bytes, or 48 if wrapped.
    final otherStores = [
      for (final MapEntry(key: name, :value) in entries.entries)
        if (!value.contains('.') && (value.length == 44 || value.length == 64))
          name,
    ];
    return entries
      ..removeWhere(
        (name, _) => otherStores
            .any((other) => name == other || name.startsWith('$other.')),
      );
  }

  /// Reads and decrypts the value for the given [key].
  ///
  /// Returns null if the key does not exist. Throws a [PlatformException] with
  /// code `decryption_failed` if the value can't be decrypted. It is not
  /// deleted.
  @override
  Future<String?> read({
    required String key,
    required Map<String, String> options,
  }) async {
    final value = _getStorage(options).getItem('${options[_publicKey]!}.$key');
    if (value == null) return null;

    return _decryptValue(value, await _getDecryptionKey(options));
  }

  /// Decrypts and returns all keys with associated values.
  ///
  /// Values that can't be decrypted are left out, with a message in the
  /// console. If that is all of them, this throws the same [PlatformException]
  /// as [read].
  @override
  Future<Map<String, String>> readAll({
    required Map<String, String> options,
  }) async {
    final entries = _getEntries(options);
    if (entries.isEmpty) return {};

    final decryptionKey = await _getDecryptionKey(options);
    final prefix = '${options[_publicKey]!}.';
    final map = <String, String>{};
    PlatformException? failure;
    for (final MapEntry(key: name, :value) in entries.entries) {
      try {
        map[name.substring(prefix.length)] =
            await _decryptValue(value, decryptionKey);
      } on PlatformException catch (e) {
        failure = e;
        debugPrint('EnhancedSecureStorageWeb: readAll left out $name: $e');
      }
    }
    if (map.isEmpty && failure != null) throw failure;

    return map;
  }

  js_interop.JSAny _getAlgorithm(Uint8List iv) {
    return {'name': 'AES-GCM', 'length': 256, 'iv': iv}.jsify()!;
  }

  /// Returns the stored key, and creates it if there is none.
  Future<String> _getOrCreateStoredKey(
    js_interop.JSAny algorithm,
    Map<String, String> options,
  ) async {
    final storage = _getStorage(options);
    final name = options[_publicKey]!;
    final stored = storage.getItem(name);
    if (stored != null) return stored;

    final created = await _createKey(algorithm, options);
    // Another write, here or in another tab, can have stored a key meanwhile.
    // Replacing that one would make its values unreadable.
    await _withLock(name, () {
      if (storage.getItem(name) == null) storage.setItem(name, created);
    });
    return storage.getItem(name) ?? created;
  }

  /// Runs [action] while no other tab does so for the store [name].
  Future<void> _withLock(String name, void Function() action) async {
    final locks =
        web.window.navigator.getProperty<js_interop.JSObject?>('locks'.toJS);
    // Not in browsers from before 2022.
    if (locks == null) return action();

    await locks
        .callMethod<js_interop.JSPromise>(
          'request'.toJS,
          'flutter_secure_storage.$name'.toJS,
          ((js_interop.JSAny? _) => action()).toJS,
        )
        .toDart;
  }

  Future<String> _createKey(
    js_interop.JSAny algorithm,
    Map<String, String> options,
  ) async {
    final encryptionKey = (await _crypto.subtle
        .generateKey(algorithm, true, ['encrypt', 'decrypt'].toJS)
        .toDart)! as web.CryptoKey;

    final js_interop.JSAny? jsonWebKey;
    if (options[_wrapKey]?.isNotEmpty ?? false) {
      final wrappingKey = await _getWrapKey(options);
      final wrapAlgorithm = _getWrapAlgorithm(options);
      jsonWebKey = await _crypto.subtle
          .wrapKey(
            'raw',
            encryptionKey,
            wrappingKey,
            wrapAlgorithm,
          )
          .toDart;
    } else {
      jsonWebKey = await _crypto.subtle.exportKey('raw', encryptionKey).toDart;
    }

    return base64Encode(
      (jsonWebKey! as js_interop.JSArrayBuffer).toDart.asUint8List(),
    );
  }

  Future<web.CryptoKey> _importKey(
    String storedKey,
    js_interop.JSAny algorithm,
    Map<String, String> options,
  ) async {
    final jwk = base64Decode(storedKey);

    if (options[_wrapKey]?.isNotEmpty ?? false) {
      final unwrappingKey = await _getWrapKey(options);
      final unwrapAlgorithm = _getWrapAlgorithm(options);
      return _crypto.subtle
          .unwrapKey(
            'raw',
            jwk.toJS,
            unwrappingKey,
            unwrapAlgorithm,
            algorithm,
            false,
            ['encrypt', 'decrypt'].toJS,
          )
          .toDart;
    }

    return _crypto.subtle
        .importKey(
          'raw',
          jwk.toJS,
          algorithm,
          false,
          ['encrypt', 'decrypt'].toJS,
        )
        .toDart;
  }

  /// The key for reading. Never creates one: it could not decrypt anything.
  Future<web.CryptoKey> _getDecryptionKey(Map<String, String> options) async {
    final storedKey = _getStorage(options).getItem(options[_publicKey]!);
    if (storedKey == null) {
      throw _decryptionFailed('the encryption key is missing');
    }
    return _orDecryptionFailed(
      () => _importKey(storedKey, _getAlgorithm(Uint8List(12)), options),
    );
  }

  Future<web.CryptoKey> _getWrapKey(Map<String, String> options) async {
    final wrapKey = base64Decode(options[_wrapKey]!);
    final algorithm = _getWrapAlgorithm(options);
    return _crypto.subtle
        .importKey(
          'raw',
          wrapKey.toJS,
          algorithm,
          true,
          ['wrapKey', 'unwrapKey'].toJS,
        )
        .toDart;
  }

  js_interop.JSAny _getWrapAlgorithm(Map<String, String> options) {
    final iv = base64Decode(options[_wrapKeyIv]!);
    return _getAlgorithm(iv);
  }

  /// Encrypts and saves the [key] with the given [value].
  ///
  /// If the key was already in the storage, its associated value is changed.
  /// If the value is null, deletes associated value for the given [key].
  @override
  Future<void> write({
    required String key,
    required String value,
    required Map<String, String> options,
  }) async {
    final iv =
        (_crypto.getRandomValues(Uint8List(12).toJS) as js_interop.JSUint8Array)
            .toDart;

    final algorithm = _getAlgorithm(iv);

    final storage = _getStorage(options);
    final publicKey = options[_publicKey]!;
    for (var attempt = 0; attempt < 5; attempt++) {
      final storedKey = await _getOrCreateStoredKey(algorithm, options);
      final encryptionKey = await _importKey(storedKey, algorithm, options);

      final encryptedContent = (await _crypto.subtle
          .encrypt(
            algorithm,
            encryptionKey,
            Uint8List.fromList(
              utf8.encode(value),
            ).toJS,
          )
          .toDart)! as js_interop.JSArrayBuffer;

      final encoded = '${base64Encode(iv)}.'
          '${base64Encode(encryptedContent.toDart.asUint8List())}';

      // deleteAll can have removed the key meanwhile, and then nothing could
      // decrypt this value.
      if (storage.getItem(publicKey) == storedKey) {
        storage.setItem('$publicKey.$key', encoded);
        return;
      }
    }
    throw StateError('The encryption key of $publicKey keeps changing');
  }

  Future<String> _decryptValue(
    String cypherText,
    web.CryptoKey decryptionKey,
  ) =>
      _orDecryptionFailed(() async {
        final parts = cypherText.split('.');

        final decryptedContent = await _crypto.subtle
            .decrypt(
              _getAlgorithm(base64Decode(parts[0])),
              decryptionKey,
              base64Decode(parts[1]).toJS,
            )
            .toDart;

        return utf8.decode(
          (decryptedContent! as js_interop.JSArrayBuffer).toDart.asUint8List(),
        );
      });

  /// Gives every failure of [action] one type. The browser throws a
  /// DOMException, which is not an [Exception] in Dart.
  Future<T> _orDecryptionFailed<T>(Future<T> Function() action) async {
    try {
      return await action();
    } on Object catch (e, s) {
      if (e is UnsupportedError) rethrow; // Not a secure context.
      Error.throwWithStackTrace(_decryptionFailed(e), s);
    }
  }

  PlatformException _decryptionFailed(Object reason) => PlatformException(
        code: 'decryption_failed',
        // A FormatException as text quotes its input, which can be a key.
        message: "A stored value can't be decrypted: "
            '${reason is FormatException ? reason.message : reason}',
      );
}

extension on List<String> {
  js_interop.JSArray<js_interop.JSString> get toJS => [
        ...map((e) => e.toJS),
      ].toJS;
}
