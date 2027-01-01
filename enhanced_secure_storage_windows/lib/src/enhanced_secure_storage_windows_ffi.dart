import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:enhanced_secure_storage_platform_interface/enhanced_secure_storage_platform_interface.dart';
import 'package:ffi/ffi.dart';
import 'package:flutter/foundation.dart' show debugPrint, visibleForTesting;
import 'package:flutter/services.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';
import 'package:win32/win32.dart';

/// An extension on `Map<String, String>` to add support for specific
/// configuration options related to backward compatibility.
@visibleForTesting
extension OptionsExtension on Map<String, String> {
  /// Checks whether the `useBackwardCompatibility` flag is enabled in the map.
  ///
  /// Returns:
  /// - `true` if the value associated with the `useBackwardCompatibility` key
  ///   is not `'false'`.
  /// - `false` otherwise.
  bool get useBackwardCompatibility =>
      this['useBackwardCompatibility'] != 'false';
}

/// Serialises async critical sections without external dependencies.
///
/// Each [run] call waits for the previous one to finish (including error cases)
/// before starting the next, preventing concurrent read-modify-write races.
class _AsyncLock {
  Future<void> _last = Future.value();

  Future<T> run<T>(Future<T> Function() fn) {
    final next = _last.then((_) => fn());
    // Swallow errors so a failed operation does not poison future callers.
    _last = next.then<void>((_) {}, onError: (_) {});
    return next;
  }
}

/// The `EnhancedSecureStorageWindows` class provides a Windows-specific
/// implementation of the `FlutterSecureStoragePlatform` interface.
///
/// This implementation uses a combination of a backward-compatible storage
/// mechanism and a platform-specific storage backend.
class EnhancedSecureStorageWindows extends FlutterSecureStoragePlatform {
  /// Creates an instance of `EnhancedSecureStorageWindows` with default
  /// configurations for both backward compatibility and platform-specific
  /// storage.
  EnhancedSecureStorageWindows()
      : this._(
          MethodChannelFlutterSecureStorage(),
          DpapiJsonFileMapStorage(),
        );

  /// Internal constructor to initialize `EnhancedSecureStorageWindows` with
  /// custom implementations for backward compatibility and platform-specific
  /// storage.
  ///
  /// Parameters:
  /// - [_backwardCompatible]: The storage mechanism used for backward
  ///   compatibility.
  /// - [_storage]: The platform-specific storage backend for Windows.
  EnhancedSecureStorageWindows._(
    this._backwardCompatible,
    this._storage,
  );

  /// The storage implementation used for backward compatibility.
  final FlutterSecureStoragePlatform _backwardCompatible;

  /// The platform-specific storage implementation for Windows, using DPAPI.
  final MapStorage _storage;

  // Static, because every instance works on the same file.
  static final _lock = _AsyncLock();

  Future<T> _synchronized<T>(Future<T> Function() fn) =>
      _lock.run(() => _storage.synchronized(fn));

  /// Registers this plugin.
  static void registerWith() {
    FlutterSecureStoragePlatform.instance = EnhancedSecureStorageWindows();
  }

  @override
  Future<bool> containsKey({
    required String key,
    required Map<String, String> options,
  }) =>
      _synchronized(() async {
        final map = await _storage.load(options);
        if (map.containsKey(key)) {
          return true;
        }

        if (options.useBackwardCompatibility) {
          return _backwardCompatible.containsKey(key: key, options: options);
        }

        return false;
      });

  @override
  Future<void> delete({
    required String key,
    required Map<String, String> options,
  }) =>
      _synchronized(() async {
        final map = await _storage.load(options);
        final initialSize = map.length;
        map.remove(key);
        if (map.length != initialSize) {
          await _storage.save(map, options);
        }

        if (options.useBackwardCompatibility) {
          await _backwardCompatible.delete(key: key, options: options);
        }
      });

  @override
  Future<void> deleteAll({required Map<String, String> options}) =>
      _synchronized(() async {
        await _storage.clear(options);

        if (options.useBackwardCompatibility) {
          await _backwardCompatible.deleteAll(options: options);
        }
      });

  @override
  Future<String?> read({
    required String key,
    required Map<String, String> options,
  }) =>
      _synchronized(() async {
        final map = await _storage.load(options);

        var result = map[key];
        if (options.useBackwardCompatibility) {
          if (result == null) {
            final compatible =
                await _backwardCompatible.read(key: key, options: options);
            if (compatible != null) {
              // Write back now, so the value should be retrieved from JSON file
              // next.
              result = map[key] = compatible;
              await _storage.save(map, options);
            }
          }

          if (result != null) {
            // Clear old entry.
            await _backwardCompatible.delete(key: key, options: options);
          }
        }

        return result;
      });

  @override
  Future<Map<String, String>> readAll({
    required Map<String, String> options,
  }) =>
      _synchronized(() async {
        final map = await _storage.load(options);
        if (!options.useBackwardCompatibility) {
          // Just return a map.
          return map;
        }

        final compatible = await _backwardCompatible.readAll(options: options);

        if (compatible.isEmpty) {
          return map;
        }

        for (final entry in compatible.entries) {
          map.putIfAbsent(entry.key, () => entry.value);
        }

        // Write back now, so the value should be retrieved from JSON file next.
        await _storage.save(map, options);

        // Clear old entries, but only those that were just saved.
        for (final key in compatible.keys) {
          await _backwardCompatible.delete(key: key, options: options);
        }

        return map;
      });

  @override
  Future<void> write({
    required String key,
    required String value,
    required Map<String, String> options,
  }) =>
      _synchronized(() async {
        Map<String, String> map;
        try {
          map = await _storage.load(options);
        } on Exception catch (e) {
          if (!_isDamaged(e)) {
            rethrow;
          }
          await _storage.setAside(options);
          map = {};
        }
        map[key] = value;
        await _storage.save(map, options);

        if (options.useBackwardCompatibility) {
          // Clear old entry.
          await _backwardCompatible.delete(key: key, options: options);
        }
      });
}

/// Creates a custom instance of `EnhancedSecureStorageWindows` for testing.
///
/// This factory function is annotated with `@visibleForTesting` to indicate
/// its intended use in testing scenarios. It allows specifying custom
/// implementations for backward compatibility and platform-specific storage.
///
/// Parameters:
/// - [backwardCompatible]: A custom implementation of
///   `FlutterSecureStoragePlatform` for backward-compatible storage behavior.
/// - [mapStorage]: A custom implementation of `MapStorage` for Windows secure
///   storage functionality.
///
/// Returns:
/// - An instance of `EnhancedSecureStorageWindows` configured with the given
///   `backwardCompatible` and `mapStorage` implementations.
@visibleForTesting
EnhancedSecureStorageWindows createEnhancedSecureStorageWindows(
  FlutterSecureStoragePlatform backwardCompatible,
  MapStorage mapStorage,
) =>
    EnhancedSecureStorageWindows._(backwardCompatible, mapStorage);

@visibleForTesting

/// An abstract class that defines the interface for map-based storage
/// implementations.
abstract class MapStorage {
  /// Loads a map of key-value pairs from the storage medium.
  ///
  /// Parameters:
  /// - [options]: A map of options to customize the load operation.
  FutureOr<Map<String, String>> load(Map<String, String> options);

  /// Saves a map of key-value pairs to the storage medium.
  ///
  /// Parameters:
  /// - [data]: A map containing the data to save.
  /// - [options]: A map of options to customize the save operation.
  FutureOr<void> save(Map<String, String> data, Map<String, String> options);

  /// Clears all key-value pairs from the storage medium.
  ///
  /// Parameters:
  /// - [options]: A map of options to customize the clear operation.
  FutureOr<void> clear(Map<String, String> options);

  /// Keeps damaged contents out of the way, so that a new map can be saved.
  ///
  /// Parameters:
  /// - [options]: A map of options to customize the operation.
  FutureOr<void> setAside(Map<String, String> options) {}

  /// Runs [fn] while no other user of the storage medium can change it.
  Future<T> synchronized<T>(Future<T> Function() fn) => fn();
}

/// Whether [error] proves that the contents are damaged.
///
/// Other failures of `CryptUnprotectData` can be temporary (for example a
/// master key that is not available right now), so they don't count.
bool _isDamaged(Exception error) =>
    error is FormatException ||
    error is WindowsException &&
        (error.hr == ERROR_INVALID_DATA.toHRESULT() ||
            error.hr == ERROR_INVALID_PARAMETER.toHRESULT());

bool _isNotFound(FileSystemException error) => const {
      ERROR_FILE_NOT_FOUND,
      ERROR_PATH_NOT_FOUND,
    }.contains(error.osError?.errorCode);

/// Runs [fn] again for a short while when another process, such as a virus
/// scanner, is using the file.
///
/// Replacing or deleting a file that is in use can also be reported as
/// `ERROR_ACCESS_DENIED`.
Future<T> _retryWhileInUse<T>(Future<T> Function() fn) async {
  const inUse = {
    ERROR_ACCESS_DENIED,
    ERROR_SHARING_VIOLATION,
    ERROR_LOCK_VIOLATION,
  };
  for (var delay = 10;; delay *= 2) {
    try {
      return await fn();
    } on FileSystemException catch (e) {
      if (delay > 320 || !inUse.contains(e.osError?.errorCode)) {
        rethrow;
      }
    }
    await Future<void>.delayed(Duration(milliseconds: delay));
  }
}

/// The file name used to store encrypted JSON data.
///
/// This constant is exposed for testing purposes.
@visibleForTesting
const String encryptedJsonFileName = 'flutter_secure_storage.dat';

/// A `MapStorage` implementation that uses DPAPI (Data Protection API) for
/// encryption and stores data in a JSON file on disk.
///
/// This implementation is specific to Windows platforms.
@visibleForTesting
class DpapiJsonFileMapStorage extends MapStorage {
  /// Creates an instance of `DpapiJsonFileMapStorage`.
  DpapiJsonFileMapStorage({this.lockTimeout = const Duration(seconds: 10)});

  /// How long to wait for another isolate or process to finish its operation.
  final Duration lockTimeout;

  /// Retrieves the path to the encrypted JSON file used for storage.
  ///
  /// This method constructs the file path based on the application's support
  /// directory.
  Future<String> _getJsonFilePath() async {
    final appDataDirectory = await getApplicationSupportDirectory();

    return path.normalize(
      path.join(
        appDataDirectory.path,
        encryptedJsonFileName,
      ),
    );
  }

  /// Retrieves the encrypted JSON file used for storage.
  ///
  /// Versions up to 4.2.2 used a lowercased path. That is another directory
  /// when lowercasing changes more than the case (Turkish \u0130), so a file
  /// that is only there stays in use.
  Future<File> _getJsonFile() async {
    final jsonFilePath = await _getJsonFilePath();
    final file = File(jsonFilePath);
    final lowercased = File(path.canonicalize(jsonFilePath));
    return !file.existsSync() && lowercased.existsSync() ? lowercased : file;
  }

  @override
  Future<T> synchronized<T>(Future<T> Function() fn) async {
    final file = File('${await _getJsonFilePath()}.lock');
    await file.parent.create(recursive: true);
    final lockFile =
        await _retryWhileInUse(() => file.open(mode: FileMode.append));
    try {
      final waited = Stopwatch()..start();
      while (true) {
        try {
          await lockFile.lock();
          break;
        } on FileSystemException catch (e) {
          // Don't use a blocking lock: it can't be given up.
          if (e.osError?.errorCode != ERROR_LOCK_VIOLATION ||
              waited.elapsed >= lockTimeout) {
            rethrow;
          }
        }
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      try {
        return await fn();
      } finally {
        await lockFile.unlock();
      }
    } finally {
      await lockFile.close();
    }
  }

  @override
  FutureOr<Map<String, String>> load(Map<String, String> options) async {
    final file = await _getJsonFile();

    late final Uint8List encryptedText;
    try {
      encryptedText = await _retryWhileInUse(file.readAsBytes);
    } on FileSystemException catch (e) {
      if (_isNotFound(e)) {
        return {};
      }
      // Never report a file that can't be read as empty: the next save would
      // replace it.
      rethrow;
    }

    late final String plainText;
    try {
      plainText = using((alloc) {
        final pEncryptedText = alloc<Uint8>(encryptedText.length);
        pEncryptedText
            .asTypedList(encryptedText.length)
            .setAll(0, encryptedText);

        // Specify size of the struct explicitly.
        final encryptedTextBlob =
            alloc.allocate<CRYPT_INTEGER_BLOB>(sizeOf<CRYPT_INTEGER_BLOB>());
        encryptedTextBlob.ref.cbData = encryptedText.length;
        encryptedTextBlob.ref.pbData = pEncryptedText;

        // Specify size of the struct explicitly.
        final plainTextBlob =
            alloc.allocate<CRYPT_INTEGER_BLOB>(sizeOf<CRYPT_INTEGER_BLOB>());
        final Win32Result(value: isUnprotected, error: unprotectError) =
            CryptUnprotectData(
          encryptedTextBlob,
          null,
          null,
          null,
          0,
          plainTextBlob,
        );
        if (!isUnprotected) {
          throw WindowsException(
            unprotectError.toHRESULT(),
            message: 'Failure on CryptUnprotectData()',
          );
        }

        if (plainTextBlob.ref.pbData.address == NULL) {
          throw WindowsException(
            ERROR_OUTOFMEMORY.toHRESULT(),
            message: 'Failure on CryptUnprotectData()',
          );
        }

        try {
          return utf8.decoder.convert(
            plainTextBlob.ref.pbData.asTypedList(plainTextBlob.ref.cbData),
          );
        } finally {
          if (plainTextBlob.ref.pbData.address != NULL) {
            final Win32Result(value: localFreeResult, error: localFreeError) =
                LocalFree(HLOCAL(plainTextBlob.ref.pbData.cast()));
            if (!localFreeResult.isNull) {
              debugPrint(
                'load: Failed to LocalFree with: '
                '${localFreeError.toHRESULT().toHexString()}',
              );
            }
          }
        }
      });
    } on FormatException catch (e) {
      // Don't rethrow: its source is the decrypted data, already freed here.
      debugPrint('Failed to decode data. File: ${file.path}');
      throw FormatException('Data is not valid UTF-8.', null, e.offset);
    } on WindowsException catch (e) {
      debugPrint('Failed to decrypt data: $e File: ${file.path}');
      rethrow;
    }

    final dynamic decoded;
    try {
      decoded = jsonDecode(plainText);
    } on FormatException catch (e) {
      // Don't print the exception: it contains the decrypted text.
      debugPrint('Failed to parse JSON. File: ${file.path}');
      throw FormatException('JSON is malformed.', null, e.offset);
    }

    if (decoded is! Map) {
      debugPrint('Failed to parse JSON: Not an object. File: ${file.path}');
      throw const FormatException('JSON is not an object.');
    }

    return {
      for (final e
          in decoded.entries.where((x) => x.key is String && x.value is String))
        e.key as String: e.value as String,
    };
  }

  @override
  FutureOr<void> save(
    Map<String, String> data,
    Map<String, String> options,
  ) async {
    final file = await _getJsonFile();
    final json = jsonEncode(data);
    final plainText = utf8.encode(json);

    await using<FutureOr<void>>((alloc) async {
      final pPlainText = alloc<Uint8>(plainText.length);
      pPlainText.asTypedList(plainText.length).setAll(0, plainText);

      // Specify size of the struct explicitly.
      final plainTextBlob =
          alloc.allocate<CRYPT_INTEGER_BLOB>(sizeOf<CRYPT_INTEGER_BLOB>());
      plainTextBlob.ref.cbData = plainText.length;
      plainTextBlob.ref.pbData = pPlainText;

      // Specify size of the struct explicitly.
      final encryptedTextBlob =
          alloc.allocate<CRYPT_INTEGER_BLOB>(sizeOf<CRYPT_INTEGER_BLOB>());
      final Win32Result(value: isProtected, error: protectError) =
          CryptProtectData(
        plainTextBlob,
        null,
        null,
        null,
        0,
        encryptedTextBlob,
      );
      if (!isProtected) {
        throw WindowsException(
          protectError.toHRESULT(),
          message: 'Failure on CryptProtectData()',
        );
      }

      if (encryptedTextBlob.ref.pbData.address == NULL) {
        throw WindowsException(
          ERROR_OUTOFMEMORY.toHRESULT(),
          message: 'Failure on CryptProtectData()',
        );
      }

      try {
        final encryptedText = encryptedTextBlob.ref.pbData
            .asTypedList(encryptedTextBlob.ref.cbData);

        // Replace the file in one step, so that a crash can't leave a
        // truncated one.
        final tempFile = File('${file.path}.tmp');
        await _retryWhileInUse(() async {
          await tempFile.create(recursive: true);
          await tempFile.writeAsBytes(encryptedText, flush: true);
          await tempFile.rename(file.path);
        });
      } finally {
        if (encryptedTextBlob.ref.pbData.address != NULL) {
          final Win32Result(value: localFreeResult, error: localFreeError) =
              LocalFree(HLOCAL(encryptedTextBlob.ref.pbData.cast()));
          if (!localFreeResult.isNull) {
            debugPrint(
              'save: Failed to LocalFree with: '
              '${localFreeError.toHRESULT().toHexString()}',
            );
          }
        }
      }
    });
  }

  @override
  FutureOr<void> setAside(Map<String, String> options) async {
    final file = await _getJsonFile();
    var target = File('${file.path}.corrupt');
    for (var i = 1; target.existsSync(); i++) {
      target = File('${file.path}.corrupt.$i');
    }
    debugPrint('Moving damaged file to: ${target.path}');
    await _retryWhileInUse(() => file.rename(target.path));
  }

  @override
  FutureOr<void> clear(Map<String, String> options) async {
    final jsonFilePath = await _getJsonFilePath();
    // The lowercased path is usually the same file, see _getJsonFile().
    for (final filePath in {jsonFilePath, path.canonicalize(jsonFilePath)}) {
      await _delete(File(filePath));
      await _delete(File('$filePath.tmp'));
      await _delete(File('$filePath.corrupt'));
      for (var i = 1; File('$filePath.corrupt.$i').existsSync(); i++) {
        await _delete(File('$filePath.corrupt.$i'));
      }
    }
  }

  Future<void> _delete(File file) async {
    try {
      await _retryWhileInUse(file.delete);
    } on FileSystemException catch (e) {
      if (!_isNotFound(e)) {
        rethrow;
      }
    }
  }
}
