import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:enhanced_secure_storage_platform_interface/enhanced_secure_storage_platform_interface.dart';
import 'package:enhanced_secure_storage_windows/src/enhanced_secure_storage_windows_ffi.dart'
    as ffi;
import 'package:enhanced_secure_storage_windows/src/enhanced_secure_storage_windows_ffi.dart';
import 'package:enhanced_secure_storage_windows/src/enhanced_secure_storage_windows_stub.dart'
    as stub;
import 'package:ffi/ffi.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';
import 'package:path_provider_platform_interface/path_provider_platform_interface.dart';
import 'package:path_provider_windows/path_provider_windows.dart';
import 'package:win32/win32.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  // Register the Windows path_provider FFI implementation so that
  // getApplicationSupportDirectory() works in flutter test without a
  // full app plugin registrant.
  PathProviderPlatform.instance = PathProviderWindows();

  FutureOr<void> cleanUpFiles() async {
    // Clean up current & legacy files.
    final directory = await getApplicationSupportDirectory();
    if (directory.existsSync()) {
      directory
          .listSync(followLinks: false)
          .whereType<File>()
          .where(
            (f) =>
                path.basename(f.path).startsWith(encryptedJsonFileName) ||
                f.path.endsWith('.secure'),
          )
          .forEach((f) => f.deleteSync());
    }
  }

  setUpAll(() async {
    await cleanUpFiles();
  });

  tearDown(() async {
    await cleanUpFiles();
  });

  group('Basic test cases', () {
    FlutterSecureStoragePlatform createTarget() {
      TestWidgetsFlutterBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
        const MethodChannel('io.github.hamzashewa/enhanced_secure_storage'),
        (methodCall) async {
          assert(false, 'MethodChanel is called.');
          return null;
        },
      );
      return ffi.EnhancedSecureStorageWindows();
    }

    Map<String, String> createOptions() =>
        {'useBackwardCompatibility': 'false'};

    test(
      'readAll - empty',
      () => withFfi(() async {
        final target = createTarget();
        final options = createOptions();
        final result = await target.readAll(options: options);
        expect(result, isEmpty);
      }),
    );

    test(
      'readAll - 1 entries',
      () => withFfi(() async {
        final target = createTarget();
        final options = createOptions();
        const key = 'KEY';
        const value = 'VALUE';
        await target.write(key: key, value: value, options: options);
        final result = await target.readAll(options: options);
        expect(result.length, 1);
        expect(result[key], value);
      }),
    );

    test(
      'readAll - 2 entries',
      () => withFfi(() async {
        final target = createTarget();
        final options = createOptions();
        const key1 = 'KEY1';
        const value1 = 'VALUE1';
        const key2 = 'KEY2';
        const value2 = 'VALUE2';
        await target.write(key: key1, value: value1, options: options);
        await target.write(key: key2, value: value2, options: options);
        final result = await target.readAll(options: options);
        expect(result.length, 2);
        expect(result[key1], value1);
        expect(result[key2], value2);
      }),
    );

    test(
      'read - exists',
      () => withFfi(() async {
        final target = createTarget();
        final options = createOptions();
        const key = 'KEY';
        const value = 'VALUE';
        await target.write(key: key, value: value, options: options);
        final result = await target.read(key: key, options: options);
        expect(result, isNotNull);
        expect(result, value);
      }),
    );

    test(
      'read - does not exist',
      () => withFfi(() async {
        final target = createTarget();
        final options = createOptions();
        const key = 'KEY';
        final result = await target.read(key: key, options: options);
        expect(result, isNull);
      }),
    );

    test(
      'containsKey - exists',
      () => withFfi(() async {
        final target = createTarget();
        final options = createOptions();
        const key = 'KEY';
        const value = 'VALUE';
        await target.write(key: key, value: value, options: options);
        expect(
          await target.containsKey(key: key, options: options),
          isTrue,
        );
      }),
    );

    test(
      'containsKey - does not exist',
      () => withFfi(() async {
        final target = createTarget();
        final options = createOptions();
        const key = 'KEY';
        expect(
          await target.containsKey(key: key, options: options),
          isFalse,
        );
      }),
    );

    test(
      'write - new',
      () => withFfi(() async {
        // Just checking file was created. Its contents should be tested via
        // "read" test.

        final target = createTarget();
        final options = createOptions();
        const key = 'KEY';
        const value = 'VALUE';
        await target.write(key: key, value: value, options: options);

        final directory = await getApplicationSupportDirectory();
        final file = File(path.join(directory.path, encryptedJsonFileName));
        expect(file.existsSync(), isTrue);
        expect(file.statSync().size, greaterThan(0));
        // May be encrypted
        final content = file.readAsBytesSync();
        expect(
          content,
          isNot(
            Uint8List.fromList(
              utf8.encode('{"$key":"$value"}'),
            ),
          ),
        );
        try {
          final map = jsonDecode(utf8.decode(content));
          if (map is! Map || map[key] != value) {
            throw const FormatException('might be encrypted');
          }

          fail('might not be encrypted');
        } on FormatException catch (_) {
          // OK
        }
      }),
    );

    test(
      'write - overwrite',
      () => withFfi(() async {
        final target = createTarget();
        final options = createOptions();
        const key = 'KEY';
        const value1 = 'VALUE1';
        const value2 = 'VALUE2';
        await target.write(key: key, value: value1, options: options);
        await target.write(key: key, value: value2, options: options);

        final result = await target.read(key: key, options: options);
        expect(result, isNotNull);
        expect(result, value2);

        final results = await target.readAll(options: options);
        expect(results.length, 1);
        expect(results[key], value2);
      }),
    );

    test(
      'delete - exists',
      () => withFfi(() async {
        final target = createTarget();
        final options = createOptions();
        const key = 'KEY';
        const value = 'VALUE';
        await target.write(key: key, value: value, options: options);
        expect(
          await target.containsKey(key: key, options: options),
          isTrue,
        );

        await target.delete(key: key, options: options);
        expect(
          await target.containsKey(key: key, options: options),
          isFalse,
        );
      }),
    );

    test(
      'delete - does not exist',
      () => withFfi(() async {
        final target = createTarget();
        final options = createOptions();
        const key = 'KEY';
        expect(
          await target.containsKey(key: key, options: options),
          isFalse,
        );

        await target.delete(key: key, options: options);

        expect(
          await target.containsKey(key: key, options: options),
          isFalse,
        );
      }),
    );

    test(
      'deleteAll - empty',
      () => withFfi(() async {
        final target = createTarget();
        final options = createOptions();
        await target.deleteAll(options: options);
        expect(
          await target.readAll(options: options),
          isEmpty,
        );
      }),
    );

    test(
      'deleteAll - 1 entries',
      () => withFfi(() async {
        final target = createTarget();
        final options = createOptions();
        const key = 'KEY';
        const value = 'VALUE';
        await target.write(key: key, value: value, options: options);
        await target.deleteAll(options: options);
        expect(
          await target.readAll(options: options),
          isEmpty,
        );
      }),
    );

    test(
      'deleteAll - 2 entries',
      () => withFfi(() async {
        final target = createTarget();
        final options = createOptions();
        const key1 = 'KEY1';
        const value1 = 'VALUE1';
        const key2 = 'KEY2';
        const value2 = 'VALUE2';
        await target.write(key: key1, value: value1, options: options);
        await target.write(key: key2, value: value2, options: options);
        await target.deleteAll(options: options);
        expect(
          await target.readAll(options: options),
          isEmpty,
        );
      }),
    );

    test(
      'concurrent writes preserve all entries',
      () => withFfi(() async {
        // Without a lock the read-modify-write sequences interleave: every
        // concurrent write loads the same snapshot, sets its key, and saves,
        // so only the last save survives and all other keys are lost.
        final target = createTarget();
        final options = createOptions();

        const count = 10;
        await Future.wait([
          for (var i = 0; i < count; i++)
            target.write(key: 'KEY_$i', value: 'VALUE_$i', options: options),
        ]);

        final result = await target.readAll(options: options);
        expect(result.length, count);
        for (var i = 0; i < count; i++) {
          expect(result['KEY_$i'], 'VALUE_$i');
        }
      }),
    );

    test(
      'concurrent deleteAll and writes do not corrupt storage',
      () => withFfi(() async {
        // deleteAll without a lock races with writes: clear() deletes the file
        // while a concurrent write still has it open, producing
        // PathAccessException.
        final target = createTarget();
        final options = createOptions();

        await Future.wait([
          target.deleteAll(options: options),
          for (var i = 0; i < 5; i++)
            target.write(key: 'KEY_$i', value: 'VALUE_$i', options: options),
        ]);

        // Storage must be in a consistent, readable state after the race.
        await expectLater(
          target.readAll(options: options),
          completes,
        );
      }),
    );

    test(
      'concurrent containsKey and writes return consistent results',
      () => withFfi(() async {
        // containsKey without a lock loads the file while a concurrent write
        // is mid-save, potentially reading a partially written file.
        final target = createTarget();
        final options = createOptions();

        await target.write(key: 'EXISTING', value: 'v', options: options);

        await Future.wait([
          for (var i = 0; i < 5; i++)
            target.write(key: 'KEY_$i', value: 'VALUE_$i', options: options),
          for (var i = 0; i < 5; i++)
            target.containsKey(key: 'EXISTING', options: options),
        ]);

        // All writes must have completed and storage must be readable.
        final result = await target.readAll(options: options);
        expect(result['EXISTING'], 'v');
        for (var i = 0; i < 5; i++) {
          expect(result['KEY_$i'], 'VALUE_$i');
        }
      }),
    );
  });

  // These cases depend on 'Basic cases' are passed corrrectly.
  // Just test backward compatibility logics.
  group('Backwards compatibilty cases', () {
    FlutterSecureStoragePlatform createTarget(
      Future<Object?> Function(MethodCall) handler,
    ) {
      TestWidgetsFlutterBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
        const MethodChannel('io.github.hamzashewa/enhanced_secure_storage'),
        handler,
      );
      return ffi.createEnhancedSecureStorageWindows(
        MethodChannelFlutterSecureStorage(),
        ffi.DpapiJsonFileMapStorage(),
      );
    }

    Map<String, String> createOptions() => {'useBackwardCompatibility': 'true'};

    test(
      'readAll - empty, empty',
      () => withFfi(() async {
        var readAllCalled = 0;
        var deleteAllCalled = 0;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'readAll':
              readAllCalled++;
              return <String, String>{};
            case 'deleteAll':
              deleteAllCalled++;
              return null;
            default:
              fail('Unexpected method call: ${call.method}');
          }
        });
        final options = createOptions();
        final result = await target.readAll(options: options);
        expect(result, isEmpty);
        expect(readAllCalled, 1);
        expect(deleteAllCalled, 0);
      }),
    );
    test(
      'readAll - 1 entry, 1 entry, different keys',
      () => withFfi(() async {
        const newKey = 'KEY1';
        const newValue = 'VALUE1';
        const oldKey = 'KEY2';
        const oldValue = 'VALUE2';

        var readAllCalled = 0;
        final migrated = <Object?>[];
        var onInit = true;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'readAll':
              readAllCalled++;
              return migrated.isNotEmpty ? {} : {oldKey: oldValue};
            case 'delete':
              if (!onInit) {
                migrated.add((call.arguments as Map<Object?, Object?>)['key']);
              }
              return null;
          }
          fail('Unexpected method call: ${call.method}');
        });
        final options = createOptions();
        await target.write(key: newKey, value: newValue, options: options);
        onInit = false;
        final result1 = await target.readAll(options: options);
        expect(result1.length, 2);
        expect(result1[oldKey], oldValue);
        expect(result1[newKey], newValue);
        expect(readAllCalled, 1);
        expect(migrated, [oldKey]);

        final result2 = await target.readAll(options: options);
        expect(result2.length, 2);
        expect(result2[oldKey], oldValue);
        expect(result2[newKey], newValue);
        expect(readAllCalled, 2);
        expect(migrated, [oldKey]);
      }),
    );

    test(
      'readAll - 1 entry, 1 entry, same keys',
      () => withFfi(() async {
        const newKey = 'KEY';
        const newValue = 'VALUE1';
        const oldKey = newKey;
        const oldValue = 'VALUE2';

        var readAllCalled = 0;
        final migrated = <Object?>[];
        var onInit = true;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'readAll':
              readAllCalled++;
              return migrated.isNotEmpty ? {} : {oldKey: oldValue};
            case 'delete':
              if (!onInit) {
                migrated.add((call.arguments as Map<Object?, Object?>)['key']);
              }
              return null;
          }
          fail('Unexpected method call: ${call.method}');
        });
        final options = createOptions();
        await target.write(key: newKey, value: newValue, options: options);
        onInit = false;
        final result1 = await target.readAll(options: options);
        expect(result1.length, 1);
        expect(result1[oldKey], newValue);
        expect(result1[newKey], newValue);
        expect(readAllCalled, 1);
        expect(migrated, [oldKey]);

        final result2 = await target.readAll(options: options);
        expect(result2.length, 1);
        expect(result1[oldKey], newValue);
        expect(result1[newKey], newValue);
        expect(readAllCalled, 2);
        expect(migrated, [oldKey]);
      }),
    );

    test(
      'readAll - empty, 1entry',
      () => withFfi(() async {
        const oldKey = 'KEY';
        const oldValue = 'VALUE2';

        var readCalled = 0;
        var readAllCalled = 0;
        var deleteCalled = 0;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'read':
              readCalled++;
              return deleteCalled > 0
                  ? null
                  : (call.arguments as Map<Object?, Object?>)['key'] == oldKey
                      ? oldValue
                      : null;
            case 'readAll':
              readAllCalled++;
              return deleteCalled > 0 ? {} : {oldKey: oldValue};
            case 'delete':
              deleteCalled++;
              return null;
            default:
              fail('Unexpected method call: ${call.method}');
          }
        });

        final options = createOptions();
        final result1 = await target.readAll(options: options);
        expect(result1.length, 1);
        expect(result1[oldKey], oldValue);
        expect(readCalled, 0);
        expect(readAllCalled, 1);
        expect(deleteCalled, 1);

        final result2 = await target.readAll(options: options);
        expect(result2.length, 1);
        expect(result2[oldKey], oldValue);
        expect(readCalled, 0);
        expect(readAllCalled, 2);
        expect(deleteCalled, 1);

        final result3 = await target.read(key: oldKey, options: options);
        expect(result3, oldValue);
        // auto-migrated
        expect(readCalled, 0);
        expect(readAllCalled, 2);
        expect(deleteCalled, 2);
      }),
    );

    test(
      'readAll - 1entry, empty',
      () => withFfi(() async {
        const newKey = 'KEY';
        const newValue = 'VALUE1';

        var readAllCalled = 0;
        final migrated = <Object?>[];
        var onInit = true;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'readAll':
              readAllCalled++;
              return <String, String>{};
            case 'delete':
              if (!onInit) {
                migrated.add((call.arguments as Map<Object?, Object?>)['key']);
              }
              return null;
          }
          fail('Unexpected method call: ${call.method}');
        });
        final options = createOptions();
        await target.write(key: newKey, value: newValue, options: options);
        onInit = false;
        final result1 = await target.readAll(options: options);
        expect(result1.length, 1);
        expect(result1[newKey], newValue);
        expect(readAllCalled, 1);
        expect(migrated, isEmpty);

        final result2 = await target.readAll(options: options);
        expect(result2.length, 1);
        expect(result1[newKey], newValue);
        expect(readAllCalled, 2);
        expect(migrated, isEmpty);
      }),
    );

    test(
      'readAll - 2 entries, 2 entries, same keys and diffrent keys',
      () => withFfi(() async {
        const newKey1 = 'KEY1';
        const newValue1 = 'VALUE1';
        const newKey2 = 'KEY2';
        const newValue2 = 'VALUE2';
        const oldKey1 = 'KEY3';
        const oldValue1 = 'VALUE3';
        const oldKey2 = newKey1;
        const oldValue2 = 'VALUE4';

        var readAllCalled = 0;
        final migrated = <Object?>[];
        var onInit = true;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'readAll':
              readAllCalled++;
              return migrated.isNotEmpty
                  ? {}
                  : {oldKey1: oldValue1, oldKey2: oldValue2};
            case 'delete':
              if (!onInit) {
                migrated.add((call.arguments as Map<Object?, Object?>)['key']);
              }
              return null;
          }
          fail('Unexpected method call: ${call.method}');
        });
        final options = createOptions();
        await target.write(key: newKey1, value: newValue1, options: options);
        await target.write(key: newKey2, value: newValue2, options: options);
        onInit = false;
        final result1 = await target.readAll(options: options);
        expect(result1.length, 3);
        expect(result1[newKey1], newValue1);
        expect(result1[newKey2], newValue2);
        expect(result1[oldKey1], oldValue1);
        expect(result1[oldKey2], newValue1);
        expect(readAllCalled, 1);
        expect(migrated, [oldKey1, oldKey2]);

        final result2 = await target.readAll(options: options);
        expect(result2.length, 3);
        expect(result1[newKey1], newValue1);
        expect(result1[newKey2], newValue2);
        expect(result1[oldKey1], oldValue1);
        expect(result1[oldKey2], newValue1);
        expect(readAllCalled, 2);
        expect(migrated, [oldKey1, oldKey2]);
      }),
    );

    test(
      'read - exists, exists',
      () => withFfi(() async {
        const key = 'KEY';
        const newValue = 'VALUE1';
        const oldValue = 'VALUE2';

        var readCalled = 0;
        var deleteCalled = 0;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'read':
              readCalled++;
              return deleteCalled > 0 ? null : {key: oldValue};
            case 'delete':
              deleteCalled++;
              return null;
            default:
              fail('Unexpected method call: ${call.method}');
          }
        });
        final options = createOptions();
        await target.write(key: key, value: newValue, options: options);
        expect(deleteCalled, 1);
        final result1 = await target.read(key: key, options: options);
        expect(result1, newValue);
        expect(readCalled, 0);
        expect(deleteCalled, 2);

        final result2 = await target.read(key: key, options: options);
        expect(result2, newValue);
        expect(readCalled, 0);
        expect(deleteCalled, 3);
      }),
    );

    test(
      'read - does not exist, exists',
      () => withFfi(() async {
        const key = 'KEY';
        const value = 'VALUE';

        var readCalled = 0;
        var deleteCalled = 0;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'read':
              readCalled++;
              return deleteCalled > 0 ? null : value;
            case 'delete':
              deleteCalled++;
              return null;
            default:
              fail('Unexpected method call: ${call.method}');
          }
        });
        final options = createOptions();
        final result1 = await target.read(key: key, options: options);
        expect(result1, value);
        expect(readCalled, 1);
        expect(deleteCalled, 1);

        final result2 = await target.read(key: key, options: options);
        expect(result2, value);
        expect(readCalled, 1);
        expect(deleteCalled, 2);
      }),
    );

    test(
      'read - exists, does not exist',
      () => withFfi(() async {
        const key = 'KEY';
        const value = 'VALUE';

        var readCalled = 0;
        var deleteCalled = 0;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'read':
              readCalled++;
              return null;
            case 'delete':
              deleteCalled++;
              return null;
            default:
              fail('Unexpected method call: ${call.method}');
          }
        });
        final options = createOptions();
        await target.write(key: key, value: value, options: options);
        expect(deleteCalled, 1);

        final result1 = await target.read(key: key, options: options);
        expect(result1, value);
        expect(readCalled, 0);
        expect(deleteCalled, 2);

        final result2 = await target.read(key: key, options: options);
        expect(result2, value);
        expect(readCalled, 0);
        expect(deleteCalled, 3);
      }),
    );

    test(
      'read - does not exist, does not exist',
      () => withFfi(() async {
        const key = 'KEY';

        var readCalled = 0;
        var deleteCalled = 0;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'read':
              readCalled++;
              return null;
            case 'delete':
              deleteCalled++;
              return null;
            default:
              fail('Unexpected method call: ${call.method}');
          }
        });
        final options = createOptions();

        final result1 = await target.read(key: key, options: options);
        expect(result1, isNull);
        expect(readCalled, 1);
        expect(deleteCalled, 0);

        final result2 = await target.read(key: key, options: options);
        expect(result2, isNull);
        expect(readCalled, 2);
        expect(deleteCalled, 0);
      }),
    );

    test(
      'read - a legacy error is reported and deletes nothing',
      () => withFfi(() async {
        final calls = <String>[];
        final target = createTarget((call) async {
          calls.add(call.method);
          throw PlatformException(code: 'legacy', message: call.method);
        });
        final options = createOptions();
        await expectLater(
          target.read(key: 'KEY', options: options),
          throwsA(isA<PlatformException>()),
        );
        await expectLater(
          target.readAll(options: options),
          throwsA(isA<PlatformException>()),
        );
        expect(calls, ['read', 'readAll']);
      }),
    );

    test(
      'containsKey - exists, exists',
      () => withFfi(() async {
        const key = 'KEY';
        const newValue = 'VALUE1';

        var containsKeyCalled = 0;
        var deleteCalled = 0;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'containsKey':
              containsKeyCalled++;
              return deleteCalled > 0 &&
                  (call.arguments as Map<Object?, Object?>)['key'] == key;
            case 'delete':
              deleteCalled++;
              return null;
            default:
              fail('Unexpected method call: ${call.method}');
          }
        });
        final options = createOptions();
        await target.write(key: key, value: newValue, options: options);
        expect(deleteCalled, 1);
        expect(
          await target.containsKey(key: key, options: options),
          isTrue,
        );
        expect(containsKeyCalled, 0);
        expect(deleteCalled, 1);

        expect(
          await target.containsKey(key: key, options: options),
          isTrue,
        );
        expect(containsKeyCalled, 0);
        expect(deleteCalled, 1);
      }),
    );

    test(
      'containsKey - does not exist, exists',
      () => withFfi(() async {
        const key = 'KEY';

        var containsKeyCalled = 0;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'containsKey':
              containsKeyCalled++;
              return (call.arguments as Map<Object?, Object?>)['key'] == key;
            default:
              fail('Unexpected method call: ${call.method}');
          }
        });
        final options = createOptions();
        expect(
          await target.containsKey(key: key, options: options),
          isTrue,
        );
        expect(containsKeyCalled, 1);

        expect(
          await target.containsKey(key: key, options: options),
          isTrue,
        );
        expect(containsKeyCalled, 2);
      }),
    );

    test(
      'containsKey - exists, does not exist',
      () => withFfi(() async {
        const key = 'KEY';
        const newValue = 'VALUE1';

        var containsKeyCalled = 0;
        var onInit = true;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'containsKey':
              containsKeyCalled++;
              return false;
            case 'delete':
              if (onInit) {
                return null;
              }
          }
          fail('Unexpected method call: ${call.method}');
        });
        final options = createOptions();
        await target.write(key: key, value: newValue, options: options);
        onInit = false;
        expect(
          await target.containsKey(key: key, options: options),
          isTrue,
        );
        expect(containsKeyCalled, 0);

        expect(
          await target.containsKey(key: key, options: options),
          isTrue,
        );
        expect(containsKeyCalled, 0);
      }),
    );

    test(
      'containsKey - does not exist, does not exist',
      () => withFfi(() async {
        const key = 'KEY';

        var containsKeyCalled = 0;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'containsKey':
              containsKeyCalled++;
              return false;
            default:
              fail('Unexpected method call: ${call.method}');
          }
        });
        final options = createOptions();
        expect(
          await target.containsKey(key: key, options: options),
          isFalse,
        );
        expect(containsKeyCalled, 1);

        expect(
          await target.containsKey(key: key, options: options),
          isFalse,
        );
        expect(containsKeyCalled, 2);
      }),
    );

    test(
      'write - new',
      () async {
        const key = 'KEY';
        const value = 'VALUE';

        var deleteCalled = 0;
        final target = createTarget((call) async {
          if (call.method == 'delete') {
            deleteCalled++;
            return null;
          }

          fail('Unexpected method call: ${call.method}');
        });
        final options = createOptions();
        await target.write(key: key, value: value, options: options);
        expect(deleteCalled, 1);

        final result = await target.read(key: key, options: options);
        expect(result, value);
        expect(deleteCalled, 2);
      },
    );

    test(
      'write - overwrite',
      () async {
        const key = 'KEY';
        const value1 = 'VALUE1';
        const value2 = 'VALUE2';

        var deleteCalled = 0;
        final target = createTarget((call) async {
          if (call.method == 'delete') {
            deleteCalled++;
            return null;
          }

          fail('Unexpected method call: ${call.method}');
        });
        final options = createOptions();
        await target.write(key: key, value: value1, options: options);
        expect(deleteCalled, 1);
        await target.write(key: key, value: value2, options: options);
        expect(deleteCalled, 2);

        final result = await target.read(key: key, options: options);
        expect(result, value2);
        expect(deleteCalled, 3);
      },
    );

    test(
      'delete - exists, any',
      () => withFfi(() async {
        const key = 'KEY';
        const newValue = 'VALUE1';

        var deleteCalled = 0;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'delete':
              deleteCalled++;
              return null;
            default:
              fail('Unexpected method call: ${call.method}');
          }
        });
        final options = createOptions();
        await target.write(key: key, value: newValue, options: options);
        expect(deleteCalled, 1);
        await target.delete(key: key, options: options);
        expect(deleteCalled, 2);
      }),
    );

    test(
      'delete - does not exist, any',
      () => withFfi(() async {
        var deleteCalled = 0;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'delete':
              deleteCalled++;
              return null;
            default:
              fail('Unexpected method call: ${call.method}');
          }
        });
        final options = createOptions();
        await target.delete(key: 'KEY', options: options);
        expect(deleteCalled, 1);
      }),
    );

    test(
      'deleteAll - empty, any',
      () => withFfi(() async {
        var deleteAllCalled = 0;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'deleteAll':
              deleteAllCalled++;
              return null;
            default:
              fail('Unexpected method call: ${call.method}');
          }
        });
        final options = createOptions();
        await target.deleteAll(options: options);
        expect(deleteAllCalled, 1);
      }),
    );
    test(
      'deleteAll - 1 entry, any',
      () => withFfi(() async {
        const key = 'KEY';
        const newValue = 'VALUE1';

        var deleteAllCalled = 0;
        var onInit = true;
        final target = createTarget((call) async {
          switch (call.method) {
            case 'deleteAll':
              deleteAllCalled++;
              return null;
            case 'delete':
              if (onInit) {
                return null;
              }
          }
          fail('Unexpected method call: ${call.method}');
        });
        final options = createOptions();
        await target.write(key: key, value: newValue, options: options);
        onInit = false;
        await target.deleteAll(options: options);
        expect(deleteAllCalled, 1);
      }),
    );
  });

  group('Lock error isolation', () {
    test(
      'failed write does not poison subsequent writes',
      () => withFfi(() async {
        final realStorage = ffi.DpapiJsonFileMapStorage();

        // Wraps real storage and throws on the second load call.
        final faultyStorage = _FaultyMapStorage(
          realStorage,
          failOnLoadCall: 2,
        );

        final target = ffi.createEnhancedSecureStorageWindows(
          MethodChannelFlutterSecureStorage(),
          faultyStorage,
        );

        TestWidgetsFlutterBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
          const MethodChannel('io.github.hamzashewa/enhanced_secure_storage'),
          (call) async => null,
        );

        final options = {'useBackwardCompatibility': 'false'};

        await target.write(key: 'KEY1', value: 'VALUE1', options: options);

        await expectLater(
          target.write(key: 'KEY2', value: 'VALUE2', options: options),
          throwsA(isA<StateError>()),
        );

        // Lock must still be functional after the failure.
        await target.write(key: 'KEY3', value: 'VALUE3', options: options);

        final result = await target.readAll(options: options);
        expect(result['KEY1'], 'VALUE1');
        expect(result['KEY3'], 'VALUE3');
        expect(result.containsKey('KEY2'), isFalse);
      }),
    );
  });

  group('Stub does not work at all', () {
    test(
      'constructor',
      () async {
        expect(
          stub.EnhancedSecureStorageWindows.new,
          throwsAssertionError,
        );
      },
    );

    test(
      'registerWith throws AssertionError',
      () async {
        expect(
          stub.EnhancedSecureStorageWindows.registerWith,
          throwsAssertionError,
        );
      },
    );
  });

  group('Special charactors handling', () {
    FlutterSecureStoragePlatform createTarget() {
      TestWidgetsFlutterBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
        const MethodChannel('io.github.hamzashewa/enhanced_secure_storage'),
        (methodCall) async {
          switch (methodCall.method) {
            case 'read':
              return null;
            case 'readAll':
              return <String, String>{};
            case 'containsKey':
              return false;
            case 'write':
              fail('write on MethodChanel causes error for special chars.');
            case 'delete':
            case 'deleteAll':
              return null;
            default:
              fail('Unexpected method call: $methodCall');
          }
        },
      );
      return ffi.EnhancedSecureStorageWindows();
    }

    Map<String, String> createOptions() => {'useBackwardCompatibility': 'true'};

    Future<void> testSpecialCharactor(
      String key, {
      String? value,
    }) async {
      final target = createTarget();
      final options = createOptions();

      final realValue = value ?? DateTime.now().toIso8601String();

      await target.write(key: key, value: realValue, options: options);

      expect(await target.containsKey(key: key, options: options), isTrue);
      expect(await target.read(key: key, options: options), realValue);
      expect(await target.readAll(options: options), {key: realValue});
      await target.delete(key: key, options: options);
      expect(await target.containsKey(key: key, options: options), isFalse);
      expect(await target.read(key: key, options: options), isNull);
      expect(await target.readAll(options: options), isEmpty);

      await target.write(key: '$key#1', value: realValue, options: options);
      await target.write(key: '$key#2', value: realValue, options: options);

      expect(
        await target.containsKey(key: '$key#1', options: options),
        isTrue,
      );
      expect(
        await target.containsKey(key: '$key#2', options: options),
        isTrue,
      );
      await target.deleteAll(options: options);

      expect(
        await target.containsKey(key: '$key#1', options: options),
        isFalse,
      );
      expect(
        await target.containsKey(key: '$key#2', options: options),
        isFalse,
      );
    }

    test('URL', () => testSpecialCharactor('http://example.com'));
    test(
      'Long key',
      () => testSpecialCharactor(
        String.fromCharCodes(Iterable.generate(256, (_) => 65 /* 'A' */)),
      ),
    );
    test(
      'Empty key & value',
      () => testSpecialCharactor('', value: ''),
    );

    test('Only casing is differ', () async {
      final target = createTarget();
      final options = createOptions();
      const key1 = 'KEY';
      const key2 = 'key';
      const value1 = 'Value1';
      const value2 = 'Value2';

      await target.write(key: key1, value: value1, options: options);
      await target.write(key: key2, value: value2, options: options);
      final results = await target.readAll(options: options);
      expect(results.length, 2);
      expect(results[key1], value1);
      expect(results[key2], value2);

      expect(await target.read(key: key1, options: options), value1);
      expect(await target.read(key: key2, options: options), value2);
      expect(await target.containsKey(key: key1, options: options), isTrue);
      expect(await target.containsKey(key: key2, options: options), isTrue);

      await target.delete(key: key1, options: options);
      expect(await target.read(key: key1, options: options), isNull);
      expect(await target.read(key: key2, options: options), value2);
      expect(await target.containsKey(key: key1, options: options), isFalse);
      expect(await target.containsKey(key: key2, options: options), isTrue);

      await target.write(key: key2, value: value2, options: options);
      await target.deleteAll(options: options);
      expect(await target.read(key: key1, options: options), isNull);
      expect(await target.read(key: key2, options: options), isNull);
      expect(await target.containsKey(key: key1, options: options), isFalse);
      expect(await target.containsKey(key: key2, options: options), isFalse);
    });
  });

  group('FFI registerWith', () {
    test(
      'registerWith sets FlutterSecureStoragePlatform.instance',
      () => withFfi(() {
        ffi.EnhancedSecureStorageWindows.registerWith();
        expect(
          FlutterSecureStoragePlatform.instance,
          isA<ffi.EnhancedSecureStorageWindows>(),
        );
      }),
    );
  });

  group('DpapiJsonFileMapStorage error paths', () {
    Future<File> storageFile() async {
      final dir = await getApplicationSupportDirectory();
      return File(path.join(dir.path, encryptedJsonFileName));
    }

    test(
      'load - throws WindowsException for corrupted (non-DPAPI) file content',
      () => withFfi(() async {
        final file = await storageFile();
        try {
          await file.create(recursive: true);
          // Write raw garbage bytes — CryptUnprotectData will fail.
          await file.writeAsBytes(
            Uint8List.fromList([0x00, 0x01, 0x02, 0x03, 0x04]),
            flush: true,
          );

          final storage = DpapiJsonFileMapStorage();
          await expectLater(
            storage.load({}),
            throwsA(isA<WindowsException>()),
          );
          // The only copy must stay where it is.
          expect(file.existsSync(), isTrue);
        } finally {
          if (file.existsSync()) await file.delete();
        }
      }),
    );

    // The source would be the decrypted data.
    final throwsWithoutSource = throwsA(
      isA<FormatException>().having((e) => e.source, 'source', isNull),
    );

    test(
      'load - throws FormatException for DPAPI-encrypted invalid UTF-8 bytes',
      () => withFfi(() async {
        final file = await storageFile();
        try {
          await file.create(recursive: true);
          // Encrypt raw bytes that are not valid UTF-8 — CryptUnprotectData
          // decrypts them successfully, but utf8.decoder.convert throws.
          await file.writeAsBytes(
            _dpApiEncrypt(Uint8List.fromList([0xFF, 0xFE, 0x00])),
            flush: true,
          );

          final storage = DpapiJsonFileMapStorage();
          await expectLater(storage.load({}), throwsWithoutSource);
          // The only copy must stay where it is.
          expect(file.existsSync(), isTrue);
        } finally {
          if (file.existsSync()) await file.delete();
        }
      }),
    );

    test(
      'load - throws FormatException for DPAPI-encrypted invalid JSON',
      () => withFfi(() async {
        final file = await storageFile();
        try {
          await file.create(recursive: true);
          await file.writeAsBytes(
            _dpApiEncrypt(utf8.encode('not-valid-json')),
            flush: true,
          );

          final storage = DpapiJsonFileMapStorage();
          await expectLater(storage.load({}), throwsWithoutSource);
          // The only copy must stay where it is.
          expect(file.existsSync(), isTrue);
        } finally {
          if (file.existsSync()) await file.delete();
        }
      }),
    );

    test(
      'load - throws FormatException when JSON root is not a Map',
      () => withFfi(() async {
        final file = await storageFile();
        try {
          await file.create(recursive: true);
          // Encrypt a JSON array — decrypts fine but is not a Map.
          await file.writeAsBytes(
            _dpApiEncrypt(utf8.encode('[1, 2, 3]')),
            flush: true,
          );

          final storage = DpapiJsonFileMapStorage();
          await expectLater(storage.load({}), throwsFormatException);
          // The only copy must stay where it is.
          expect(file.existsSync(), isTrue);
        } finally {
          if (file.existsSync()) await file.delete();
        }
      }),
    );
  });

  group('Files that are in use, damaged or shared', () {
    const options = {'useBackwardCompatibility': 'false'};
    late File file;

    setUp(() async {
      final dir = await getApplicationSupportDirectory();
      file = File(path.join(dir.path, encryptedJsonFileName));
    });

    Future<void> writeBytes(List<int> bytes) async {
      await file.create(recursive: true);
      await file.writeAsBytes(bytes, flush: true);
    }

    test(
      'a file that is in use is not reported as empty or replaced',
      () => withFfi(() async {
        final target = ffi.EnhancedSecureStorageWindows();
        await target.write(key: 'KEY', value: 'VALUE', options: options);

        final release = _lockExclusively(file);
        try {
          await expectLater(
            target.read(key: 'KEY', options: options),
            throwsA(isA<FileSystemException>()),
          );
          await expectLater(
            target.write(key: 'KEY2', value: 'VALUE2', options: options),
            throwsA(isA<FileSystemException>()),
          );
        } finally {
          release();
        }

        expect(await target.readAll(options: options), {'KEY': 'VALUE'});
      }),
    );

    test(
      'waits for a file that is in use for a moment',
      () => withFfi(() async {
        final target = ffi.EnhancedSecureStorageWindows();
        await target.write(key: 'KEY', value: 'VALUE', options: options);

        Timer(const Duration(milliseconds: 100), _lockExclusively(file));
        expect(await target.read(key: 'KEY', options: options), 'VALUE');

        Timer(const Duration(milliseconds: 100), _lockExclusively(file));
        await target.write(key: 'KEY2', value: 'VALUE2', options: options);
        expect(
          await target.readAll(options: options),
          {'KEY': 'VALUE', 'KEY2': 'VALUE2'},
        );
      }),
    );

    test(
      'deleteAll reports a file that it could not delete',
      () => withFfi(() async {
        final target = ffi.EnhancedSecureStorageWindows();
        await target.write(key: 'KEY', value: 'VALUE', options: options);

        final release = _lockExclusively(file);
        try {
          await expectLater(
            target.deleteAll(options: options),
            throwsA(isA<FileSystemException>()),
          );
        } finally {
          release();
        }

        await target.deleteAll(options: options);
        expect(file.existsSync(), isFalse);
      }),
    );

    test(
      'write to a read-only file fails and does not block later calls',
      () => withFfi(() async {
        final target = ffi.EnhancedSecureStorageWindows();
        await target.write(key: 'KEY', value: 'VALUE', options: options);

        _setReadOnly(file, readOnly: true);
        try {
          await expectLater(
            target.write(key: 'KEY', value: 'NEW', options: options),
            throwsA(isA<FileSystemException>()),
          );
          expect(await target.read(key: 'KEY', options: options), 'VALUE');
        } finally {
          _setReadOnly(file, readOnly: false);
        }

        await target.write(key: 'KEY', value: 'NEW', options: options);
        expect(await target.read(key: 'KEY', options: options), 'NEW');
      }),
      timeout: const Timeout(Duration(seconds: 15)),
    );

    test(
      'write never changes the existing file in place',
      () => withFfi(() async {
        final target = ffi.EnhancedSecureStorageWindows();
        await target.write(key: 'KEY', value: 'VALUE', options: options);
        final before = file.readAsBytesSync();

        // A second name for the same contents shows what happens to them.
        final link = File('${file.path}.link');
        Process.runSync('cmd', ['/c', 'mklink', '/H', link.path, file.path]);
        expect(link.readAsBytesSync(), before);

        await target.write(key: 'KEY', value: 'NEW', options: options);
        expect(link.readAsBytesSync(), before);
        expect(await target.read(key: 'KEY', options: options), 'NEW');
        expect(File('${file.path}.tmp').existsSync(), isFalse);
      }),
    );

    for (final MapEntry(key: name, value: createBytes) in {
      'empty': () => <int>[],
      'garbage': () => [0, 1, 2, 3, 4],
      'truncated': () {
        final bytes = _dpApiEncrypt(utf8.encode('{"KEY":"VALUE"}'));
        return bytes.sublist(0, bytes.length - 20);
      },
      'not JSON': () => _dpApiEncrypt(utf8.encode('secret text')),
    }.entries) {
      test(
        'damaged file ($name) - errors until a write keeps it aside',
        () => withFfi(() async {
          final bytes = createBytes();
          await writeBytes(bytes);
          final target = ffi.EnhancedSecureStorageWindows();

          for (final operation in [
            () => target.read(key: 'KEY', options: options),
            () => target.containsKey(key: 'KEY', options: options),
            () => target.readAll(options: options),
            () => target.delete(key: 'KEY', options: options),
            () => target.read(key: 'KEY', options: options),
          ]) {
            await expectLater(
              operation(),
              throwsA(
                isA<Exception>().having(
                  (e) => '$e',
                  'text',
                  isNot(contains('secret text')),
                ),
              ),
            );
          }
          expect(file.readAsBytesSync(), bytes);

          await target.write(key: 'NEW', value: 'VALUE', options: options);
          expect(await target.readAll(options: options), {'NEW': 'VALUE'});
          expect(File('${file.path}.corrupt').readAsBytesSync(), bytes);
        }),
      );
    }

    test(
      'an earlier damaged file is not overwritten, deleteAll removes all',
      () => withFfi(() async {
        final target = ffi.EnhancedSecureStorageWindows();
        for (var i = 0; i < 3; i++) {
          await writeBytes([0, 0, 0, 0, i]);
          await target.write(key: 'KEY', value: '$i', options: options);
        }
        expect(
          [
            for (final suffix in ['', '.1', '.2'])
              File('${file.path}.corrupt$suffix').readAsBytesSync().last,
          ],
          [0, 1, 2],
        );

        await writeBytes([0]);
        await target.deleteAll(options: options);
        expect(
          file.parent
              .listSync()
              .map((f) => path.basename(f.path))
              .where((name) => name.startsWith(encryptedJsonFileName)),
          ['$encryptedJsonFileName.lock'],
        );
        expect(await target.readAll(options: options), isEmpty);
      }),
    );

    test(
      'a file whose key is not available stays in use',
      () => withFfi(() async {
        final bytes = _dpApiEncrypt(utf8.encode('{"KEY":"VALUE"}'));
        // Bytes 24 to 39 name the master key.
        final otherKey = Uint8List.fromList(bytes)..[24] ^= 0xFF;
        await writeBytes(otherKey);
        final target = ffi.EnhancedSecureStorageWindows();

        await expectLater(
          target.read(key: 'KEY', options: options),
          throwsA(isA<WindowsException>()),
        );
        await expectLater(
          target.write(key: 'KEY', value: 'NEW', options: options),
          throwsA(isA<WindowsException>()),
        );
        expect(file.readAsBytesSync(), otherKey);

        // The key is back.
        await writeBytes(bytes);
        expect(await target.read(key: 'KEY', options: options), 'VALUE');

        // Or it is lost, and the app gives up.
        await writeBytes(otherKey);
        await target.deleteAll(options: options);
        await target.write(key: 'KEY', value: 'NEW', options: options);
        expect(await target.read(key: 'KEY', options: options), 'NEW');
      }),
    );

    test(
      'two instances keep the writes of both',
      () => withFfi(() async {
        final targets = [
          ffi.EnhancedSecureStorageWindows(),
          ffi.EnhancedSecureStorageWindows(),
        ];
        await Future.wait([
          for (var i = 0; i < 20; i++)
            targets[i % 2].write(key: '$i', value: '$i', options: options),
        ]);
        expect(
          await targets.first.readAll(options: options),
          {for (var i = 0; i < 20; i++) '$i': '$i'},
        );
      }),
    );

    test(
      'isolates keep the writes of all',
      () => withFfi(() async {
        await Future.wait([
          for (final prefix in ['A', 'B', 'C']) _writeInIsolate(prefix, 20),
        ]);
        final result =
            await ffi.EnhancedSecureStorageWindows().readAll(options: options);
        expect(result, hasLength(60));
      }),
    );

    test(
      'gives up when another process keeps the lock',
      () => withFfi(() async {
        final target = ffi.createEnhancedSecureStorageWindows(
          MethodChannelFlutterSecureStorage(),
          DpapiJsonFileMapStorage(
            lockTimeout: const Duration(milliseconds: 200),
          ),
        );
        final other =
            await File('${file.path}.lock').open(mode: FileMode.append);
        await other.lock();
        try {
          await expectLater(
            target.write(key: 'KEY', value: 'VALUE', options: options),
            throwsA(isA<FileSystemException>()),
          );
        } finally {
          await other.unlock();
          await other.close();
        }
        await target.write(key: 'KEY', value: 'VALUE', options: options);
        expect(await target.read(key: 'KEY', options: options), 'VALUE');
      }),
    );

    group('path that changes when it is lowercased', () {
      late Directory root;
      late Directory directory;

      setUp(() {
        root = Directory.systemTemp.createTempSync('fss');
        directory = Directory(path.join(root.path, 'İsmail'))..createSync();
        PathProviderPlatform.instance = _FixedPathProvider(directory.path);
      });

      tearDown(() {
        PathProviderPlatform.instance = PathProviderWindows();
        root.deleteSync(recursive: true);
      });

      test(
        'the file is stored in the given directory',
        () => withFfi(() async {
          final target = ffi.EnhancedSecureStorageWindows();
          await target.write(key: 'KEY', value: 'VALUE', options: options);
          expect(
            File(path.join(directory.path, encryptedJsonFileName)).existsSync(),
            isTrue,
          );
          expect(root.listSync(), hasLength(1));
        }),
      );

      test(
        'a file at the lowercased path is still found',
        () => withFfi(() async {
          final old = File(
            path.canonicalize(path.join(directory.path, encryptedJsonFileName)),
          );
          await old.create(recursive: true);
          await old.writeAsBytes(_dpApiEncrypt(utf8.encode('{"KEY":"VALUE"}')));

          final target = ffi.EnhancedSecureStorageWindows();
          expect(await target.read(key: 'KEY', options: options), 'VALUE');
          await target.write(key: 'KEY2', value: 'VALUE2', options: options);
          expect(
            await target.readAll(options: options),
            {'KEY': 'VALUE', 'KEY2': 'VALUE2'},
          );
          await target.deleteAll(options: options);
          expect(old.existsSync(), isFalse);
        }),
      );
    });
  });
}

/// Encrypts [data] with Windows DPAPI (CryptProtectData).
///
/// Used in tests to create files with controlled encrypted content so that
/// specific error paths inside [DpapiJsonFileMapStorage.load] can be reached.
Uint8List _dpApiEncrypt(Uint8List data) {
  return using((alloc) {
    final pData = alloc<Uint8>(data.length);
    pData.asTypedList(data.length).setAll(0, data);

    final plainBlob =
        alloc.allocate<CRYPT_INTEGER_BLOB>(sizeOf<CRYPT_INTEGER_BLOB>());
    plainBlob.ref.cbData = data.length;
    plainBlob.ref.pbData = pData;

    final encBlob =
        alloc.allocate<CRYPT_INTEGER_BLOB>(sizeOf<CRYPT_INTEGER_BLOB>());
    final Win32Result(value: isProtected) = CryptProtectData(
      plainBlob,
      null,
      null,
      null,
      0,
      encBlob,
    );
    if (!isProtected) {
      throw StateError('_dpApiEncrypt: CryptProtectData failed');
    }

    try {
      return Uint8List.fromList(
        encBlob.ref.pbData.asTypedList(encBlob.ref.cbData),
      );
    } finally {
      LocalFree(HLOCAL(encBlob.ref.pbData.cast()));
    }
  });
}

/// Delegates to [_delegate] but throws [StateError] on the [failOnLoadCall]-th
/// call to [load], to exercise lock error-isolation behaviour.
class _FaultyMapStorage extends ffi.MapStorage {
  _FaultyMapStorage(this._delegate, {required this.failOnLoadCall});

  final ffi.MapStorage _delegate;
  final int failOnLoadCall;
  var _loadCount = 0;

  @override
  FutureOr<Map<String, String>> load(Map<String, String> options) {
    _loadCount++;
    if (_loadCount == failOnLoadCall) {
      throw StateError('simulated load failure');
    }
    return _delegate.load(options);
  }

  @override
  FutureOr<void> save(Map<String, String> data, Map<String, String> options) =>
      _delegate.save(data, options);

  @override
  FutureOr<void> clear(Map<String, String> options) => _delegate.clear(options);
}

/// Opens [file] without sharing it, like a virus scanner or a backup can do.
void Function() _lockExclusively(File file) => using((alloc) {
      final Win32Result(value: handle, :error) = CreateFile(
        PCWSTR(file.path.toNativeUtf16(allocator: alloc)),
        GENERIC_READ,
        FILE_SHARE_NONE,
        null,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        null,
      );
      if (handle == INVALID_HANDLE_VALUE) {
        throw StateError('CreateFile failed: $error');
      }
      return () => CloseHandle(handle);
    });

void _setReadOnly(File file, {required bool readOnly}) => Process.runSync(
      'attrib',
      [if (readOnly) '+R' else '-R', file.path],
    );

/// Writes [count] keys from an isolate that shares nothing with the caller.
Future<void> _writeInIsolate(String prefix, int count) => Isolate.run(() async {
      PathProviderPlatform.instance = PathProviderWindows();
      final target = ffi.EnhancedSecureStorageWindows();
      for (var i = 0; i < count; i++) {
        await target.write(
          key: '$prefix$i',
          value: '$i',
          options: {'useBackwardCompatibility': 'false'},
        );
      }
    });

class _FixedPathProvider extends PathProviderPlatform {
  _FixedPathProvider(this.directory);

  final String directory;

  @override
  Future<String?> getApplicationSupportPath() async => directory;
}

bool canTest() {
  if (!Platform.isWindows) {
    markTestSkipped('This test must be run on Windows.');
    return false;
  }

  return true;
}

FutureOr<void> withFfi(
  FutureOr<void> Function() test,
) async {
  if (!canTest()) {
    return;
  }

  await test();
}
