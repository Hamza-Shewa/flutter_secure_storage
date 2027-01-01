@TestOn('browser')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'package:enhanced_secure_storage_web/enhanced_secure_storage_web.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:web/web.dart' as web;

/// Options that use sessionStorage so test data is never persisted across
/// browser sessions and each test run starts clean.
const _opts = <String, String>{
  'publicKey': 'test_fss_web',
  'useSessionStorage': 'true',
};

const _otherOpts = <String, String>{
  'publicKey': 'test_fss_web_other',
  'useSessionStorage': 'true',
};

/// Its name starts with that of [_opts] and a dot.
const _nestedOpts = <String, String>{
  'publicKey': 'test_fss_web.nested',
  'useSessionStorage': 'true',
};

final Matcher _throwsDecryptionFailed = throwsA(
  isA<PlatformException>().having((e) => e.code, 'code', 'decryption_failed'),
);

/// Puts the stored value of [from] at [to], where it is damaged or was
/// encrypted with another key.
void _copyItem(String from, String to) {
  final storage = web.window.sessionStorage;
  storage.setItem(to, storage.getItem(from)!);
}

void main() {
  late EnhancedSecureStorageWeb storage;

  setUp(() {
    storage = EnhancedSecureStorageWeb();
  });

  tearDown(() async {
    await storage.deleteAll(options: _opts);
    await storage.deleteAll(options: _otherOpts);
    await storage.deleteAll(options: _nestedOpts);
  });

  group('write / read', () {
    test('round-trip returns the written value', () async {
      await storage.write(key: 'k', value: 'v', options: _opts);
      expect(await storage.read(key: 'k', options: _opts), 'v');
    });

    test('read returns null for an absent key', () async {
      expect(await storage.read(key: 'missing', options: _opts), isNull);
    });

    test('overwriting a key returns the new value', () async {
      await storage.write(key: 'k', value: 'first', options: _opts);
      await storage.write(key: 'k', value: 'second', options: _opts);
      expect(await storage.read(key: 'k', options: _opts), 'second');
    });
  });

  group('encryption key', () {
    test('is shared by the first writes when they run at once', () async {
      await Future.wait([
        for (var i = 0; i < 5; i++)
          storage.write(key: 'k$i', value: 'v$i', options: _opts),
        EnhancedSecureStorageWeb()
            .write(key: 'other instance', value: 'v', options: _opts),
      ]);

      expect(await storage.readAll(options: _opts), {
        for (var i = 0; i < 5; i++) 'k$i': 'v$i',
        'other instance': 'v',
      });
    });

    test('of another tab is used when that one was first', () async {
      // The other tab: it holds the lock and stores its key.
      final locked = Completer<void>();
      final release = Completer<JSAny?>();
      final locks = web.window.navigator.getProperty<JSObject>('locks'.toJS);
      final request = locks.callMethod<JSPromise>(
        'request'.toJS,
        'enhanced_secure_storage.test_fss_web'.toJS,
        ((JSAny? _) {
          locked.complete();
          return release.future.toJS;
        }).toJS,
      );
      await locked.future;

      final write = storage.write(key: 'k', value: 'v', options: _opts);
      await Future<void>.delayed(const Duration(milliseconds: 200));
      final otherKey = base64Encode(List.filled(32, 7));
      web.window.sessionStorage.setItem('test_fss_web', otherKey);
      release.complete();
      await request.toDart;
      await write;

      expect(web.window.sessionStorage.getItem('test_fss_web'), otherKey);
      expect(await storage.read(key: 'k', options: _opts), 'v');
    });

    test('is created again after a failure', () async {
      const wrongWrapKey = {
        ..._opts,
        'wrapKey': 'AAAA', // Too short.
        'wrapKeyIv': 'AAAAAAAAAAAAAAAA',
      };
      await expectLater(
        storage.write(key: 'k', value: 'v', options: wrongWrapKey),
        throwsA(anything),
      );

      await storage.write(key: 'k', value: 'v', options: _opts);
      expect(await storage.read(key: 'k', options: _opts), 'v');
    });

    test('that deleteAll removes during a write is not used', () async {
      await storage.write(key: 'old', value: 'v', options: _opts);

      await Future.wait([
        storage.write(key: 'k', value: 'v', options: _opts),
        storage.deleteAll(options: _opts),
      ]);

      expect(await storage.readAll(options: _opts), {'k': 'v'});
    });

    test('can be wrapped', () async {
      final wrapped = {
        ..._opts,
        'wrapKey': base64Encode(List.filled(32, 1)),
        'wrapKeyIv': base64Encode(List.filled(12, 2)),
      };
      await storage.write(key: 'k', value: 'v', options: wrapped);

      expect(await storage.read(key: 'k', options: wrapped), 'v');
      await expectLater(
        storage.read(key: 'k', options: _opts),
        _throwsDecryptionFailed,
      );
      await expectLater(
        storage.readAll(options: _opts),
        _throwsDecryptionFailed,
      );
    });
  });

  group('values that cannot be decrypted', () {
    setUp(() async {
      await storage.write(key: 'good', value: 'v', options: _opts);
      await storage.write(key: 'k', value: 'other', options: _otherOpts);
      _copyItem('test_fss_web_other.k', 'test_fss_web.wrong key');
      web.window.sessionStorage.setItem('test_fss_web.damaged', '%');
    });

    test('make read throw', () async {
      for (final key in ['wrong key', 'damaged']) {
        await expectLater(
          storage.read(key: key, options: _opts),
          _throwsDecryptionFailed,
        );
      }
    });

    test('make read throw without quoting a damaged key', () async {
      web.window.sessionStorage.setItem('test_fss_web', 'secret%');

      await expectLater(
        storage.read(key: 'good', options: _opts),
        throwsA(
          isA<PlatformException>()
              .having((e) => '$e', 'text', isNot(contains('secret'))),
        ),
      );
    });

    test('are left out by readAll, and kept', () async {
      expect(await storage.readAll(options: _opts), {'good': 'v'});
      expect(
        await storage.containsKey(key: 'wrong key', options: _opts),
        isTrue,
      );
    });

    test('make readAll throw when there is nothing else', () async {
      await storage.delete(key: 'good', options: _opts);
      await expectLater(
        storage.readAll(options: _opts),
        _throwsDecryptionFailed,
      );
    });

    test('do not get a new key when theirs is gone', () async {
      web.window.sessionStorage.removeItem('test_fss_web');

      await expectLater(
        storage.read(key: 'good', options: _opts),
        _throwsDecryptionFailed,
      );
      expect(web.window.sessionStorage.getItem('test_fss_web'), isNull);
    });
  });

  group('containsKey', () {
    test('returns true for a written key', () async {
      await storage.write(key: 'k', value: 'v', options: _opts);
      expect(await storage.containsKey(key: 'k', options: _opts), isTrue);
    });

    test('returns false for an absent key', () async {
      expect(
        await storage.containsKey(key: 'missing', options: _opts),
        isFalse,
      );
    });
  });

  group('delete', () {
    test('removes the key', () async {
      await storage.write(key: 'k', value: 'v', options: _opts);
      await storage.delete(key: 'k', options: _opts);
      expect(await storage.containsKey(key: 'k', options: _opts), isFalse);
    });

    test('is a no-op for an absent key', () async {
      await expectLater(
        storage.delete(key: 'missing', options: _opts),
        completes,
      );
    });
  });

  group('readAll', () {
    test('returns all written entries', () async {
      await storage.write(key: 'a', value: '1', options: _opts);
      await storage.write(key: 'b', value: '2', options: _opts);
      await storage.write(key: 'c', value: '3', options: _opts);

      expect(await storage.readAll(options: _opts), {
        'a': '1',
        'b': '2',
        'c': '3',
      });
    });

    test('returns empty map when storage is empty', () async {
      expect(await storage.readAll(options: _opts), isEmpty);
    });

    test('excludes keys belonging to other namespaces', () async {
      await storage.write(key: 'mine', value: 'yes', options: _opts);
      await storage.write(key: 'theirs', value: 'no', options: _otherOpts);

      final result = await storage.readAll(options: _opts);
      expect(result, {'mine': 'yes'});
    });
  });

  group('deleteAll', () {
    test('removes all keys in the namespace', () async {
      await storage.write(key: 'a', value: '1', options: _opts);
      await storage.write(key: 'b', value: '2', options: _opts);
      await storage.deleteAll(options: _opts);

      expect(await storage.readAll(options: _opts), isEmpty);
    });

    test('does not affect keys in other namespaces', () async {
      await storage.write(key: 'k', value: 'mine', options: _opts);
      await storage.write(key: 'k', value: 'other', options: _otherOpts);

      await storage.deleteAll(options: _opts);

      expect(await storage.read(key: 'k', options: _otherOpts), 'other');
    });

    test('does not affect a store whose name starts with this one', () async {
      await storage.write(key: 'a.b', value: 'mine', options: _opts);
      await storage.write(key: 'k', value: 'nested', options: _nestedOpts);
      expect(await storage.readAll(options: _opts), {'a.b': 'mine'});

      await storage.deleteAll(options: _opts);

      expect(await storage.readAll(options: _opts), isEmpty);
      expect(await storage.containsKey(key: 'a.b', options: _opts), isFalse);
      expect(await storage.read(key: 'k', options: _nestedOpts), 'nested');
    });
  });
}
