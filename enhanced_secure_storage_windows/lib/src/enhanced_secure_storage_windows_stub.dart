import 'package:enhanced_secure_storage_platform_interface/enhanced_secure_storage_platform_interface.dart';

/// A stub implementation to avoid extra transitive dependencies
/// on non-Windows platforms including web.
class EnhancedSecureStorageWindows extends FlutterSecureStoragePlatform {
  /// Cannot be instantiated.
  EnhancedSecureStorageWindows()
      : assert(false, 'Cannot instantiate this class.');

  /// Registers this plugin.
  static void registerWith() {
    FlutterSecureStoragePlatform.instance = EnhancedSecureStorageWindows();
  }

  @override
  Future<bool> containsKey({
    required String key,
    required Map<String, String> options,
  }) =>
      Future.value(false);

  @override
  Future<void> delete({
    required String key,
    required Map<String, String> options,
  }) =>
      Future.value();

  @override
  Future<void> deleteAll({required Map<String, String> options}) =>
      Future.value();

  @override
  Future<String?> read({
    required String key,
    required Map<String, String> options,
  }) =>
      Future.value();

  @override
  Future<Map<String, String>> readAll({required Map<String, String> options}) =>
      Future.value({});

  @override
  Future<void> write({
    required String key,
    required String value,
    required Map<String, String> options,
  }) =>
      Future.value();

  // @override
  // Future<bool> isCupertinoProtectedDataAvailable() => Future.value(true);
  //
  // @override
  // Stream<bool> get onCupertinoProtectedDataAvailabilityChanged =>
  //     Stream.value(true);
}
