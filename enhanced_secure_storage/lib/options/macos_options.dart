part of '../enhanced_secure_storage.dart';

/// Specific options for macOS platform.
/// Extends `AppleOptions` and adds the `usesDataProtectionKeychain` parameter.
class MacOsOptions extends AppleOptions {
  /// Creates an instance of `MacosOptions` with configurable parameters
  /// for keychain access and storage behavior.
  const MacOsOptions({
    super.accountName,
    super.groupId,
    super.accessibility,
    super.synchronizable,
    super.label,
    super.description,
    super.comment,
    super.isInvisible,
    super.isNegative,
    super.creationDate,
    super.lastModifiedDate,
    super.resultLimit,
    super.shouldReturnPersistentReference,
    super.authenticationUIBehavior,
    super.accessControlFlags,
    bool usesDataProtectionKeychain = true,
    @Deprecated('Use usesDataProtectionKeychain instead.')
    bool? useDataProtectionKeyChain,
    super.useSecureEnclave = false,
  }) : usesDataProtectionKeychain =
           useDataProtectionKeyChain ?? usesDataProtectionKeychain;

  /// `kSecUseDataProtectionKeychain` (macOS only): **Shared**.
  /// Indicates whether the macOS data protection keychain is used.
  /// Not applicable on iOS.
  ///
  /// When false, [groupId] and [accessibility] have no effect, and writes with
  /// [accessControlFlags] or [useSecureEnclave] fail, because the file-based
  /// keychain does not support them.
  final bool usesDataProtectionKeychain;

  /// A predefined `MacosOptions` instance with default settings.
  ///
  /// This can be used as a fallback or when no specific options are required.
  static const MacOsOptions defaultOptions = MacOsOptions();

  @override
  Map<String, String> toMap() => <String, String>{
    ...super.toMap(),
    'usesDataProtectionKeychain': '$usesDataProtectionKeychain',
  };

  /// Creates a copy of these options with the given fields replaced.
  MacOsOptions copyWith({
    String? groupId,
    String? accountName,
    KeychainAccessibility? accessibility,
    bool? synchronizable,
    bool? usesDataProtectionKeychain,
    @Deprecated('Use usesDataProtectionKeychain instead.')
    bool? useDataProtectionKeyChain,
  }) => MacOsOptions(
    accountName: accountName ?? this.accountName,
    groupId: groupId ?? this.groupId,
    accessibility: accessibility ?? this.accessibility,
    synchronizable: synchronizable ?? this.synchronizable,
    label: label,
    description: description,
    comment: comment,
    isInvisible: isInvisible,
    isNegative: isNegative,
    creationDate: creationDate,
    lastModifiedDate: lastModifiedDate,
    resultLimit: resultLimit,
    shouldReturnPersistentReference: shouldReturnPersistentReference,
    authenticationUIBehavior: authenticationUIBehavior,
    accessControlFlags: accessControlFlags,
    useSecureEnclave: useSecureEnclave,
    usesDataProtectionKeychain:
        useDataProtectionKeyChain ??
        usesDataProtectionKeychain ??
        this.usesDataProtectionKeychain,
  );
}
