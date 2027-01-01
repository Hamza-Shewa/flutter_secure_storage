//
//  FlutterSecureStorage.swift
//  enhanced_secure_storage
//
//  Created by Julian Steenbakker on 22/08/2022.
//

import Foundation
import Security
import CryptoKit
import LocalAuthentication

/// Represents the parameters for keychain queries.
struct KeychainQueryParameters {
    /// `kSecAttrAccount` (iOS/macOS): The account identifier for the item in the keychain.
    var key: String?

    /// `kSecAttrAccessGroup`: The access group for the item, used for sharing between apps.
    /// On macOS it only applies to the data protection keychain.
    var accessGroup: String?

    /// `kSecAttrService` (iOS/macOS): The service or application name associated with the item.
    var service: String?

    /// `kSecAttrSynchronizable` (iOS/macOS): Indicates whether the item is synchronized with iCloud.
    var isSynchronizable: Bool?

    /// `kSecAttrAccessible` (iOS/macOS): The accessibility level of the item (e.g., when unlocked, after first unlock).
    var accessibilityLevel: String?

    /// `kSecUseDataProtectionKeychain` (macOS only): Indicates whether the data protection keychain is used.
    var usesDataProtectionKeychain: Bool

    /// `kSecAttrLabel` (iOS/macOS): A user-visible label for the keychain item.
    var itemLabel: String?

    /// `kSecAttrDescription` (iOS/macOS): A description of the keychain item.
    var itemDescription: String?

    /// `kSecAttrComment` (iOS/macOS): A comment associated with the keychain item.
    var itemComment: String?

    /// `kSecAttrIsInvisible` (iOS/macOS): Indicates whether the item is hidden from user-visible lists.
    var isHidden: Bool?

    /// `kSecAttrIsNegative` (iOS/macOS): Indicates whether the item is a placeholder or negative entry.
    var isPlaceholder: Bool?

    /// `kSecAttrCreationDate` (iOS/macOS): The creation date of the keychain item.
    var creationDate: Date?

    /// `kSecAttrModificationDate` (iOS/macOS): The last modification date of the keychain item.
    var lastModifiedDate: Date?

    /// `kSecReturnPersistentRef` (iOS/macOS): Accepted for compatibility, but ignored: a persistent
    /// reference is binary data, which the string based plugin API cannot return.
    var shouldReturnPersistentReference: Bool?

    /// `kSecUseAuthenticationUI` (iOS/macOS): Controls how authentication UI is presented during secure operations.
    var authenticationUIBehavior: String?

    /// Reusable authentication context to allow biometric reuse within one operation.
    var authenticationContext: LAContext?

    /// `accessControlFlags` (iOS/macOS): Specifies access control settings (e.g., biometrics, passcode).
    var accessControlFlags: String?

    /// `useSecureEnclave` (iOS/macOS): Indicates whether the Secure Enclave for cryptographic key operations when available is used.
    var useSecureEnclave: Bool?
}

/// Represents the response from a keychain operation.
struct FlutterSecureStorageResponse {
    var status: OSStatus // The status of the keychain operation.
    var value: Any?      // The value retrieved or modified in the keychain.
    var message: String? // Explains a failure beyond what the status says.
}

/// Represents an error in keychain operations.
struct OSSecError: Error {
    var status: OSStatus // The error code from the keychain.
    var message: String?
    /// True only when the value is proven to be unreadable for ever, not when it may be temporary.
    var isValueLost = false
}

// MARK: - Keychain access

/// The Security framework calls this plugin makes, so tests can replace the real keychain.
protocol KeychainClient {
    func copyMatching(_ query: [CFString: Any]) -> (status: OSStatus, result: AnyObject?)
    func add(_ attributes: [CFString: Any]) -> OSStatus
    func update(_ query: [CFString: Any], _ attributes: [CFString: Any]) -> OSStatus
    func delete(_ query: [CFString: Any]) -> OSStatus

    /// Creates a private key from `SecKeyCreateRandomKey` attributes.
    func createKey(_ attributes: [CFString: Any]) throws -> SecKey

    /// Decrypts data that was encrypted with ECIES for the public key of a private key.
    func decrypt(_ data: Data, with privateKey: SecKey) throws -> Data

    /// Whether this device has a Secure Enclave the app can use.
    var isSecureEnclaveAvailable: Bool { get }

    /// Whether this is a simulator, where the enclave can be reported as available and still fail.
    var isSimulator: Bool { get }

    /// The paired Apple Watch constraint, or nil when this system has none.
    var watchFlag: SecAccessControlCreateFlags? { get }

    /// The access group that versions up to 0.4.3 stored items in on macOS, where they ignored
    /// `groupId`: the app's default group. Nil on iOS, which always used `groupId`.
    var legacyAccessGroup: String? { get }
}

/// The real keychain.
struct SystemKeychainClient: KeychainClient {
    func copyMatching(_ query: [CFString: Any]) -> (status: OSStatus, result: AnyObject?) {
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        return (status, result)
    }

    func add(_ attributes: [CFString: Any]) -> OSStatus {
        return SecItemAdd(attributes as CFDictionary, nil)
    }

    func update(_ query: [CFString: Any], _ attributes: [CFString: Any]) -> OSStatus {
        return SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    }

    func delete(_ query: [CFString: Any]) -> OSStatus {
        return SecItemDelete(query as CFDictionary)
    }

    func createKey(_ attributes: [CFString: Any]) throws -> SecKey {
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw OSSecError(status: errSecParam, message: error?.takeRetainedValue().localizedDescription)
        }
        return key
    }

    func decrypt(_ data: Data, with privateKey: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let decrypted = SecKeyCreateDecryptedData(
            privateKey, .eciesEncryptionCofactorX963SHA256AESGCM, data as CFData, &error
        ) as Data? else {
            throw OSSecError(status: errSecDecode, message: error?.takeRetainedValue().localizedDescription)
        }
        return decrypted
    }

    var isSecureEnclaveAvailable: Bool {
        if #available(iOS 13.0, macOS 10.15, *) {
            return SecureEnclave.isAvailable
        }
        return false
    }

    var isSimulator: Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return false
        #endif
    }

    /// `watch` on macOS 10.15+, `companion` on iOS 18+.
    var watchFlag: SecAccessControlCreateFlags? {
        #if os(macOS)
        if #available(macOS 10.15, *) {
            return .watch
        }
        #elseif os(iOS) && compiler(>=6.0) // The iOS 18 SDK ships with Swift 6.0.
        if #available(iOS 18.0, *) {
            return .companion
        }
        #endif
        return nil
    }

    var legacyAccessGroup: String? {
        #if os(macOS)
        // The keychain has no call that returns the default group. It is the first keychain access
        // group, or the application identifier when there is none (see SecEntitlements.h).
        guard let task = SecTaskCreateFromSelf(nil) else { return nil }
        let groups = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil) as? [String]
        return groups?.first
            ?? SecTaskCopyValueForEntitlement(task, "com.apple.application-identifier" as CFString, nil) as? String
        #else
        return nil
        #endif
    }
}

// MARK: - Secure Enclave item format

/// The single keychain item that holds a Secure Enclave protected value.
///
/// Layout: magic (7 bytes), version (1), wrapped key length (4, big endian), wrapped AES key,
/// nonce (12), ciphertext, tag (16).
///
/// Versions up to 0.4.3 kept the wrapped key in a second item, so an interrupted overwrite could
/// pair a new key with an old value. One item is replaced as a whole or not at all.
enum EnclaveEnvelope {
    /// Starts with 0xFF, which never occurs in UTF-8, so a plain value cannot look like an envelope.
    static let magic = Data([0xFF, 0x46, 0x53, 0x53, 0x45, 0x4E, 0x43]) // 0xFF "FSSENC"
    static let version: UInt8 = 1
    private static let nonceAndTagLength = 12 + 16

    static func matches(_ data: Data) -> Bool {
        return data.starts(with: magic)
    }

    static func encode(wrappedKey: Data, sealed: Data) -> Data {
        var data = magic
        data.append(version)
        let length = UInt32(wrappedKey.count)
        for shift in [24, 16, 8, 0] as [UInt32] {
            data.append(UInt8((length >> shift) & 0xFF))
        }
        data.append(wrappedKey)
        data.append(sealed)
        return data
    }

    static func decode(_ data: Data) throws -> (wrappedKey: Data, sealed: Data) {
        let malformed = OSSecError(status: errSecDecode, message: "The Secure Enclave item is damaged.", isValueLost: true)
        guard matches(data), let storedVersion = data.dropFirst(magic.count).first else { throw malformed }
        guard storedVersion == version else {
            throw OSSecError(status: errSecDecode, message: "The Secure Enclave item was written by a newer plugin version.")
        }
        var rest = data.dropFirst(magic.count + 1)
        guard rest.count >= 4 else { throw malformed }
        var length = 0
        for byte in rest.prefix(4) {
            length = (length << 8) | Int(byte)
        }
        rest = rest.dropFirst(4)
        guard rest.count >= nonceAndTagLength, length <= rest.count - nonceAndTagLength else { throw malformed }
        return (Data(rest.prefix(length)), Data(rest.dropFirst(length)))
    }
}

// MARK: - Storage

/// Reads and writes keychain items.
///
/// Calls are synchronous, and the plugin runs them one at a time on a serial queue. That is
/// intentional: while one call waits for a biometric or passcode prompt, later calls wait too, so
/// a prompt never competes with another one and a read never overtakes the write before it.
class FlutterSecureStorage {
    /// A value found in the keychain, with the access group it was found in when known.
    private struct StoredItem {
        var data: Data
        var accessGroup: String?
    }

    private static let wrappedKeyPrefix = "fss.wrapped."
    /// A short-lived item without a value (see `replaceLockedItem`). `readAll` skips the prefix.
    private static let probeAccount = wrappedKeyPrefix + "fss.probe"

    private let keychain: KeychainClient

    init(keychain: KeychainClient = SystemKeychainClient()) {
        self.keychain = keychain
    }

    // MARK: Options

    /// Parses the accessibility attribute into a CFString value. Nil when no level is configured.
    private func parseAccessibleAttr(_ accessibilityLevel: String?) throws -> CFString? {
        guard let accessibilityLevel = accessibilityLevel else { return nil }
        switch accessibilityLevel {
        case "passcode": return kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        case "unlocked": return kSecAttrAccessibleWhenUnlocked
        case "unlocked_this_device": return kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        case "first_unlock": return kSecAttrAccessibleAfterFirstUnlock
        case "first_unlock_this_device": return kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        default: throw OSSecError(status: errSecParam, message: "Unknown accessibility level '\(accessibilityLevel)'.")
        }
    }

    /// Splits the flag list sent by Dart (for example `[biometryAny, or, devicePasscode]`) into names.
    private func accessControlFlagNames(_ params: KeychainQueryParameters) -> [String] {
        let separators = CharacterSet(charactersIn: "[]").union(.whitespaces)
        return (params.accessControlFlags ?? "")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: separators) }
            .filter { !$0.isEmpty }
    }

    /// Converts flag names to SecAccessControlCreateFlags. A name that cannot be honoured is an
    /// error: ignoring it would store the item with weaker protection than the caller asked for.
    private func parseAccessControlFlags(_ names: [String]) throws -> SecAccessControlCreateFlags {
        var flags: SecAccessControlCreateFlags = []
        // "Biometry or watch" without a watch is biometry only, which is stricter.
        let otherConstraints: Set = ["userPresence", "biometryAny", "biometryCurrentSet", "devicePasscode"]
        let isWatchOptional = names.contains("or") && !names.contains("and") && !otherConstraints.isDisjoint(with: names)
        for name in names {
            switch name {
            case "userPresence": flags.insert(.userPresence)
            case "biometryAny": flags.insert(.biometryAny)
            case "biometryCurrentSet": flags.insert(.biometryCurrentSet)
            case "devicePasscode": flags.insert(.devicePasscode)
            case "watch":
                if let watchFlag = keychain.watchFlag {
                    flags.insert(watchFlag)
                } else if !isWatchOptional {
                    throw OSSecError(status: errSecUnimplemented, message: "The access control flag 'watch' needs iOS 18 or macOS 10.15.")
                }
            case "or": flags.insert(.or)
            case "and": flags.insert(.and)
            case "privateKeyUsage": flags.insert(.privateKeyUsage)
            case "applicationPassword": flags.insert(.applicationPassword)
            default: throw OSSecError(status: errSecParam, message: "Unknown access control flag '\(name)'.")
            }
        }
        return flags
    }

    private func createAccessControl(protection: CFString, flags: SecAccessControlCreateFlags) throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(nil, protection, flags, &error) else {
            throw OSSecError(status: errSecParam, message: error?.takeRetainedValue().localizedDescription ?? "The access control flags could not be applied.")
        }
        return accessControl
    }

    private func usesSecureEnclave(_ params: KeychainQueryParameters) -> Bool {
        return params.useSecureEnclave ?? false
    }

    private func requiresAccessControl(_ params: KeychainQueryParameters) -> Bool {
        return usesSecureEnclave(params) || !accessControlFlagNames(params).isEmpty
    }

    /// True on macOS when the data protection keychain is off. That keychain has no accessibility
    /// levels, access control or access groups, and synchronizable queries lack the entitlement.
    private func usesFileKeychain(_ params: KeychainQueryParameters) -> Bool {
        #if os(macOS)
        return !params.usesDataProtectionKeychain
        #else
        return false
        #endif
    }

    private func accessGroup(_ params: KeychainQueryParameters) -> String? {
        return usesFileKeychain(params) ? nil : params.accessGroup
    }

    /// The parameters for each access group to look in: the configured group first, then the group
    /// that still has the items of versions that ignored `groupId`. Never every group of the app,
    /// because another group can have a different item with the same key.
    private func searchScopes(_ params: KeychainQueryParameters) -> [KeychainQueryParameters] {
        guard let group = accessGroup(params), let legacyGroup = keychain.legacyAccessGroup, legacyGroup != group else {
            return [params]
        }
        var legacy = params
        legacy.accessGroup = legacyGroup
        return [params, legacy]
    }

    /// Whether the item itself syncs. Ignored with the Secure Enclave, whose keys are device-bound.
    private func isSynchronizable(_ params: KeychainQueryParameters) -> Bool {
        return !usesSecureEnclave(params) && params.isSynchronizable == true
    }

    /// The synchronizable states to look at when an operation covers both.
    private func synchronizableStates(_ params: KeychainQueryParameters) -> [Bool] {
        return usesFileKeychain(params) || usesSecureEnclave(params) ? [false] : [true, false]
    }

    /// Rejects option combinations the keychain would ignore or store with less protection.
    ///
    /// Only writes are checked. Reads and deletes must keep working for items stored by versions
    /// that accepted these combinations.
    private func validateForWrite(_ params: KeychainQueryParameters) throws {
        guard requiresAccessControl(params) else { return }
        if usesFileKeychain(params) {
            throw OSSecError(status: errSecParam, message: "accessControlFlags and useSecureEnclave need usesDataProtectionKeychain: true on macOS.")
        }
        if isSynchronizable(params) {
            throw OSSecError(status: errSecParam, message: "accessControlFlags cannot be combined with synchronizable: true. Items with access control never sync to iCloud.")
        }
    }

    // MARK: Queries

    /// Matches an item by what makes it unique in the keychain (account, service, access group and
    /// synchronizable state), whatever protection it was stored with.
    private func identityQuery(account: String?, synchronizable: Bool, params: KeychainQueryParameters) -> [CFString: Any] {
        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrSynchronizable: synchronizable
        ]
        if let account = account {
            query[kSecAttrAccount] = account
        }
        if let service = params.service {
            query[kSecAttrService] = service
        }
        if let accessGroup = accessGroup(params) {
            query[kSecAttrAccessGroup] = accessGroup
        }
        if let authenticationUIBehavior = params.authenticationUIBehavior {
            query[kSecUseAuthenticationUI] = authenticationUIBehavior
        }
        if let authenticationContext = params.authenticationContext {
            query[kSecUseAuthenticationContext] = authenticationContext
        }
        #if os(macOS)
        if #available(macOS 10.15, *), params.usesDataProtectionKeychain {
            query[kSecUseDataProtectionKeychain] = true
        }
        #endif
        return query
    }

    /// All accessibility levels the plugin has ever exposed, used to search for an item across
    /// every level when the current query's level doesn't match. kSecAttrAccessible is a strict
    /// filter, but keychain uniqueness on account+service+access group ignores it, so an item
    /// written under one level would otherwise become unreadable after the caller switches
    /// `IOSOptions(accessibility:)` to another.
    private static let allAccessibilityLevels: [CFString] = [
        kSecAttrAccessibleWhenUnlocked,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        kSecAttrAccessibleAfterFirstUnlock,
        kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
    ]

    /// The queries that together find an item, in the order to try them:
    /// 1. the configured accessibility level;
    /// 2. the `kSecAttrAccessControl` envelope that versions prior to 0.3.0 always used, even
    ///    without flags (see #1158). Those items never synced, so it has no synchronizable filter;
    /// 3. every other accessibility level (see #1269).
    ///
    /// With access control flags or the Secure Enclave a single query without protection filter is
    /// used, which also finds items stored before the flags were requested or changed.
    private func searchQueries(account: String?, synchronizable: Bool, params: KeychainQueryParameters) throws -> [[CFString: Any]] {
        let identity = identityQuery(account: account, synchronizable: synchronizable, params: params)
        if requiresAccessControl(params) { return [identity] }
        guard let currentLevel = try parseAccessibleAttr(params.accessibilityLevel) else { return [identity] }

        var primary = identity
        primary[kSecAttrAccessible] = currentLevel

        var legacy = identity
        legacy.removeValue(forKey: kSecAttrSynchronizable)
        legacy[kSecAttrAccessControl] = try createAccessControl(protection: currentLevel, flags: [])

        let otherLevels: [[CFString: Any]] = FlutterSecureStorage.allAccessibilityLevels
            .filter { $0 != currentLevel }
            .map { level in
                var query = identity
                query[kSecAttrAccessible] = level
                return query
            }
        return [primary, legacy] + otherLevels
    }

    private func copyMatching(_ query: [CFString: Any], params: KeychainQueryParameters) -> (status: OSStatus, result: AnyObject?) {
        let response = keychain.copyMatching(query)
        // An access control filter always targets the data protection keychain. An app that turned
        // that keychain off usually has no entitlement for it, so it has no items there either.
        if response.status == errSecMissingEntitlement, usesFileKeychain(params), query[kSecAttrAccessControl] != nil {
            return (errSecItemNotFound, nil)
        }
        return response
    }

    /// The attributes that protect an item. Throws instead of falling back to less protection.
    private func protectionAttributes(_ params: KeychainQueryParameters) throws -> [CFString: Any] {
        let level = try parseAccessibleAttr(params.accessibilityLevel)
        if requiresAccessControl(params) {
            let names = accessControlFlagNames(params)
            // The Secure Enclave without flags requires user presence (biometry or passcode).
            let flags = try parseAccessControlFlags(names.isEmpty ? ["userPresence"] : names)
            return [kSecAttrAccessControl: try createAccessControl(protection: level ?? kSecAttrAccessibleWhenUnlocked, flags: flags)]
        }
        // Without flags, skip SecAccessControl so kSecAttrSynchronizable is not silently dropped by the Security framework.
        guard let accessible = level else { return [:] }
        return [kSecAttrAccessible: accessible]
    }

    /// Attributes that only describe an item. They are stored with it but never searched on, so
    /// changing a label does not hide existing items.
    private func descriptiveAttributes(_ params: KeychainQueryParameters) -> [CFString: Any] {
        var attributes: [CFString: Any] = [:]
        if let itemLabel = params.itemLabel {
            attributes[kSecAttrLabel] = itemLabel
        }
        if let itemDescription = params.itemDescription {
            attributes[kSecAttrDescription] = itemDescription
        }
        if let itemComment = params.itemComment {
            attributes[kSecAttrComment] = itemComment
        }
        if let isHidden = params.isHidden {
            attributes[kSecAttrIsInvisible] = isHidden
        }
        if let isPlaceholder = params.isPlaceholder {
            attributes[kSecAttrIsNegative] = isPlaceholder
        }
        return attributes
    }

    // MARK: Storing and finding items

    /// Stores data under an account, replacing the value and protection of an existing item in place.
    ///
    /// The update matches on identity only and always carries the protection attributes. That way it
    /// also reaches items stored under another accessibility level, the pre-0.3.0 envelope or other
    /// flags, and never leaves them with their old, possibly weaker, protection. When a write fails,
    /// the previous value is still there.
    private func store(_ data: Data, account: String, params: KeychainQueryParameters) throws {
        let protection = try protectionAttributes(params)
        let synchronizable = isSynchronizable(params)
        let identity = identityQuery(account: account, synchronizable: synchronizable, params: params)

        var changes = descriptiveAttributes(params)
        changes[kSecValueData] = data
        if !usesFileKeychain(params) {
            changes.merge(protection) { _, new in new }
        }

        var attributes = identity
        attributes.merge(changes) { _, new in new }
        attributes.merge(protection) { _, new in new }
        if attributes[kSecAttrAccessControl] != nil {
            // Always false here (see validateForWrite), and not meant to accompany access control.
            attributes.removeValue(forKey: kSecAttrSynchronizable)
        }

        var status = keychain.update(identity, changes)
        if status == errSecInteractionNotAllowed, !requiresAccessControl(params), !usesFileKeychain(params) {
            status = replaceLockedItem(identity, with: attributes)
        }
        if status == errSecItemNotFound {
            status = keychain.add(attributes)

            if status == errSecDuplicateItem {
                // The item appeared in between, for example from an app extension.
                let retryStatus = keychain.update(identity, changes)
                status = retryStatus == errSecItemNotFound ? errSecDuplicateItem : retryStatus
            }
        }
        guard status == errSecSuccess else { throw OSSecError(status: status) }

        // A copy left in the old group would come back when this item is removed.
        for scope in searchScopes(params).dropFirst() {
            let status = keychain.delete(identityQuery(account: account, synchronizable: synchronizable, params: scope))
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw OSSecError(status: status, message: "The value was stored, but the old copy in the default access group could not be removed.")
            }
        }
    }

    /// Replaces an item that can't be updated because the device is locked.
    ///
    /// An update has to decrypt the old item, for example one stored as `unlocked`, even if the new
    /// level is available on a locked device. Deleting doesn't. The old item is only deleted after
    /// a probe with the same attributes was stored, which shows that adding the new one works.
    /// The two steps can't be made one: if the process is killed in between, the item is gone.
    private func replaceLockedItem(_ identity: [CFString: Any], with attributes: [CFString: Any]) -> OSStatus {
        var probeIdentity = identity
        probeIdentity[kSecAttrAccount] = FlutterSecureStorage.probeAccount
        var probe = attributes
        probe[kSecAttrAccount] = FlutterSecureStorage.probeAccount
        probe[kSecValueData] = Data()

        _ = keychain.delete(probeIdentity) // Left behind if the process was killed here before.
        guard keychain.add(probe) == errSecSuccess else { return errSecInteractionNotAllowed }
        _ = keychain.delete(probeIdentity)

        let status = keychain.delete(identity)
        guard status == errSecSuccess || status == errSecItemNotFound else { return status }
        return keychain.add(attributes)
    }

    /// Finds an item in the access group of the parameters only (see `searchScopes`).
    private func findItem(account: String, params: KeychainQueryParameters) throws -> StoredItem? {
        for var query in try searchQueries(account: account, synchronizable: isSynchronizable(params), params: params) {
            query[kSecReturnData] = true
            if usesSecureEnclave(params) {
                // The access group tells which Secure Enclave key belongs to the item.
                query[kSecReturnAttributes] = true
            }
            let (status, result) = copyMatching(query, params: params)
            if status == errSecItemNotFound { continue }
            guard status == errSecSuccess else { throw OSSecError(status: status) }

            if let data = result as? Data {
                return StoredItem(data: data, accessGroup: nil)
            }
            guard let item = result as? [CFString: Any], let data = item[kSecValueData] as? Data else { return nil }
            return StoredItem(data: data, accessGroup: item[kSecAttrAccessGroup] as? String)
        }
        return nil
    }

    /// Turns stored data into the string value.
    private func value(of item: StoredItem, account: String, params: KeychainQueryParameters) throws -> String? {
        guard usesSecureEnclave(params) else {
            if EnclaveEnvelope.matches(item.data) {
                throw OSSecError(status: errSecDecode, message: "The value was stored with useSecureEnclave: true and can only be read with that option.")
            }
            return String(data: item.data, encoding: .utf8)
        }

        let plaintext: Data
        if EnclaveEnvelope.matches(item.data) {
            let envelope = try EnclaveEnvelope.decode(item.data)
            plaintext = try decrypt(envelope.sealed, wrappedKey: envelope.wrappedKey, itemGroup: item.accessGroup, params: params)
        } else if let wrappedKey = try findItem(account: wrappedKeyName(for: account), params: params) {
            // Written by 0.4.3 or older: the wrapped key is in a companion item.
            do {
                plaintext = try decrypt(item.data, wrappedKey: wrappedKey.data, itemGroup: item.accessGroup, params: params)
            } catch let error as OSSecError where error.status == errSecDecode && String(data: item.data, encoding: .utf8) != nil {
                // Those versions left the wrapped key behind when the value was overwritten without
                // the Secure Enclave. Ciphertext is random, so readable text is that plain value.
                plaintext = item.data
            }
        } else {
            // Written without the Secure Enclave. The next write upgrades it.
            plaintext = item.data
        }
        guard let value = String(data: plaintext, encoding: .utf8) else {
            throw OSSecError(status: errSecDecode, message: "The stored value is not readable text. Its encryption key is missing.", isValueLost: true)
        }
        return value
    }

    // MARK: - Secure Enclave Helpers

    /// The tag of the Secure Enclave private key for a service and access group. Without an access
    /// group it equals the tag that versions up to 0.4.3 used for every group.
    private func enclaveKeyTag(service: String?, accessGroup: String?) -> Data {
        var label = "fss.enclave." + (service ?? "flutter_secure_storage_service")
        if let accessGroup = accessGroup {
            label += "\u{0}" + accessGroup
        }
        return Data(label.utf8)
    }

    private func enclaveKeyQuery(service: String?, accessGroup: String?) -> [CFString: Any] {
        var query: [CFString: Any] = [
            kSecClass: kSecClassKey,
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag: enclaveKeyTag(service: service, accessGroup: accessGroup)
        ]
        if let accessGroup = accessGroup {
            query[kSecAttrAccessGroup] = accessGroup
        }
        #if os(macOS)
        if #available(macOS 10.15, *) {
            query[kSecUseDataProtectionKeychain] = true
        }
        #endif
        return query
    }

    /// Finds the Secure Enclave private key. Nil only when it does not exist; any other failure,
    /// such as a locked device, is thrown so that it never leads to a replacement key.
    private func findEnclavePrivateKey(service: String?, accessGroup: String?) throws -> SecKey? {
        var query = enclaveKeyQuery(service: service, accessGroup: accessGroup)
        query[kSecReturnRef] = true
        let (status, result) = keychain.copyMatching(query)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let key = result else {
            throw OSSecError(status: status == errSecSuccess ? errSecDecode : status, message: "The Secure Enclave key could not be loaded.")
        }
        return (key as! SecKey)
    }

    /// Returns the Secure Enclave private key for writing, creating it if needed.
    /// The private key uses hardcoded access control with .privateKeyUsage to allow crypto operations
    /// without requiring user authentication (authentication is handled at the data item level).
    private func ensureEnclavePrivateKey(params: KeychainQueryParameters) throws -> SecKey {
        let group = accessGroup(params)
        if let key = try findEnclavePrivateKey(service: params.service, accessGroup: group) {
            return key
        }

        var privateKeyAttributes: [CFString: Any] = [
            kSecAttrIsPermanent: true,
            kSecAttrApplicationTag: enclaveKeyTag(service: params.service, accessGroup: group),
            kSecAttrAccessControl: try createAccessControl(
                protection: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                flags: .privateKeyUsage
            )
        ]
        if let group = group {
            privateKeyAttributes[kSecAttrAccessGroup] = group
        }
        return try keychain.createKey([
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs: privateKeyAttributes
        ])
    }

    /// Wraps a symmetric key using ECIES with the provided public key.
    private func wrapSymmetricKey(_ keyData: Data, using publicKey: SecKey) throws -> Data {
        let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorX963SHA256AESGCM
        guard SecKeyIsAlgorithmSupported(publicKey, .encrypt, algorithm) else {
            throw OSSecError(status: errSecUnimplemented, message: "ECIES not supported for encryption")
        }
        var error: Unmanaged<CFError>?
        guard let encrypted = SecKeyCreateEncryptedData(publicKey, algorithm, keyData as CFData, &error) as Data? else {
            throw OSSecError(status: errSecParam, message: error?.takeRetainedValue().localizedDescription)
        }
        return encrypted
    }

    /// Unwraps a symmetric key using ECIES with the provided private key.
    private func unwrapSymmetricKey(_ wrappedData: Data, using privateKey: SecKey) throws -> Data {
        let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorX963SHA256AESGCM
        guard SecKeyIsAlgorithmSupported(privateKey, .decrypt, algorithm) else {
            throw OSSecError(status: errSecUnimplemented, message: "ECIES not supported for decryption")
        }
        do {
            return try keychain.decrypt(wrappedData, with: privateKey)
        } catch {
            // The error does not tell a wrong key from one that can't be used right now, for example
            // because the device is locked. If the key works for new data, it is the wrong one.
            var failure = asOSSecError(error)
            let probe = Data("probe".utf8)
            if let publicKey = SecKeyCopyPublicKey(privateKey),
               let wrappedProbe = try? wrapSymmetricKey(probe, using: publicKey),
               let unwrappedProbe = try? keychain.decrypt(wrappedProbe, with: privateKey) {
                failure.isValueLost = unwrappedProbe == probe
            }
            throw failure
        }
    }

    /// Unwraps an AES key with the private key of the configured access group, the group the item
    /// was found in, or the key without group that versions up to 0.4.3 always used.
    /// Never creates a key: a new one could not decrypt anything and would hide that the old is lost.
    private func findAndUnwrapSymmetricKey(_ wrappedKey: Data, itemGroup: String?, params: KeychainQueryParameters) throws -> Data {
        var groups: [String?] = []
        for group in [accessGroup(params), itemGroup] where group != nil && !groups.contains(group) {
            groups.append(group)
        }
        groups.append(nil)

        var failure = OSSecError(status: errSecDecode, message: "The Secure Enclave key for this value no longer exists.", isValueLost: true)
        for group in groups {
            do {
                if let privateKey = try findEnclavePrivateKey(service: params.service, accessGroup: group) {
                    return try unwrapSymmetricKey(wrappedKey, using: privateKey)
                }
            } catch let error as OSSecError where failure.isValueLost {
                // Keep the first failure that may be temporary: that key may be the right one.
                failure = error
            } catch {}
        }
        throw failure
    }

    /// Decrypts nonce + ciphertext + tag with a wrapped AES key.
    private func decrypt(_ sealed: Data, wrappedKey: Data, itemGroup: String?, params: KeychainQueryParameters) throws -> Data {
        guard #available(iOS 13.0, macOS 10.15, *) else {
            throw OSSecError(status: errSecUnimplemented, message: "Secure Enclave values need iOS 13 or macOS 10.15.")
        }
        let keyData = try findAndUnwrapSymmetricKey(wrappedKey, itemGroup: itemGroup, params: params)
        do {
            return try AES.GCM.open(AES.GCM.SealedBox(combined: sealed), using: SymmetricKey(data: keyData))
        } catch {
            throw OSSecError(status: errSecDecode, message: "The value could not be decrypted: \(error)", isValueLost: true)
        }
    }

    /// Encrypts a value with a new AES key that is wrapped by the Secure Enclave key.
    ///
    /// Returns nil when this device or simulator has no usable Secure Enclave. The caller then
    /// stores the value itself, still under the access control flags.
    private func seal(_ plaintext: Data, params: KeychainQueryParameters) throws -> Data? {
        guard #available(iOS 13.0, macOS 10.15, *), keychain.isSecureEnclaveAvailable else { return nil }

        let privateKey: SecKey
        do {
            privateKey = try ensureEnclavePrivateKey(params: params)
        } catch {
            if keychain.isSimulator { return nil }
            throw error
        }
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw OSSecError(status: errSecParam, message: "The Secure Enclave key has no public key.")
        }

        let aesKey = SymmetricKey(size: .bits256)
        let keyData = aesKey.withUnsafeBytes { Data($0) }
        let wrappedKey = try wrapSymmetricKey(keyData, using: publicKey)
        guard let sealed = try AES.GCM.seal(plaintext, using: aesKey).combined else {
            throw OSSecError(status: errSecParam, message: "The value could not be encrypted.")
        }
        return EnclaveEnvelope.encode(wrappedKey: wrappedKey, sealed: sealed)
    }

    /// The companion account that versions up to 0.4.3 used to store the wrapped AES key.
    private func wrappedKeyName(for account: String) -> String {
        return FlutterSecureStorage.wrappedKeyPrefix + account
    }

    // MARK: - Operations

    /// Runs an operation and converts a thrown error to a failed response.
    private func respond(_ operation: () throws -> Any?) -> FlutterSecureStorageResponse {
        do {
            return FlutterSecureStorageResponse(status: errSecSuccess, value: try operation())
        } catch {
            let failure = asOSSecError(error)
            return FlutterSecureStorageResponse(status: failure.status, value: nil, message: failure.message)
        }
    }

    private func asOSSecError(_ error: Error) -> OSSecError {
        return (error as? OSSecError) ?? OSSecError(status: errSecParam, message: "\(error)")
    }

    /// Checks if a key exists in the keychain.
    /// This function checks both synchronizable and non-synchronizable states.
    internal func containsKey(params: KeychainQueryParameters) -> Result<Bool, OSSecError> {
        do {
            for scope in searchScopes(params) {
                for synchronizable in synchronizableStates(scope) {
                    for var query in try searchQueries(account: scope.key, synchronizable: synchronizable, params: scope) {
                        query[kSecReturnData] = false
                        let status = copyMatching(query, params: scope).status
                        if status == errSecSuccess { return .success(true) }
                        if status != errSecItemNotFound { return .failure(OSSecError(status: status)) }
                    }
                }
            }
            return .success(false)
        } catch {
            return .failure(asOSSecError(error))
        }
    }

    /// Reads all items from the keychain matching the query parameters.
    ///
    /// Fails when any of the queries fails, or when a Secure Enclave value cannot be decrypted right
    /// now: a partial result would look as if the missing items do not exist. Values that are proven
    /// to be lost are left out, because one of them would otherwise block all others for ever.
    /// `read` still reports them.
    internal func readAll(params: KeychainQueryParameters) -> FlutterSecureStorageResponse {
        return respond {
            var results: [String: String] = [:]
            var seen: Set<String> = []
            for scope in searchScopes(params) {
                for var query in try searchQueries(account: nil, synchronizable: isSynchronizable(scope), params: scope) {
                    query[kSecMatchLimit] = kSecMatchLimitAll
                    query[kSecReturnAttributes] = true
                    // The file keychain can't return the data of all items at once, so there they
                    // are listed first and then read one by one.
                    let readsOneByOne = usesFileKeychain(scope)
                    query[kSecReturnData] = !readsOneByOne

                    let (status, result) = copyMatching(query, params: scope)
                    if status == errSecItemNotFound { continue }
                    guard status == errSecSuccess else { throw OSSecError(status: status) }

                    for item in (result as? [[CFString: Any]]) ?? [] {
                        // Skip wrapped key items (companions of old Secure Enclave items) and keys
                        // that an earlier query already found, even if their value is left out.
                        guard let key = item[kSecAttrAccount] as? String,
                              !key.hasPrefix(FlutterSecureStorage.wrappedKeyPrefix),
                              !seen.contains(key) else { continue }
                        do {
                            let listed = (item[kSecValueData] as? Data).map {
                                StoredItem(data: $0, accessGroup: item[kSecAttrAccessGroup] as? String)
                            }
                            guard let stored = try readsOneByOne ? findItem(account: key, params: scope) : listed else { continue }
                            seen.insert(key)
                            // Without the option, Secure Enclave items are left out like any other
                            // item that is not text, so that they don't block reading the rest.
                            if !usesSecureEnclave(scope), EnclaveEnvelope.matches(stored.data) { continue }
                            results[key] = try value(of: stored, account: key, params: scope)
                        } catch let error as OSSecError {
                            if error.isValueLost { continue }
                            throw OSSecError(status: error.status, message: "Could not read '\(key)'. \(error.message ?? "")")
                        }
                    }
                }
            }
            return results
        }
    }

    /// Reads a single item from the keychain. The value is nil when the item does not exist.
    internal func read(params: KeychainQueryParameters) -> FlutterSecureStorageResponse {
        return respond {
            guard let account = params.key else {
                throw OSSecError(status: errSecParam, message: "A key is required.")
            }
            for scope in searchScopes(params) {
                if let item = try findItem(account: account, params: scope) {
                    return try value(of: item, account: account, params: scope)
                }
            }
            return nil
        }
    }

    /// Writes an item to the keychain. Updates if the key already exists.
    internal func write(params: KeychainQueryParameters, value: String) -> FlutterSecureStorageResponse {
        return respond {
            guard let account = params.key else {
                throw OSSecError(status: errSecParam, message: "A key is required.")
            }
            try validateForWrite(params)

            let plaintext = Data(value.utf8)
            var data = plaintext
            if usesSecureEnclave(params), let sealed = try seal(plaintext, params: params) {
                data = sealed
            }
            try store(data, account: account, params: params)

            // The new value no longer needs the wrapped key of an older version. The value is stored
            // at this point, so a failure here is not a failed write. A synchronizable write leaves
            // the local item, which still needs the key, as it was.
            if !isSynchronizable(params) {
                for scope in searchScopes(params) {
                    _ = keychain.delete(identityQuery(account: wrappedKeyName(for: account), synchronizable: false, params: scope))
                }
            }
            return nil
        }
    }

    /// Deletes an item from the keychain.
    internal func delete(params: KeychainQueryParameters) -> FlutterSecureStorageResponse {
        return respond {
            guard let account = params.key else {
                throw OSSecError(status: errSecParam, message: "A key is required.")
            }
            try performDelete(account: account, params: params)
            // If Secure Enclave flow is used, also remove the wrapped AES key of older versions.
            if usesSecureEnclave(params) {
                try performDelete(account: wrappedKeyName(for: account), params: params)
                try checkNoSyncedCopy(account: account, params: params)
            }
            return nil
        }
    }

    /// Deletes all items matching the query parameters.
    /// If Secure Enclave is enabled, also deletes the private key of this service and access group.
    internal func deleteAll(params: KeychainQueryParameters) -> FlutterSecureStorageResponse {
        return respond {
            try performDelete(account: nil, params: params)
            // Only after the items are gone, because they are unreadable without the key. A key that
            // stays behind is harmless and is used again by the next write.
            if usesSecureEnclave(params) {
                _ = keychain.delete(enclaveKeyQuery(service: params.service, accessGroup: accessGroup(params)))
                try checkNoSyncedCopy(account: nil, params: params)
            }
            return nil
        }
    }

    /// Deletes one account, or every account when nil, in both synchronizable states and whatever
    /// protection the items were stored with. With the Secure Enclave, only local items.
    private func performDelete(account: String?, params: KeychainQueryParameters) throws {
        if usesFileKeychain(params) {
            return try deleteFromFileKeychain(identityQuery(account: account, synchronizable: false, params: params))
        }
        let statuses = searchScopes(params).flatMap { scope in
            synchronizableStates(scope).map { synchronizable in
                keychain.delete(identityQuery(account: account, synchronizable: synchronizable, params: scope))
            }
        }
        // Every copy is tried. One that could not be deleted is an error, even if others were:
        // it would still be found afterwards.
        if let status = statuses.first(where: { $0 != errSecSuccess && $0 != errSecItemNotFound }) {
            throw OSSecError(status: status)
        }
    }

    /// Deletes every match from the file keychain, which only deletes the first one by default.
    ///
    /// Repeated until nothing is found, because success does not prove that: the query also covers
    /// the data protection keychain, whose success hides an error of the file keychain. The number
    /// of calls is limited in case an item stays without an error.
    private func deleteFromFileKeychain(_ identity: [CFString: Any]) throws {
        var query = identity
        query[kSecMatchLimit] = kSecMatchLimitAll
        for _ in 0..<1000 {
            let status = keychain.delete(query)
            if status == errSecItemNotFound { return }
            guard status == errSecSuccess else { throw OSSecError(status: status) }
        }
        throw OSSecError(status: errSecParam, message: "Not all items could be deleted.")
    }

    /// Fails when an iCloud copy remains after a delete with the Secure Enclave, which ignores
    /// synchronizable items. Such a copy is from before the option was used, or belongs to a storage
    /// that syncs. It is not deleted, because that would remove it from all devices of the user.
    private func checkNoSyncedCopy(account: String?, params: KeychainQueryParameters) throws {
        if usesFileKeychain(params) { return }
        for scope in searchScopes(params) {
            let status = keychain.copyMatching(identityQuery(account: account, synchronizable: true, params: scope)).status
            if status == errSecItemNotFound { continue }
            guard status == errSecSuccess else { throw OSSecError(status: status) }
            throw OSSecError(status: errSecParam, message: "The local data was deleted, but an iCloud copy remains. To delete it from all devices, call delete or deleteAll with useSecureEnclave: false.")
        }
    }

    internal func getPersistentReference(params: KeychainQueryParameters) -> FlutterSecureStorageResponse {
        var query = identityQuery(account: params.key, synchronizable: isSynchronizable(params), params: params)
        query[kSecReturnPersistentRef] = true
        let (status, result) = keychain.copyMatching(query)
        return FlutterSecureStorageResponse(status: status, value: result)
    }

    internal func getItemFromPersistentReference(_ persistentRef: Data) -> FlutterSecureStorageResponse {
        let (status, result) = keychain.copyMatching([
            kSecValuePersistentRef: persistentRef,
            kSecReturnAttributes: true,
            kSecReturnData: true
        ])
        return FlutterSecureStorageResponse(status: status, value: result)
    }
}
