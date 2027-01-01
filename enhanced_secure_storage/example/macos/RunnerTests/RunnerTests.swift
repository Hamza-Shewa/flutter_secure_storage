import Cocoa
import CryptoKit
import FlutterMacOS
import LocalAuthentication
import Security
import XCTest

@testable import enhanced_secure_storage_darwin

// Tests for EnhancedSecureStorageDarwinPlugin's event-channel behaviour around
// protected-data availability.  The applicationProtectedDataDidBecomeAvailable
// and applicationProtectedDataWillBecomeUnavailable delegate callbacks were
// present in the archived separate iOS/macOS plugins but were accidentally
// omitted when the two were merged into the unified darwin package.
// See https://github.com/juliansteenbakker/flutter_secure_storage/issues/1000
class RunnerTests: XCTestCase {

    // MARK: - Selector existence (fail fast if the method is simply missing)

    @available(macOS 12.0, *)
    func testPluginImplementsProtectedDataAvailableCallback() {
        let plugin = EnhancedSecureStorageDarwinPlugin()
        XCTAssertTrue(
            plugin.responds(to: NSSelectorFromString("applicationProtectedDataDidBecomeAvailable:")),
            "Plugin must implement applicationProtectedDataDidBecomeAvailable to emit events on the stream channel"
        )
    }

    @available(macOS 12.0, *)
    func testPluginImplementsProtectedDataWillBecomeUnavailableCallback() {
        let plugin = EnhancedSecureStorageDarwinPlugin()
        XCTAssertTrue(
            plugin.responds(to: NSSelectorFromString("applicationProtectedDataWillBecomeUnavailable:")),
            "Plugin must implement applicationProtectedDataWillBecomeUnavailable to emit events on the stream channel"
        )
    }

    // MARK: - Event-sink behaviour

    @available(macOS 12.0, *)
    func testProtectedDataAvailableEmitsTrueOnSink() {
        let plugin = EnhancedSecureStorageDarwinPlugin()
        var received: Any? = "not called"
        let sink: FlutterEventSink = { event in received = event }

        _ = plugin.onListen(withArguments: nil, eventSink: sink)

        let sel = NSSelectorFromString("applicationProtectedDataDidBecomeAvailable:")
        if plugin.responds(to: sel) {
            plugin.perform(sel, with: NSNotification(
                name: Notification.Name("applicationProtectedDataDidBecomeAvailable"),
                object: nil))
        }

        XCTAssertEqual(received as? Bool, true,
            "applicationProtectedDataDidBecomeAvailable must call eventSink(true)")
    }

    @available(macOS 12.0, *)
    func testProtectedDataWillBecomeUnavailableEmitsFalseOnSink() {
        let plugin = EnhancedSecureStorageDarwinPlugin()
        var received: Any? = "not called"
        let sink: FlutterEventSink = { event in received = event }

        _ = plugin.onListen(withArguments: nil, eventSink: sink)

        let sel = NSSelectorFromString("applicationProtectedDataWillBecomeUnavailable:")
        if plugin.responds(to: sel) {
            plugin.perform(sel, with: NSNotification(
                name: Notification.Name("applicationProtectedDataWillBecomeUnavailable"),
                object: nil))
        }

        XCTAssertEqual(received as? Bool, false,
            "applicationProtectedDataWillBecomeUnavailable must call eventSink(false)")
    }

    @available(macOS 12.0, *)
    func testProtectedDataEventWithNoListenerDoesNotCrash() {
        // Regression: calling the delegate with no active stream listener must
        // not crash (nil-sink guard must be in place).
        let plugin = EnhancedSecureStorageDarwinPlugin()
        let sel = NSSelectorFromString("applicationProtectedDataDidBecomeAvailable:")
        if plugin.responds(to: sel) {
            plugin.perform(sel, with: NSNotification(
                name: Notification.Name("applicationProtectedDataDidBecomeAvailable"),
                object: nil))
        }
    }

    @available(macOS 12.0, *)
    func testNoEventsEmittedAfterOnCancel() {
        let plugin = EnhancedSecureStorageDarwinPlugin()
        var received: Any? = nil
        let sink: FlutterEventSink = { event in received = event }

        _ = plugin.onListen(withArguments: nil, eventSink: sink)
        _ = plugin.onCancel(withArguments: nil)

        let sel = NSSelectorFromString("applicationProtectedDataDidBecomeAvailable:")
        if plugin.responds(to: sel) {
            plugin.perform(sel, with: NSNotification(
                name: Notification.Name("applicationProtectedDataDidBecomeAvailable"),
                object: nil))
        }

        XCTAssertNil(received,
            "No events should be emitted after the stream listener has been cancelled")
    }
}

// MARK: - Keychain behaviour

/// An in-memory keychain that behaves like the real one where it matters here, following Apple's
/// source (github.com/apple-oss-distributions/Security, SecDbQuery.c, SecItemDb.c and SecItem.cpp):
/// - account, service, access group and synchronizable state make an item unique, not its protection;
/// - accessibility filters searches. It is the protection of the access control for an item that has
///   one, so such an item is found like any other;
/// - access control in a search filters nothing;
/// - an update with only an accessibility level removes the access control;
/// - adding an existing item gives `errSecDuplicateItem`;
/// - a query without access group matches every group, and an item added without one gets the default;
/// - on macOS, a query without `kSecUseDataProtectionKeychain` covers the file keychain as well, which
///   knows no groups or accessibility, and can't return the data of all matches at once;
/// - a delete removes one match from the file keychain, or every match with `kSecMatchLimitAll`. Its
///   error is hidden when the same call deletes something from the other keychain.
private final class FakeKeychain: KeychainClient {
    struct Item {
        var account: String
        var service: String
        var group: String
        var synchronizable: Bool
        var accessible: String?
        var accessControl: SecAccessControl?
        var label: String?
        var isInvisible: Bool?
        var data: Data
        var isInFileKeychain = false
        /// The file keychain finds such an item, but only its owner can delete it.
        var isOwnedByAnotherApp = false

        init(_ account: String, _ data: Data, group: String = FakeKeychain.defaultGroup, synchronizable: Bool = false,
             accessible: CFString? = kSecAttrAccessibleWhenUnlocked, accessControl: SecAccessControl? = nil) {
            self.account = account
            self.service = FakeKeychain.service
            self.group = group
            self.synchronizable = synchronizable
            self.accessible = accessControl.map(FakeKeychain.protection(of:)) ?? accessible.map { $0 as String }
            self.accessControl = accessControl
            self.data = data
        }
    }

    struct Key {
        var tag: Data
        var group: String
        var key: SecKey
    }

    static let service = "service"
    static let defaultGroup = "TEAM.app"
    static let invalidOwnerEdit: OSStatus = -25244 // errSecInvalidOwnerEdit

    var items: [Item] = []
    var keys: [Key] = []
    var isSecureEnclaveAvailable = true
    var isSimulator = false
    /// Nil as on iOS before 18.
    var watchFlag: SecAccessControlCreateFlags? = .watch
    /// While locked, items that need an unlocked device can only be deleted.
    var isLocked = false
    /// Nil as on iOS. Tests for macOS set it.
    var legacyAccessGroup: String?
    var createKeyError: OSSecError?
    /// False makes a delete in the file keychain ignore `kSecMatchLimitAll`.
    var supportsDeletingAll = true

    /// Return a status to make a matching call fail before it changes anything.
    var failCopy: ([CFString: Any]) -> OSStatus? = { _ in nil }
    var failAdd: ([CFString: Any]) -> OSStatus? = { _ in nil }
    var failUpdate: ([CFString: Any]) -> OSStatus? = { _ in nil }
    var failDelete: ([CFString: Any]) -> OSStatus? = { _ in nil }
    var beforeAdd: () -> Void = {}

    func item(_ account: String, group: String = FakeKeychain.defaultGroup, synchronizable: Bool = false) -> Item? {
        return items.first { $0.account == account && $0.group == group && $0.synchronizable == synchronizable }
    }

    func text(_ account: String, group: String = FakeKeychain.defaultGroup, synchronizable: Bool = false) -> String? {
        return item(account, group: group, synchronizable: synchronizable).flatMap { String(data: $0.data, encoding: .utf8) }
    }

    // MARK: KeychainClient

    func copyMatching(_ query: [CFString: Any]) -> (status: OSStatus, result: AnyObject?) {
        if let status = failCopy(query) { return (status, nil) }
        if isKeyQuery(query) {
            guard let match = keys.first(where: { matches($0, query) }) else { return (errSecItemNotFound, nil) }
            return (errSecSuccess, match.key)
        }

        let found = items.filter { matches($0, query) }
        let wantsData = query[kSecReturnData] as? Bool == true
        if wantsData, wantsAll(query), targetsFileKeychain(query) {
            // errSecReturnDataUnsupported, which hides behind any result of the other keychain.
            let others = found.filter { !$0.isInFileKeychain }
            return others.isEmpty ? (errSecParam, nil) : (errSecSuccess, others.map { attributes(of: $0) } as AnyObject)
        }
        guard let first = found.first else { return (errSecItemNotFound, nil) }
        if wantsData, found.contains(where: isUnavailable) { return (errSecInteractionNotAllowed, nil) }
        let wantsAttributes = query[kSecReturnAttributes] as? Bool == true
        if wantsAll(query) {
            return (errSecSuccess, found.map { attributes(of: $0, withData: wantsData) } as AnyObject)
        }
        if wantsAttributes { return (errSecSuccess, attributes(of: first, withData: wantsData) as AnyObject) }
        return (errSecSuccess, wantsData ? first.data as AnyObject : nil)
    }

    func add(_ attributes: [CFString: Any]) -> OSStatus {
        if let status = failAdd(attributes) { return status }
        beforeAdd()
        guard let account = attributes[kSecAttrAccount] as? String,
              let data = attributes[kSecValueData] as? Data else { return errSecParam }
        var item = Item(
            account,
            data,
            group: attributes[kSecAttrAccessGroup] as? String ?? FakeKeychain.defaultGroup,
            synchronizable: attributes[kSecAttrSynchronizable] as? Bool ?? false
        )
        item.service = attributes[kSecAttrService] as? String ?? ""
        item.isInFileKeychain = targetsFileKeychain(attributes)
        if attributes[kSecAttrAccessControl] != nil, item.synchronizable { return errSecParam }
        apply(attributes, to: &item)
        guard !items.contains(where: {
            $0.account == item.account && $0.service == item.service && $0.isInFileKeychain == item.isInFileKeychain
                && $0.group == item.group && $0.synchronizable == item.synchronizable
        }) else { return errSecDuplicateItem }
        if isUnavailable(item) { return errSecInteractionNotAllowed }
        items.append(item)
        return errSecSuccess
    }

    func update(_ query: [CFString: Any], _ attributes: [CFString: Any]) -> OSStatus {
        // securityd rejects update queries that ask for a result.
        let resultKeys: [CFString] = [kSecReturnData, kSecReturnAttributes, kSecReturnRef, kSecReturnPersistentRef, kSecMatchLimit]
        if resultKeys.contains(where: { query[$0] != nil }) { return errSecParam }
        let indices = items.indices.filter { matches(items[$0], query) }
        if indices.isEmpty { return errSecItemNotFound }
        if let status = failUpdate(query) { return status }
        if indices.contains(where: { isUnavailable(items[$0]) }) { return errSecInteractionNotAllowed }
        for index in indices { apply(attributes, to: &items[index]) }
        return errSecSuccess
    }

    func delete(_ query: [CFString: Any]) -> OSStatus {
        if let status = failDelete(query) { return status }
        if isKeyQuery(query) {
            let count = keys.count
            keys.removeAll { matches($0, query) }
            return keys.count == count ? errSecItemNotFound : errSecSuccess
        }
        let found = items.indices.filter { matches(items[$0], query) }
        let others = found.filter { !items[$0].isInFileKeychain }
        var inFile = found.filter { items[$0].isInFileKeychain }
        if !wantsAll(query) || !supportsDeletingAll { inFile = Array(inFile.prefix(1)) }
        let deletable = inFile.filter { !items[$0].isOwnedByAnotherApp }

        for index in (others + deletable).sorted(by: >) { items.remove(at: index) }
        if !others.isEmpty { return errSecSuccess }
        if inFile.isEmpty { return errSecItemNotFound }
        return deletable.count == inFile.count ? errSecSuccess : FakeKeychain.invalidOwnerEdit
    }

    func createKey(_ attributes: [CFString: Any]) throws -> SecKey {
        if let error = createKeyError { throw error }
        let privateAttributes = attributes[kSecPrivateKeyAttrs] as? [CFString: Any] ?? [:]
        guard let tag = privateAttributes[kSecAttrApplicationTag] as? Data else {
            throw OSSecError(status: errSecParam, message: "missing tag")
        }
        let key = try FakeKeychain.softwareKey()
        keys.append(Key(tag: tag, group: privateAttributes[kSecAttrAccessGroup] as? String ?? FakeKeychain.defaultGroup, key: key))
        return key
    }

    /// A P-256 key in memory, which supports the same ECIES algorithm as an enclave key.
    static func softwareKey() throws -> SecKey {
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw OSSecError(status: errSecParam, message: error?.takeRetainedValue().localizedDescription)
        }
        return key
    }

    /// False makes every decryption fail although the key is there, like a key that can't be used yet.
    var canDecrypt = true

    func decrypt(_ data: Data, with privateKey: SecKey) throws -> Data {
        guard canDecrypt else { throw OSSecError(status: errSecDecode, message: "key not usable") }
        guard let plaintext = SecKeyCreateDecryptedData(
            privateKey, .eciesEncryptionCofactorX963SHA256AESGCM, data as CFData, nil
        ) as Data? else { throw OSSecError(status: errSecDecode, message: "wrong key") }
        return plaintext
    }

    // MARK: Matching

    private func wantsAll(_ query: [CFString: Any]) -> Bool {
        return query[kSecMatchLimit] as? String == kSecMatchLimitAll as String
    }

    private func targetsFileKeychain(_ query: [CFString: Any]) -> Bool {
        return query[kSecUseDataProtectionKeychain] as? Bool != true && query[kSecAttrAccessControl] == nil
            && query[kSecAttrSynchronizable] as? Bool != true
    }

    private func isUnavailable(_ item: Item) -> Bool {
        let afterFirstUnlock = [kSecAttrAccessibleAfterFirstUnlock as String, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String]
        return isLocked && !afterFirstUnlock.contains(item.accessible ?? "")
    }

    private func isKeyQuery(_ query: [CFString: Any]) -> Bool {
        return query[kSecClass] as? String == kSecClassKey as String
    }

    private func matches(_ key: Key, _ query: [CFString: Any]) -> Bool {
        if let tag = query[kSecAttrApplicationTag] as? Data, tag != key.tag { return false }
        if let group = query[kSecAttrAccessGroup] as? String, group != key.group { return false }
        return true
    }

    private func matches(_ item: Item, _ query: [CFString: Any]) -> Bool {
        if let account = query[kSecAttrAccount] as? String, account != item.account { return false }
        if let service = query[kSecAttrService] as? String, service != item.service { return false }
        if let label = query[kSecAttrLabel] as? String, label != item.label { return false }
        if let isInvisible = query[kSecAttrIsInvisible] as? Bool, isInvisible != item.isInvisible { return false }
        if item.isInFileKeychain { return targetsFileKeychain(query) }
        if let group = query[kSecAttrAccessGroup] as? String, group != item.group { return false }
        if (query[kSecAttrSynchronizable] as? Bool ?? false) != item.synchronizable { return false }
        if let accessible = query[kSecAttrAccessible] as? String, accessible != item.accessible { return false }
        return true
    }

    /// The accessibility level inside an access control. It has no public getter, so this compares
    /// with every combination the tests use.
    private static func protection(of accessControl: SecAccessControl) -> String {
        let levels = [
            kSecAttrAccessibleWhenUnlocked, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kSecAttrAccessibleAfterFirstUnlock,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        ]
        let flags: [SecAccessControlCreateFlags] = [[], .userPresence, .biometryAny, .biometryCurrentSet, [.biometryAny, .or, .watch]]
        for level in levels {
            for flags in flags {
                if let candidate = SecAccessControlCreateWithFlags(nil, level, flags, nil), CFEqual(candidate, accessControl) {
                    return level as String
                }
            }
        }
        fatalError("Add the flags of this access control to the list: \(accessControl)")
    }

    private func apply(_ attributes: [CFString: Any], to item: inout Item) {
        if let data = attributes[kSecValueData] as? Data { item.data = data }
        if let label = attributes[kSecAttrLabel] as? String { item.label = label }
        if let isInvisible = attributes[kSecAttrIsInvisible] as? Bool { item.isInvisible = isInvisible }
        if let accessible = attributes[kSecAttrAccessible] as? String {
            item.accessible = accessible
            item.accessControl = nil
        }
        if let accessControl = attributes[kSecAttrAccessControl] {
            item.accessControl = (accessControl as! SecAccessControl)
            item.accessible = FakeKeychain.protection(of: accessControl as! SecAccessControl)
        }
    }

    private func attributes(of item: Item, withData: Bool = true) -> [CFString: Any] {
        var attributes: [CFString: Any] = [kSecAttrAccount: item.account]
        if !item.isInFileKeychain { attributes[kSecAttrAccessGroup] = item.group }
        if withData { attributes[kSecValueData] = item.data }
        return attributes
    }
}

class KeychainStorageTests: XCTestCase {
    private var keychain: FakeKeychain!
    private var storage: FlutterSecureStorage!

    override func setUp() {
        super.setUp()
        keychain = FakeKeychain()
        storage = FlutterSecureStorage(keychain: keychain)
    }

    private func params(
        _ key: String? = "key",
        flags: String? = nil,
        enclave: Bool = false,
        accessibility: String? = "unlocked",
        synchronizable: Bool = false,
        group: String? = nil,
        dataProtection: Bool = true,
        label: String? = nil
    ) -> KeychainQueryParameters {
        return KeychainQueryParameters(
            key: key,
            accessGroup: group,
            service: FakeKeychain.service,
            isSynchronizable: synchronizable,
            accessibilityLevel: accessibility,
            usesDataProtectionKeychain: dataProtection,
            itemLabel: label,
            accessControlFlags: flags,
            useSecureEnclave: enclave
        )
    }

    private func accessControl(_ flags: SecAccessControlCreateFlags, protection: CFString = kSecAttrAccessibleWhenUnlocked) -> SecAccessControl {
        return SecAccessControlCreateWithFlags(nil, protection, flags, nil)!
    }

    private func assertStored(
        _ params: KeychainQueryParameters, _ value: String, file: StaticString = #filePath, line: UInt = #line
    ) {
        let response = storage.write(params: params, value: value)
        XCTAssertEqual(response.status, errSecSuccess, response.message ?? "", file: file, line: line)
    }

    private func assertReads(
        _ params: KeychainQueryParameters, _ value: String?, file: StaticString = #filePath, line: UInt = #line
    ) {
        let response = storage.read(params: params)
        XCTAssertEqual(response.status, errSecSuccess, response.message ?? "", file: file, line: line)
        XCTAssertEqual(response.value as? String, value, file: file, line: line)
    }

    private func assertProtected(
        _ item: FakeKeychain.Item?, by flags: SecAccessControlCreateFlags, file: StaticString = #filePath, line: UInt = #line
    ) {
        guard let stored = item?.accessControl else {
            return XCTFail("The item has no access control", file: file, line: line)
        }
        XCTAssertTrue(CFEqual(stored, accessControl(flags)), "Unexpected access control: \(stored)", file: file, line: line)
    }

    // MARK: Never store with less protection than requested

    func testUnknownFlagFailsAndStoresNothing() {
        let response = storage.write(params: params(flags: "[biometryAny, faceOnly]"), value: "secret")

        XCTAssertEqual(response.status, errSecParam)
        XCTAssertEqual(response.message, "Unknown access control flag 'faceOnly'.")
        XCTAssertTrue(keychain.items.isEmpty)
    }

    func testUnknownAccessibilityFailsAndStoresNothing() {
        let response = storage.write(params: params(accessibility: "always"), value: "secret")

        XCTAssertEqual(response.status, errSecParam)
        XCTAssertTrue(keychain.items.isEmpty)
    }

    func testFlagsWithoutAccessibilityAreStillApplied() {
        assertStored(params(flags: "[userPresence]", accessibility: nil), "secret")

        assertProtected(keychain.item("key"), by: .userPresence)
    }

    func testEmptyFlagListStoresAPlainItem() {
        assertStored(params(flags: "[]"), "secret")

        XCTAssertNil(keychain.item("key")?.accessControl)
        XCTAssertEqual(keychain.item("key")?.accessible, kSecAttrAccessibleWhenUnlocked as String)
    }

    func testWatchFlagIsApplied() {
        assertStored(params(flags: "[biometryAny, or, watch]"), "secret")

        assertProtected(keychain.item("key"), by: [.biometryAny, .or, .watch])
    }

    func testUnavailableWatchIsIgnoredOnlyAsAnAlternative() {
        keychain.watchFlag = nil

        // Without the watch, the other constraint is required, which is stricter.
        assertStored(params(flags: "[biometryAny, or, watch]"), "secret")
        assertProtected(keychain.item("key"), by: .biometryAny)

        keychain.items = []
        for flags in [
            "[watch]", "[biometryAny, watch]", "[biometryAny, and, watch]", "[or, watch]",
            "[applicationPassword, or, watch]", "[privateKeyUsage, or, watch]", "[biometryAny, or, and, watch]"
        ] {
            let response = storage.write(params: params(flags: flags), value: "secret")
            XCTAssertEqual(response.status, errSecUnimplemented, flags)
            XCTAssertTrue(response.message?.contains("'watch'") ?? false, flags)
        }
        XCTAssertTrue(keychain.items.isEmpty)
    }

    func testFlagsWithSynchronizableFailAndStoreNothing() {
        let response = storage.write(params: params(flags: "[userPresence]", synchronizable: true), value: "secret")

        XCTAssertEqual(response.status, errSecParam)
        XCTAssertTrue(response.message?.contains("synchronizable") ?? false)
        XCTAssertTrue(keychain.items.isEmpty)
    }

    func testFlagsWithoutDataProtectionKeychainFailAndStoreNothing() {
        for enclave in [false, true] {
            let response = storage.write(
                params: params(flags: enclave ? nil : "[userPresence]", enclave: enclave, dataProtection: false),
                value: "secret"
            )
            XCTAssertEqual(response.status, errSecParam)
            XCTAssertTrue(response.message?.contains("usesDataProtectionKeychain") ?? false)
        }
        XCTAssertTrue(keychain.items.isEmpty)
    }

    func testEnclaveIgnoresSynchronizable() {
        assertStored(params(enclave: true, synchronizable: true), "secret")

        XCTAssertEqual(keychain.items.map { $0.synchronizable }, [false])
        assertReads(params(enclave: true, synchronizable: true), "secret")
    }

    // MARK: Never lose an item on a failed write

    func testFailedUpdateKeepsTheOldItem() {
        keychain.items = [.init("key", Data("old".utf8))]
        keychain.failUpdate = { _ in errSecNotAvailable }

        let response = storage.write(params: params(), value: "new")

        XCTAssertEqual(response.status, errSecNotAvailable)
        XCTAssertEqual(keychain.text("key"), "old")
        XCTAssertEqual(keychain.items.count, 1)
    }

    func testLockedItemIsReplacedWhenTheNewLevelIsAvailable() {
        // For example a token refreshed in the background, after the app switched to first_unlock.
        for leftover in [false, true] {
            keychain.items = [.init("key", Data("old".utf8))]
            // Left by a process that was killed during such a write.
            if leftover { keychain.items.append(.init("fss.wrapped.fss.probe", Data(), accessible: kSecAttrAccessibleAfterFirstUnlock)) }
            keychain.isLocked = true

            assertStored(params(accessibility: "first_unlock"), "new")

            XCTAssertEqual(keychain.items.map { $0.account }, ["key"])
            XCTAssertEqual(keychain.item("key")?.accessible, kSecAttrAccessibleAfterFirstUnlock as String)
            assertReads(params(accessibility: "first_unlock"), "new")
            keychain.isLocked = false
        }
    }

    func testLockedItemIsKeptWhenItCannotBeReplaced() {
        func assertKept(_ params: KeychainQueryParameters, line: UInt = #line) {
            keychain.items = [.init("key", Data("old".utf8), synchronizable: params.isSynchronizable == true)]
            keychain.isLocked = true
            XCTAssertEqual(storage.write(params: params, value: "new").status, errSecInteractionNotAllowed, line: line)
            XCTAssertEqual(keychain.items.map { $0.data }, [Data("old".utf8)], line: line)
        }

        // The new value would need an unlocked device as well.
        assertKept(params())
        // Access control is not applied without the user.
        assertKept(params(flags: "[userPresence]", accessibility: "first_unlock"))
        // The new item would be refused for another reason.
        keychain.failAdd = { $0[kSecAttrSynchronizable] as? Bool == true ? errSecParam : nil }
        assertKept(params(accessibility: "first_unlock_this_device", synchronizable: true))
        keychain.failAdd = { _ in nil }
        // The old item can't be removed.
        keychain.failDelete = { $0[kSecAttrAccount] as? String == "key" ? errSecInteractionNotAllowed : nil }
        assertKept(params(accessibility: "first_unlock"))
    }

    func testFailedAddIsReported() {
        keychain.failAdd = { _ in errSecNotAvailable }

        XCTAssertEqual(storage.write(params: params(), value: "new").status, errSecNotAvailable)
    }

    func testItemThatAppearsDuringTheWriteIsUpdated() {
        keychain.beforeAdd = { [unowned keychain = keychain!] in
            keychain.items = [.init("key", Data("other process".utf8), accessible: kSecAttrAccessibleAfterFirstUnlock)]
        }

        assertStored(params(flags: "[userPresence]"), "new")

        XCTAssertEqual(keychain.items.count, 1)
        XCTAssertEqual(keychain.text("key"), "new")
        assertProtected(keychain.item("key"), by: .userPresence)
    }

    func testNewlyRequestedFlagsReachAnUnprotectedItem() {
        for accessible in [kSecAttrAccessibleWhenUnlocked, kSecAttrAccessibleAfterFirstUnlock] {
            keychain.items = [.init("key", Data("old".utf8), accessible: accessible)]

            assertReads(params(flags: "[userPresence]"), "old")
            assertStored(params(flags: "[userPresence]"), "new")

            XCTAssertEqual(keychain.items.count, 1)
            XCTAssertEqual(keychain.text("key"), "new")
            assertProtected(keychain.item("key"), by: .userPresence)
        }
    }

    func testItemWithFlagsIsFoundAndOverwrittenWithoutThem() throws {
        assertStored(params(flags: "[userPresence]"), "old")

        assertReads(params(), "old")
        XCTAssertTrue(try storage.containsKey(params: params()).get())
        XCTAssertEqual(storage.readAll(params: params(nil)).value as? [String: String], ["key": "old"])

        assertStored(params(), "new")
        XCTAssertEqual(keychain.items.count, 1)
        XCTAssertNil(keychain.item("key")?.accessControl)
        assertReads(params(), "new")
    }

    func testChangedFlagsReplaceTheOldFlags() {
        assertStored(params(flags: "[userPresence]"), "old")
        assertStored(params(flags: "[biometryCurrentSet]"), "new")

        XCTAssertEqual(keychain.items.count, 1)
        assertProtected(keychain.item("key"), by: .biometryCurrentSet)
    }

    func testWriteWithoutSyncKeepsTheICloudCopy() {
        keychain.items = [.init("key", Data("cloud".utf8), synchronizable: true)]

        assertStored(params(synchronizable: false), "local")

        XCTAssertEqual(keychain.text("key", synchronizable: true), "cloud")
        XCTAssertEqual(keychain.text("key", synchronizable: false), "local")
        assertReads(params(synchronizable: false), "local")
        assertReads(params(synchronizable: true), "cloud")
    }

    func testDeleteReportsACopyThatStays() {
        for (failing, remaining) in [(true, true), (false, false)] {
            for deleteAll in [false, true] {
                keychain.items = [.init("key", Data("a".utf8), synchronizable: true), .init("key", Data("b".utf8))]
                keychain.failDelete = { $0[kSecAttrSynchronizable] as? Bool == failing ? errSecNotAvailable : nil }

                let response = deleteAll ? storage.deleteAll(params: params(nil)) : storage.delete(params: params())

                XCTAssertEqual(response.status, errSecNotAvailable)
                XCTAssertEqual(keychain.items.map { $0.synchronizable }, [remaining])
            }
        }
    }

    func testDeleteRemovesBothSynchronizableStates() {
        keychain.items = [.init("key", Data("a".utf8), synchronizable: true), .init("key", Data("b".utf8)), .init("other", Data("c".utf8))]

        XCTAssertEqual(storage.delete(params: params()).status, errSecSuccess)

        XCTAssertEqual(keychain.items.map { $0.account }, ["other"])
    }

    // MARK: Items stored by older versions or with other options

    func testItemInLegacyEnvelopeIsReadAndOverwritten() throws {
        // Versions before 0.3.0 always used SecAccessControl, even without flags (#1158).
        keychain.items = [.init("key", Data("old".utf8), accessControl: accessControl([]))]

        assertReads(params(), "old")
        XCTAssertTrue(try storage.containsKey(params: params()).get())
        XCTAssertEqual(storage.readAll(params: params(nil)).value as? [String: String], ["key": "old"])

        assertStored(params(), "new")
        XCTAssertEqual(keychain.items.count, 1)
        assertReads(params(), "new")
    }

    func testItemWithOtherAccessibilityIsReadAndMigrated() throws {
        // #1269
        keychain.items = [.init("key", Data("old".utf8), accessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly)]

        assertReads(params(), "old")
        XCTAssertTrue(try storage.containsKey(params: params()).get())
        XCTAssertEqual(storage.readAll(params: params(nil)).value as? [String: String], ["key": "old"])

        assertStored(params(), "new")
        XCTAssertEqual(keychain.items.count, 1)
        XCTAssertEqual(keychain.item("key")?.accessible, kSecAttrAccessibleWhenUnlocked as String)
        assertReads(params(), "new")
    }

    func testChangingTheLabelKeepsItemsVisible() throws {
        assertStored(params(label: "First"), "value")

        assertReads(params(label: "Second"), "value")
        XCTAssertTrue(try storage.containsKey(params: params(label: "Second")).get())
        XCTAssertEqual(storage.readAll(params: params(nil, label: "Second")).value as? [String: String], ["key": "value"])

        assertStored(params(label: "Second"), "new")
        XCTAssertEqual(keychain.items.map { $0.label }, ["Second"])
        XCTAssertEqual(storage.delete(params: params(label: "Third")).status, errSecSuccess)
        XCTAssertTrue(keychain.items.isEmpty)
    }

    func testPersistentReferenceOptionIsIgnored() {
        var options = params()
        options.shouldReturnPersistentReference = true

        assertStored(options, "value")
        assertReads(options, "value")
        options.key = nil
        XCTAssertEqual(storage.readAll(params: options).value as? [String: String], ["key": "value"])
    }

    func testAccessGroupSeparatesItems() {
        assertStored(params(group: "TEAM.a"), "a")
        assertStored(params(group: "TEAM.b"), "b")

        XCTAssertEqual(keychain.text("key", group: "TEAM.a"), "a")
        assertReads(params(group: "TEAM.b"), "b")
    }

    // MARK: Items that macOS versions up to 0.4.3 stored in the default group, ignoring groupId

    func testGroupFindsItemsStoredWhileItWasIgnored() throws {
        keychain.items = [.init("key", Data("old".utf8)), .init("other", Data("b".utf8), group: "TEAM.b")]
        let options = params(group: "TEAM.a")

        assertReads(options, nil) // iOS always used the group.

        keychain.legacyAccessGroup = FakeKeychain.defaultGroup
        assertReads(options, "old")
        XCTAssertTrue(try storage.containsKey(params: options).get())
        XCTAssertEqual(storage.readAll(params: params(nil, group: "TEAM.a")).value as? [String: String], ["key": "old"])
        // Only the default group is searched as well, not every group of the app.
        assertReads(params("other", group: "TEAM.a"), nil)
        XCTAssertFalse(try storage.containsKey(params: params("other", group: "TEAM.a")).get())
    }

    func testItemInTheGroupWinsOverTheDefaultGroup() {
        keychain.legacyAccessGroup = FakeKeychain.defaultGroup
        keychain.items = [.init("key", Data("old".utf8)), .init("key", Data("new".utf8), group: "TEAM.a")]

        assertReads(params(group: "TEAM.a"), "new")
        XCTAssertEqual(storage.readAll(params: params(nil, group: "TEAM.a")).value as? [String: String], ["key": "new"])
    }

    func testWriteMovesTheItemToItsGroup() {
        keychain.legacyAccessGroup = FakeKeychain.defaultGroup
        for alreadyInGroup in [false, true] {
            keychain.items = [.init("key", Data("old".utf8))]
            if alreadyInGroup { keychain.items.append(.init("key", Data("older".utf8), group: "TEAM.a")) }

            assertStored(params(group: "TEAM.a"), "new")

            XCTAssertEqual(keychain.items.map { $0.group }, ["TEAM.a"])
            assertReads(params(group: "TEAM.a"), "new")
        }
    }

    func testFailedWriteToTheGroupKeepsTheOldItem() {
        keychain.legacyAccessGroup = FakeKeychain.defaultGroup
        keychain.items = [.init("key", Data("old".utf8))]
        keychain.failAdd = { _ in errSecNotAvailable }

        XCTAssertEqual(storage.write(params: params(group: "TEAM.a"), value: "new").status, errSecNotAvailable)

        assertReads(params(group: "TEAM.a"), "old")
    }

    func testOldCopyThatCannotBeRemovedIsReported() {
        keychain.legacyAccessGroup = FakeKeychain.defaultGroup
        keychain.items = [.init("key", Data("old".utf8))]
        keychain.failDelete = { _ in errSecNotAvailable }

        let response = storage.write(params: params(group: "TEAM.a"), value: "new")

        XCTAssertEqual(response.status, errSecNotAvailable)
        XCTAssertTrue(response.message?.contains("old copy") ?? false, response.message ?? "no message")
    }

    func testDeleteCoversTheDefaultGroupButNoOther() {
        keychain.legacyAccessGroup = FakeKeychain.defaultGroup
        for deleteAll in [false, true] {
            keychain.items = ["TEAM.a", FakeKeychain.defaultGroup, "TEAM.b"].map { .init("key", Data("x".utf8), group: $0) }

            let response = deleteAll ? storage.deleteAll(params: params(nil, group: "TEAM.a")) : storage.delete(params: params(group: "TEAM.a"))

            XCTAssertEqual(response.status, errSecSuccess)
            XCTAssertEqual(keychain.items.map { $0.group }, ["TEAM.b"])
        }
    }

    func testOldEnclaveValueInTheDefaultGroupIsReadAndMoved() throws {
        keychain.legacyAccessGroup = FakeKeychain.defaultGroup
        try storeInOldEnclaveFormat("old")
        let options = params(enclave: true, group: "TEAM.a")

        assertReads(options, "old")
        XCTAssertEqual(storage.readAll(params: params(nil, enclave: true, group: "TEAM.a")).value as? [String: String], ["key": "old"])

        assertStored(options, "new")
        XCTAssertEqual(keychain.items.map { "\($0.group) \($0.account)" }, ["TEAM.a key"])
        assertReads(options, "new")
    }

    func testFileKeychainNeverUsesAccessGroupOrSynchronizable() throws {
        var queries: [[CFString: Any]] = []
        keychain.failCopy = { queries.append($0); return nil }
        let options = params(group: "TEAM.a", dataProtection: false)

        assertStored(options, "value")
        XCTAssertEqual(keychain.items.map { $0.group }, [FakeKeychain.defaultGroup])
        XCTAssertTrue(try storage.containsKey(params: options).get())
        assertReads(options, "value")
        XCTAssertFalse(queries.isEmpty)
        XCTAssertFalse(queries.contains { $0[kSecAttrAccessGroup] != nil || $0[kSecAttrSynchronizable] as? Bool == true })
    }

    func testReadAllFromTheFileKeychain() {
        let options = params(nil, dataProtection: false)
        XCTAssertEqual(storage.readAll(params: options).value as? [String: String], [:])

        assertStored(params("a", dataProtection: false), "1")
        assertStored(params("b", dataProtection: false), "2")
        XCTAssertEqual(storage.readAll(params: options).value as? [String: String], ["a": "1", "b": "2"])

        // `read` finds items in the other keychain too, if the app may use it.
        keychain.items.append(.init("c", Data("3".utf8)))
        assertReads(params("c", dataProtection: false), "3")
        XCTAssertEqual(storage.readAll(params: options).value as? [String: String], ["a": "1", "b": "2", "c": "3"])
    }

    func testReadAllUsesNoQueryPerItemElsewhere() {
        // Each query for an item with access control can show its own prompt.
        assertStored(params("a", flags: "[userPresence]"), "1")
        var accounts: [String] = []
        keychain.failCopy = { ($0[kSecAttrAccount] as? String).map { accounts.append($0) }; return nil }

        XCTAssertEqual(storage.readAll(params: params(nil)).value as? [String: String], ["a": "1"])
        XCTAssertEqual(accounts, [])
    }

    func testReadAllFromTheFileKeychainNamesTheItemThatFails() {
        assertStored(params("a", dataProtection: false), "1")
        assertStored(params("b", dataProtection: false), "2")
        keychain.failCopy = { $0[kSecAttrAccount] as? String == "b" ? errSecAuthFailed : nil }

        let response = storage.readAll(params: params(nil, dataProtection: false))

        XCTAssertEqual(response.status, errSecAuthFailed)
        XCTAssertTrue(response.message?.contains("'b'") ?? false, response.message ?? "no message")
    }

    func testDeleteAllEmptiesTheFileKeychain() {
        for supportsDeletingAll in [true, false] {
            keychain.supportsDeletingAll = supportsDeletingAll
            for key in ["a", "b", "c"] { assertStored(params(key, dataProtection: false), key) }
            XCTAssertEqual(keychain.items.filter { $0.isInFileKeychain }.count, 3)

            XCTAssertEqual(storage.deleteAll(params: params(nil, dataProtection: false)).status, errSecSuccess)

            XCTAssertEqual(keychain.items.map { $0.account }, [])
        }
    }

    func testDeleteFromTheFileKeychainKeepsOtherKeys() {
        for key in ["a", "b", "c"] { assertStored(params(key, dataProtection: false), key) }

        XCTAssertEqual(storage.delete(params: params("b", dataProtection: false)).status, errSecSuccess)

        XCTAssertEqual(keychain.items.map { $0.account }, ["a", "c"])
    }

    func testDeleteAllReportsAnItemThatStaysInTheFileKeychain() {
        for key in ["a", "b", "c"] { assertStored(params(key, dataProtection: false), key) }
        keychain.items[0].isOwnedByAnotherApp = true
        // Deleting this one makes the first call succeed.
        keychain.items.append(.init("d", Data("d".utf8)))

        let response = storage.deleteAll(params: params(nil, dataProtection: false))

        XCTAssertEqual(response.status, FakeKeychain.invalidOwnerEdit)
        XCTAssertEqual(keychain.items.map { $0.account }, ["a"])
    }

    func testDeleteAllEndsWhenTheFileKeychainKeepsAnItemWithoutAnError() {
        assertStored(params(dataProtection: false), "value")
        keychain.failDelete = { _ in errSecSuccess }

        let response = storage.deleteAll(params: params(nil, dataProtection: false))

        XCTAssertEqual(response.status, errSecParam)
        XCTAssertEqual(response.message, "Not all items could be deleted.")
    }

    func testMissingKeyWithoutKeychainEntitlementIsNotAnError() throws {
        // An access control query always targets the data protection keychain, which fails without
        // the entitlement that `usesDataProtectionKeychain: false` lets an app omit.
        keychain.failCopy = { $0[kSecAttrAccessControl] != nil ? errSecMissingEntitlement : nil }

        assertReads(params(dataProtection: false), nil)
        XCTAssertFalse(try storage.containsKey(params: params(dataProtection: false)).get())
        XCTAssertEqual(storage.readAll(params: params(nil, dataProtection: false)).status, errSecSuccess)

        XCTAssertEqual(storage.read(params: params()).status, errSecMissingEntitlement)
    }

    // MARK: Errors are not hidden

    func testReadAllReportsErrorsOfFallbackQueries() {
        keychain.items = [.init("key", Data("value".utf8))]
        let failures: [([CFString: Any]) -> Bool] = [
            { $0[kSecAttrAccessControl] != nil },
            { $0[kSecAttrAccessible] as? String == kSecAttrAccessibleAfterFirstUnlock as String }
        ]
        for fails in failures {
            keychain.failCopy = { fails($0) ? errSecInteractionNotAllowed : nil }

            let response = storage.readAll(params: params(nil))

            XCTAssertEqual(response.status, errSecInteractionNotAllowed)
            XCTAssertNil(response.value)
        }
    }

    func testContainsKeyReportsErrors() {
        keychain.failCopy = { _ in errSecInteractionNotAllowed }

        guard case .failure(let error) = storage.containsKey(params: params()) else {
            return XCTFail("Expected an error")
        }
        XCTAssertEqual(error.status, errSecInteractionNotAllowed)
    }

    // MARK: Secure Enclave

    /// Stores a value the way versions up to 0.4.3 did: ciphertext and wrapped key in two items,
    /// with the key tagged by service only.
    @available(macOS 10.15, *)
    private func storeInOldEnclaveFormat(_ value: String, account: String = "key", group: String = FakeKeychain.defaultGroup) throws {
        let tag = Data(("fss.enclave." + FakeKeychain.service).utf8)
        let privateKey: SecKey
        if let existing = keychain.keys.first(where: { $0.tag == tag }) {
            privateKey = existing.key
        } else {
            privateKey = try FakeKeychain.softwareKey()
            keychain.keys.append(.init(tag: tag, group: FakeKeychain.defaultGroup, key: privateKey))
        }
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(privateKey))
        let aesKey = SymmetricKey(size: .bits256)
        let keyData = aesKey.withUnsafeBytes { Data($0) }
        let wrappedKey = try XCTUnwrap(
            SecKeyCreateEncryptedData(publicKey, .eciesEncryptionCofactorX963SHA256AESGCM, keyData as CFData, nil) as Data?
        )
        let sealed = try XCTUnwrap(try AES.GCM.seal(Data(value.utf8), using: aesKey).combined)
        keychain.items.append(.init(account, sealed, group: group, accessControl: accessControl(.userPresence)))
        keychain.items.append(.init("fss.wrapped." + account, wrappedKey, group: group, accessControl: accessControl(.userPresence)))
    }

    func testEnclaveRoundTripUsesOneProtectedItem() throws {
        assertStored(params(enclave: true), "secret")

        XCTAssertEqual(keychain.items.map { $0.account }, ["key"])
        let item = try XCTUnwrap(keychain.item("key"))
        XCTAssertTrue(EnclaveEnvelope.matches(item.data))
        XCTAssertNil(item.data.range(of: Data("secret".utf8)), "The value must be encrypted")
        assertProtected(item, by: .userPresence)

        assertReads(params(enclave: true), "secret")
        XCTAssertEqual(storage.readAll(params: params(nil, enclave: true)).value as? [String: String], ["key": "secret"])

        assertStored(params(enclave: true), "")
        assertReads(params(enclave: true), "")
        XCTAssertEqual(keychain.keys.count, 1)
    }

    func testOldEnclaveFormatIsReadAndReplacedByOneItem() throws {
        try storeInOldEnclaveFormat("old")

        assertReads(params(enclave: true), "old")
        XCTAssertEqual(storage.readAll(params: params(nil, enclave: true)).value as? [String: String], ["key": "old"])

        assertStored(params(enclave: true), "new")
        XCTAssertEqual(keychain.items.map { $0.account }, ["key"])
        assertReads(params(enclave: true), "new")
    }

    func testFailedEnclaveOverwriteKeepsTheOldValue() throws {
        try storeInOldEnclaveFormat("old")
        keychain.failUpdate = { _ in errSecInteractionNotAllowed }

        XCTAssertEqual(storage.write(params: params(enclave: true), value: "new").status, errSecInteractionNotAllowed)
        assertReads(params(enclave: true), "old")

        keychain.failUpdate = { _ in nil }
        assertStored(params(enclave: true), "newer")
        keychain.failUpdate = { _ in errSecInteractionNotAllowed }

        XCTAssertEqual(storage.write(params: params(enclave: true), value: "newest").status, errSecInteractionNotAllowed)
        assertReads(params(enclave: true), "newer")
    }

    func testDamagedEnclaveItemIsAnError() throws {
        assertStored(params(enclave: true), "secret")
        let stored = try XCTUnwrap(keychain.item("key")).data
        var changedTag = stored
        changedTag[changedTag.count - 1] ^= 1
        var changedVersion = stored
        changedVersion[EnclaveEnvelope.magic.count] = 2
        var changedLength = stored
        changedLength[EnclaveEnvelope.magic.count + 1] = 0xFF

        for data in [changedTag, changedVersion, changedLength, Data(stored.prefix(20)), EnclaveEnvelope.magic] {
            keychain.items[0].data = data

            let response = storage.read(params: params(enclave: true))

            XCTAssertEqual(response.status, errSecDecode)
            XCTAssertNil(response.value)
            let all = storage.readAll(params: params(nil, enclave: true))
            if data == changedVersion {
                // A newer plugin version can still read it, so it is not lost.
                XCTAssertEqual(all.status, errSecDecode)
                XCTAssertTrue(all.message?.contains("'key'") ?? false, all.message ?? "no message")
            } else {
                XCTAssertEqual(all.value as? [String: String], [:], all.message ?? "")
            }
        }
    }

    func testReadAllLeavesOutValuesWhoseEnclaveKeyIsGone() throws {
        // As after a restore on another device, where the enclave key does not exist.
        assertStored(params("lost", enclave: true), "secret")
        keychain.keys = []
        XCTAssertEqual(storage.readAll(params: params(nil, enclave: true)).value as? [String: String], [:])

        // The next write creates a key that can't decrypt the old value either.
        assertStored(params("new", enclave: true), "value")
        XCTAssertEqual(storage.readAll(params: params(nil, enclave: true)).value as? [String: String], ["new": "value"])

        // The loss stays visible for the key itself, and nothing is deleted.
        XCTAssertEqual(storage.read(params: params("lost", enclave: true)).status, errSecDecode)
        XCTAssertTrue(try storage.containsKey(params: params("lost", enclave: true)).get())
        XCTAssertEqual(keychain.items.count, 2)
    }

    func testReadAllLeavesOutOldValuesThatLostTheirWrappedKey() throws {
        try storeInOldEnclaveFormat("a", account: "mixed")
        try storeInOldEnclaveFormat("b", account: "alone")
        try storeInOldEnclaveFormat("c", account: "good")
        // An interrupted overwrite paired a new wrapped key with the old value.
        let wrapped = keychain.items.firstIndex { $0.account == "fss.wrapped.mixed" }!
        keychain.items[wrapped].data = keychain.item("fss.wrapped.good")!.data
        keychain.items.removeAll { $0.account == "fss.wrapped.alone" }
        for index in keychain.items.indices where ["mixed", "alone"].contains(keychain.items[index].account) {
            keychain.items[index].data = Data([0x80]) + keychain.items[index].data // Never readable text.
        }

        XCTAssertEqual(storage.readAll(params: params(nil, enclave: true)).value as? [String: String], ["good": "c"])
        XCTAssertEqual(storage.read(params: params("mixed", enclave: true)).status, errSecDecode)
        XCTAssertEqual(storage.read(params: params("alone", enclave: true)).status, errSecDecode)
    }

    func testReadAllFailsWhileAnEnclaveKeyCannotBeUsed() {
        assertStored(params(enclave: true, group: "TEAM.a"), "secret")

        // The key is there but decrypts nothing at the moment, so the value may not be lost.
        keychain.canDecrypt = false
        var response = storage.readAll(params: params(nil, enclave: true, group: "TEAM.a"))
        XCTAssertEqual(response.status, errSecDecode)
        XCTAssertTrue(response.message?.contains("'key'") ?? false, response.message ?? "no message")
        keychain.canDecrypt = true

        // Looking up the key of the group fails, and there is no key without group.
        keychain.failCopy = {
            $0[kSecClass] as? String == kSecClassKey as String && $0[kSecAttrAccessGroup] != nil ? errSecInteractionNotAllowed : nil
        }
        response = storage.readAll(params: params(nil, enclave: true, group: "TEAM.a"))
        XCTAssertEqual(response.status, errSecInteractionNotAllowed)
        keychain.failCopy = { _ in nil }

        // The same when another enclave key exists that belongs to other values.
        assertStored(params("other", enclave: true), "other")
        keychain.failCopy = {
            $0[kSecClass] as? String == kSecClassKey as String && $0[kSecAttrAccessGroup] != nil ? errSecInteractionNotAllowed : nil
        }
        response = storage.readAll(params: params(nil, enclave: true, group: "TEAM.a"))
        XCTAssertEqual(response.status, errSecInteractionNotAllowed)
    }

    func testSynchronizableWriteKeepsTheKeyOfAnOldEnclaveValue() throws {
        try storeInOldEnclaveFormat("old")

        assertStored(params(synchronizable: true), "cloud")

        assertReads(params(enclave: true), "old")
    }

    func testReadWithoutEnclaveKeyIsAnErrorAndCreatesNoKey() throws {
        assertStored(params(enclave: true), "secret")
        keychain.keys = []

        let response = storage.read(params: params(enclave: true))

        XCTAssertEqual(response.status, errSecDecode)
        XCTAssertNil(response.value)
        XCTAssertTrue(keychain.keys.isEmpty)
    }

    func testOldEnclaveValueWithoutWrappedKeyIsAnError() throws {
        try storeInOldEnclaveFormat("old")
        // Fixed bytes instead of the random ciphertext: 0x80 can never start UTF-8 text.
        keychain.items[0].data = Data([0x80]) + keychain.items[0].data
        keychain.items.removeAll { $0.account == "fss.wrapped.key" }

        let response = storage.read(params: params(enclave: true))

        XCTAssertEqual(response.status, errSecDecode)
        XCTAssertNil(response.value)
    }

    func testTemporaryKeyFailureDoesNotReplaceTheEnclaveKey() {
        assertStored(params(enclave: true), "secret")
        keychain.failCopy = { $0[kSecClass] as? String == kSecClassKey as String ? errSecInteractionNotAllowed : nil }

        XCTAssertEqual(storage.write(params: params(enclave: true), value: "new").status, errSecInteractionNotAllowed)
        XCTAssertEqual(storage.read(params: params(enclave: true)).status, errSecInteractionNotAllowed)
        XCTAssertEqual(keychain.keys.count, 1)

        keychain.failCopy = { _ in nil }
        assertReads(params(enclave: true), "secret")
    }

    func testPlainItemIsReadWithEnclaveAndUpgradedOnWrite() throws {
        keychain.items = [.init("key", Data("plain".utf8))]

        assertReads(params(enclave: true), "plain")
        XCTAssertEqual(storage.readAll(params: params(nil, enclave: true)).value as? [String: String], ["key": "plain"])

        assertStored(params(enclave: true), "secret")
        XCTAssertEqual(keychain.items.count, 1)
        XCTAssertTrue(EnclaveEnvelope.matches(try XCTUnwrap(keychain.item("key")).data))
        assertProtected(keychain.item("key"), by: .userPresence)
    }

    func testPlainValueNextToAnOldWrappedKeyIsRead() throws {
        // An old version wrote with the enclave, and later without it, which left the wrapped key.
        try storeInOldEnclaveFormat("old")
        for plain in ["plain", "", "a plain value that is longer than a nonce and a tag"] {
            keychain.items[0].data = Data(plain.utf8)

            assertReads(params(enclave: true), plain)
            XCTAssertEqual(storage.readAll(params: params(nil, enclave: true)).value as? [String: String], ["key": plain])
        }

        keychain.keys = []
        assertReads(params(enclave: true), "a plain value that is longer than a nonce and a tag")
    }

    func testEnclaveItemReadWithoutTheOptionIsAnError() {
        assertStored(params("enclave", enclave: true), "secret")
        assertStored(params("plain"), "text")

        XCTAssertEqual(storage.read(params: params("enclave")).status, errSecDecode)
        XCTAssertEqual(storage.readAll(params: params(nil)).value as? [String: String], ["plain": "text"])
    }

    func testPlainWriteOverOldEnclaveItemStaysReadable() throws {
        try storeInOldEnclaveFormat("old")

        assertStored(params(), "plain")

        XCTAssertEqual(keychain.items.map { $0.account }, ["key"])
        assertReads(params(), "plain")
        assertReads(params(enclave: true), "plain")
    }

    func testFallbackWithoutEnclaveKeepsAccessControl() {
        for (flags, expected) in [(nil, .userPresence), ("[biometryAny]", .biometryAny)] as [(String?, SecAccessControlCreateFlags)] {
            keychain.items = []
            keychain.isSecureEnclaveAvailable = false

            assertStored(params(flags: flags, enclave: true), "secret")

            XCTAssertEqual(keychain.text("key"), "secret")
            assertProtected(keychain.item("key"), by: expected)
            assertReads(params(flags: flags, enclave: true), "secret")
            XCTAssertEqual(storage.delete(params: params(flags: flags, enclave: true)).status, errSecSuccess)
            assertReads(params(flags: flags, enclave: true), nil)
        }
    }

    func testKeyCreationFailureFallsBackOnlyOnSimulator() {
        keychain.createKeyError = OSSecError(status: errSecNotAvailable, message: "no enclave")

        let response = storage.write(params: params(enclave: true), value: "secret")
        XCTAssertEqual(response.status, errSecNotAvailable)
        XCTAssertEqual(response.message, "no enclave")
        XCTAssertTrue(keychain.items.isEmpty)

        keychain.isSimulator = true
        assertStored(params(enclave: true), "secret")
        assertProtected(keychain.item("key"), by: .userPresence)
        assertReads(params(enclave: true), "secret")
    }

    func testDeleteAllKeepsTheEnclaveKeysOfOtherGroups() {
        assertStored(params("none", enclave: true), "none")
        assertStored(params("a", enclave: true, group: "TEAM.a"), "a")
        assertStored(params("b", enclave: true, group: "TEAM.b"), "b")
        XCTAssertEqual(keychain.keys.map { $0.group }, [FakeKeychain.defaultGroup, "TEAM.a", "TEAM.b"])

        XCTAssertEqual(storage.deleteAll(params: params(nil, enclave: true, group: "TEAM.a")).status, errSecSuccess)

        XCTAssertEqual(keychain.keys.map { $0.group }, [FakeKeychain.defaultGroup, "TEAM.b"])
        assertReads(params("a", enclave: true, group: "TEAM.a"), nil)
        assertReads(params("b", enclave: true, group: "TEAM.b"), "b")
        assertReads(params("none", enclave: true), "none")
    }

    func testDeleteWithEnclaveReportsAnICloudCopy() throws {
        for deleteAll in [false, true] {
            keychain.items = [.init("key", Data("cloud".utf8), synchronizable: true)]
            try storeInOldEnclaveFormat("local")
            assertReads(params(enclave: true), "local")

            let response = deleteAll
                ? storage.deleteAll(params: params(nil, enclave: true))
                : storage.delete(params: params(enclave: true))

            XCTAssertEqual(response.status, errSecParam)
            XCTAssertTrue(response.message?.contains("iCloud") ?? false, response.message ?? "no message")
            // Only the copy that would also disappear from other devices stays.
            XCTAssertEqual(keychain.items.map { $0.synchronizable }, [true])
        }

        // The way out that the message names.
        XCTAssertEqual(storage.delete(params: params()).status, errSecSuccess)
        XCTAssertTrue(keychain.items.isEmpty)
    }

    func testDeleteWithEnclaveIgnoresTheICloudCopyOfAnotherKey() {
        keychain.items = [.init("other", Data("cloud".utf8), synchronizable: true)]
        assertStored(params(enclave: true), "local")

        XCTAssertEqual(storage.delete(params: params(enclave: true)).status, errSecSuccess)

        XCTAssertEqual(keychain.items.map { $0.account }, ["other"])
    }

    func testGroupedItemIsReadableWithoutNamingTheGroup() {
        assertStored(params(enclave: true, group: "TEAM.a"), "a")

        assertReads(params(enclave: true), "a")
    }

    func testOldEnclaveKeyIsStillUsedForItemsInAGroup() throws {
        // Up to 0.4.3 the key tag ignored the access group.
        try storeInOldEnclaveFormat("old", group: "TEAM.a")
        let options = params(enclave: true, group: "TEAM.a")

        assertReads(options, "old")
        assertStored(params("other", enclave: true, group: "TEAM.a"), "new")
        XCTAssertEqual(keychain.keys.count, 2)
        assertReads(options, "old")
    }

    // MARK: Method channel

    func testPluginReadsTheOptionNamesDartSends() {
        let plugin = EnhancedSecureStorageDarwinPlugin(storage: storage)
        func parse(_ options: [String: Any?]) -> KeychainQueryParameters {
            return plugin.parseCall(FlutterMethodCall(methodName: "read", arguments: ["key": "key", "options": options] as [String: Any])).0
        }

        let current = parse(["isInvisible": "true", "isNegative": "false", "shouldReturnPersistentReference": "true"])
        XCTAssertEqual(current.isHidden, true)
        XCTAssertEqual(current.isPlaceholder, false)
        XCTAssertEqual(current.shouldReturnPersistentReference, true)

        let old = parse(["isHidden": "true", "isPlaceholder": "true"])
        XCTAssertEqual(old.isHidden, true)
        XCTAssertEqual(old.isPlaceholder, true)

        XCTAssertNil(parse([:]).isHidden)
    }

    func testPluginDoesNotReuseAnEarlierAuthentication() throws {
        let plugin = EnhancedSecureStorageDarwinPlugin(storage: storage)
        let call = FlutterMethodCall(methodName: "read", arguments: ["key": "key", "options": ["useSecureEnclave": "true"]] as [String: Any])

        let first = try XCTUnwrap(plugin.parseCall(call).0.authenticationContext)
        let second = try XCTUnwrap(plugin.parseCall(call).0.authenticationContext)

        XCTAssertFalse(first === second)
        XCTAssertEqual(first.touchIDAuthenticationAllowableReuseDuration, 0)
    }

    func testWriteErrorMessageReachesFlutter() throws {
        let plugin = EnhancedSecureStorageDarwinPlugin(storage: storage)
        let answered = expectation(description: "result")
        var result: Any?

        plugin.handle(FlutterMethodCall(methodName: "write", arguments: [
            "key": "key",
            "value": "secret",
            "options": ["accountName": FakeKeychain.service, "accessControlFlags": "[faceOnly]"]
        ] as [String: Any])) {
            result = $0
            answered.fulfill()
        }
        wait(for: [answered], timeout: 5)

        let error = try XCTUnwrap(result as? FlutterError)
        XCTAssertEqual(error.details as? OSStatus, errSecParam)
        XCTAssertTrue(error.message?.contains("Unknown access control flag 'faceOnly'.") ?? false, error.message ?? "no message")
        XCTAssertTrue(keychain.items.isEmpty)
    }
}
