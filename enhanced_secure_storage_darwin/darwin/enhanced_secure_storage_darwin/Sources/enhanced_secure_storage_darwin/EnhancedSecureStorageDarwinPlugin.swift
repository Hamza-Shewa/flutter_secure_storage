//
//  EnhancedSecureStorageDarwinPlugin.swift
//

import LocalAuthentication
#if os(iOS)
import Flutter
import UIKit
#else
import AppKit
import FlutterMacOS
#endif

public class EnhancedSecureStorageDarwinPlugin: NSObject, FlutterPlugin, FlutterStreamHandler {

    private let flutterSecureStorageManager: FlutterSecureStorage
    private var secStoreAvailabilitySink: FlutterEventSink?
    /// Runs calls one at a time on purpose: a call that waits for a biometric or passcode prompt
    /// makes later calls wait, instead of showing a second prompt or overtaking a write.
    private let serialExecutionQueue = DispatchQueue(label: "flutter_secure_storage_service")

    public override convenience init() {
        self.init(storage: FlutterSecureStorage())
    }

    init(storage: FlutterSecureStorage) {
        flutterSecureStorageManager = storage
        super.init()
    }

    public static func register(with registrar: FlutterPluginRegistrar) {
        #if os(iOS)
        let messenger = registrar.messenger()
        #else
        let messenger = registrar.messenger
        #endif

        let channel = FlutterMethodChannel(name: "io.github.hamzashewa/enhanced_secure_storage", binaryMessenger: messenger)
        let eventChannel = FlutterEventChannel(name: "io.github.hamzashewa/enhanced_secure_storage/events", binaryMessenger: messenger)
        let instance = EnhancedSecureStorageDarwinPlugin()
        registrar.addMethodCallDelegate(instance, channel: channel)
        registrar.addApplicationDelegate(instance)
        eventChannel.setStreamHandler(instance)
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        func handleResult(_ value: Any?) {
            DispatchQueue.main.async {
                result(value)
            }
        }

        serialExecutionQueue.async {
            switch call.method {
            case "read":
                self.read(call, handleResult)
            case "write":
                self.write(call, handleResult)
            case "delete":
                self.delete(call, handleResult)
            case "deleteAll":
                self.deleteAll(call, handleResult)
            case "readAll":
                self.readAll(call, handleResult)
            case "containsKey":
                self.containsKey(call, handleResult)
            case "isProtectedDataAvailable":
                DispatchQueue.main.async {
                    #if os(iOS)
                    result(UIApplication.shared.isProtectedDataAvailable)
                    #else
                    if #available(macOS 12.0, *) {
                        result(NSApplication.shared.isProtectedDataAvailable)
                    } else {
                        result(true)
                    }
                    #endif
                }
            default:
                handleResult(FlutterMethodNotImplemented)
            }
        }
    }

    public func onListen(withArguments arguments: Any?,
                         eventSink: @escaping FlutterEventSink) -> FlutterError? {
        self.secStoreAvailabilitySink = eventSink
        return nil
    }

    public func onCancel(withArguments arguments: Any?) -> FlutterError? {
        self.secStoreAvailabilitySink = nil
        return nil
    }

    #if os(iOS)
    public func applicationProtectedDataDidBecomeAvailable(_ application: UIApplication) {
        secStoreAvailabilitySink?(true)
    }

    public func applicationProtectedDataWillBecomeUnavailable(_ application: UIApplication) {
        secStoreAvailabilitySink?(false)
    }
    #else
    @objc @available(macOS 12.0, *)
    public func applicationProtectedDataDidBecomeAvailable(_ notification: Notification) {
        secStoreAvailabilitySink?(true)
    }

    @objc @available(macOS 12.0, *)
    public func applicationProtectedDataWillBecomeUnavailable(_ notification: Notification) {
        secStoreAvailabilitySink?(false)
    }
    #endif

    private func read(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
        let (params, _) = parseCall(call)
        guard let _ = params.key else {
            result(FlutterError(code: "Missing Parameter", message: "read requires key parameter", details: nil))
            return
        }

        let response = flutterSecureStorageManager.read(params: params)
        handleResponse(response, result)
    }

    private func write(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
        let (params, value) = parseCall(call)
        guard let _ = params.key, let value = value else {
            result(FlutterError(code: "Missing Parameter", message: "write requires key and value parameters", details: nil))
            return
        }

        let response = flutterSecureStorageManager.write(params: params, value: value)
        handleResponse(response, result)
    }

    private func delete(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
        let (params, _) = parseCall(call)
        guard let _ = params.key else {
            result(FlutterError(code: "Missing Parameter", message: "delete requires key parameter", details: nil))
            return
        }

        let response = flutterSecureStorageManager.delete(params: params)
        handleResponse(response, result)
    }

    private func deleteAll(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
        let (params, _) = parseCall(call)
        let response = flutterSecureStorageManager.deleteAll(params: params)
        handleResponse(response, result)
    }

    private func readAll(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
        let (params, _) = parseCall(call)
        let response = flutterSecureStorageManager.readAll(params: params)
        handleResponse(response, result)
    }

    private func containsKey(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
        let (params, _) = parseCall(call)
        guard let _ = params.key else {
            result(FlutterError(code: "Missing Parameter", message: "containsKey requires key parameter", details: nil))
            return
        }

        let response = flutterSecureStorageManager.containsKey(params: params)

        switch response {
        case .success(let exists):
            result(exists)
        case .failure(let error):
            result(flutterError(status: error.status, message: error.message))
        }
    }

    /// Converts method channel arguments to keychain parameters.
    func parseCall(_ call: FlutterMethodCall) -> (KeychainQueryParameters, String?) {
        let arguments = call.arguments as! [String: Any?]
        let options = arguments["options"] as? [String: Any?] ?? [:]

        let value = arguments["value"] as? String

        /// Reads a flag by the name the Dart options use, or by the name versions up to 0.4.3 expected.
        func boolOption(_ name: String, _ oldName: String) -> Bool? {
            return ((options[name] ?? options[oldName]) as? String).flatMap { Bool($0) }
        }

        var parameters = KeychainQueryParameters(
            key: arguments["key"] as? String,
            accessGroup: options["groupId"] as? String,
            service: options["accountName"] as? String,
            isSynchronizable: (options["synchronizable"] as? String).flatMap { Bool($0) },
            accessibilityLevel: options["accessibility"] as? String,
            usesDataProtectionKeychain: (options["usesDataProtectionKeychain"] as? String).flatMap { Bool($0) } ?? true,
            itemLabel: options["label"] as? String,
            itemDescription: options["description"] as? String,
            itemComment: options["comment"] as? String,
            isHidden: boolOption("isInvisible", "isHidden"),
            isPlaceholder: boolOption("isNegative", "isPlaceholder"),
            shouldReturnPersistentReference: boolOption("shouldReturnPersistentReference", "persistentReference"),
            authenticationUIBehavior: options["authenticationUIBehavior"] as? String,
            accessControlFlags: options["accessControlFlags"] as? String,
            useSecureEnclave: (options["useSecureEnclave"] as? String).flatMap { Bool($0) }
        )

        // Share one authentication context between the keychain queries of this call to avoid
        // multiple prompts when Secure Enclave is explicitly enabled. Every call gets a new
        // context, and an earlier device unlock does not count as authentication.
        if parameters.useSecureEnclave == true {
            parameters.authenticationContext = LAContext()
        }

        return (parameters, value)
    }

    private func handleResponse(_ response: FlutterSecureStorageResponse, _ result: @escaping FlutterResult) {
        if response.status == errSecSuccess {
            result(response.value)
        } else {
            result(flutterError(status: response.status, message: response.message))
        }
    }

    private func flutterError(status: OSStatus, message: String?) -> FlutterError {
        var errorMessage = "Unknown security result code: \(status)"
        if #available(iOS 11.3, *), let description = SecCopyErrorMessageString(status, nil) {
            errorMessage = "Code: \(status), Message: \(description)"
        }
        if let message = message {
            errorMessage += " (\(message))"
        }
        return FlutterError(code: "Unexpected security result code", message: errorMessage, details: status)
    }
}
