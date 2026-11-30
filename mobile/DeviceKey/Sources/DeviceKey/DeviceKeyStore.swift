// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Creates, finds and deletes device keys in the keychain, by tag.
public struct DeviceKeyStore: Sendable {
    /// Where keys live.
    public enum Backing: Sendable {
        /// The Secure Enclave: the private key can't be read out, and each use asks for the key's access check.
        case secureEnclave
        /// A software key in the keychain, with no access check. Only for the Simulator and UI tests, which have no
        /// Secure Enclave: never ship a build that uses it.
        case softwareForTesting
    }

    public let backing: Backing

    public init(backing: Backing = .secureEnclave) {
        self.backing = backing
    }

    /// Whether this device can hold Secure Enclave keys.
    public static var isSecureEnclaveAvailable: Bool {
        SecureEnclave.isAvailable
    }

    /// Creates a key under tag, replacing any key already there.
    @discardableResult
    public func create(tag: String, access: DeviceKeyAccess) throws -> DeviceKey {
        try delete(tag: tag)
        var privateAttributes: [CFString: Any] = [
            kSecAttrIsPermanent: true,
            kSecAttrApplicationTag: Data(tag.utf8),
        ]
        var attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
            kSecUseDataProtectionKeychain: true,
        ]
        switch backing {
        case .secureEnclave:
            guard Self.isSecureEnclaveAvailable else { throw DeviceKeyError.secureEnclaveUnavailable }
            attributes[kSecAttrTokenID] = kSecAttrTokenIDSecureEnclave
            privateAttributes[kSecAttrAccessControl] = try access.accessControl()
        case .softwareForTesting:
            privateAttributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
        attributes[kSecPrivateKeyAttrs] = privateAttributes
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw DeviceKeyError(error?.takeRetainedValue(), operation: "create the device key")
        }
        return DeviceKey(tag: tag, privateKey: key)
    }

    /// Finds the key under tag, or nil. Loading doesn't ask for the access check: using the key does, and shows
    /// reason in the Face ID or passcode prompt.
    public func load(tag: String, reason: String? = nil) throws -> DeviceKey? {
        var query = Self.query(tag: tag)
        query[kSecReturnRef] = true
        if let reason {
            let context = LAContext()
            context.localizedReason = reason
            query[kSecUseAuthenticationContext] = context
        }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let item, CFGetTypeID(item) == SecKeyGetTypeID() else {
            throw DeviceKeyError(status: status, operation: "load the device key")
        }
        // The type check above makes this cast safe.
        return DeviceKey(tag: tag, privateKey: item as! SecKey)
    }

    /// Deletes the key under tag. Deleting a key that doesn't exist succeeds.
    public func delete(tag: String) throws {
        let status = SecItemDelete(Self.query(tag: tag) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw DeviceKeyError(status: status, operation: "delete the device key")
        }
    }

    private static func query(tag: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassKey,
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrApplicationTag: Data(tag.utf8),
            kSecUseDataProtectionKeychain: true,
        ]
    }
}
