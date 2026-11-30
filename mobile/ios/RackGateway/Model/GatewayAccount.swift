import Foundation
import Security

/// One gateway this phone is signed in to. The session token lives in the keychain, not here.
struct GatewayAccount: Codable, Identifiable, Equatable, Sendable {
    let id: UUID
    var baseURL: URL
    var email: String
    var name: String
    var sessionID: Int64
    var sessionExpiresAt: Date
    /// The gateway's ID for this phone's device key, once enrolled.
    var deviceKeyID: String?
    /// The code to type into the web UI, while the key waits for it.
    var confirmationCode: String?

    /// The tag of this account's Secure Enclave key. Each gateway gets its own key.
    var keyTag: String { "com.docspring.rackgateway.device-key.\(id.uuidString)" }

    var title: String { baseURL.host() ?? baseURL.absoluteString }
}

/// Where an account stands, from signed out to able to approve deploys.
enum AccountState: Equatable {
    case loading
    case signedOut
    /// The phone's key is enrolled and waits for its code in the web UI.
    case awaitingConfirmation(code: String)
    /// The key is confirmed, and this sign-in needs Face ID before the gateway shows approvals.
    case needsVerification
    case ready
    case failed(String)
}

/// Session tokens in the keychain, readable only on this device after its first unlock.
enum SessionTokenStore {
    private static let service = "com.docspring.rackgateway.session"

    static func save(_ token: String, for id: UUID) throws {
        delete(for: id)
        let attributes: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: id.uuidString,
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData: Data(token.utf8),
        ]
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw GatewayError.network("Couldn't save the session in the keychain (\(status)).")
        }
    }

    static func load(for id: UUID) -> String? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: id.uuidString,
            kSecReturnData: true,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    static func delete(for id: UUID) {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: id.uuidString,
        ]
        SecItemDelete(query as CFDictionary)
    }
}
