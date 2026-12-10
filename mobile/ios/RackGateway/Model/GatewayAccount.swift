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

    /// The tag of this account's Secure Enclave key. Each gateway gets its own key.
    var keyTag: String { "com.docspring.rackgateway.device-key.\(id.uuidString)" }

    var title: String { baseURL.host() ?? baseURL.absoluteString }

    /// A short name for each account's tab: the part of its host name that tells it from the others. Gateways at
    /// `gateway-us.example.com` and `gateway-staging.example.com` become "US" and "Staging".
    static func tabLabels(for accounts: [GatewayAccount]) -> [UUID: String] {
        let names = accounts.map { ($0.baseURL.host() ?? $0.title).split(separator: ".").first.map(String.init) ?? "" }
        // Drop the words every name starts with, as long as each name keeps something.
        let words = names.map { $0.split(separator: "-").map(String.init) }
        var shared = 0
        while accounts.count > 1, words.allSatisfy({ $0.count > shared + 1 }),
              Set(words.map { $0[shared] }).count == 1
        {
            shared += 1
        }
        var labels: [UUID: String] = [:]
        for (account, parts) in zip(accounts, words) {
            let short = parts.dropFirst(shared).joined(separator: "-")
            // Region codes read as initials (US, EU); longer names as words (Staging).
            labels[account.id] = short.count <= 3 ? short.uppercased() : short.capitalized
        }
        return labels
    }
}

/// Where an account stands, from signed out to able to approve deploys.
enum AccountState: Equatable {
    case loading
    /// Needs a sign-in (with MFA in the sign-in sheet). The reason says why, when there is one.
    case signedOut(reason: String?)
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
