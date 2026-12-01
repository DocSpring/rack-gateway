import Foundation

/// What the phone's device key signs: one action on one target, built by the gateway. The app shows its details and
/// checks it names what the person asked for before asking for Face ID, so a gateway can't slip in another action.
struct Statement: Decodable, Equatable {
    let version: Int
    let gateway: String
    let action: String
    let target: String
    let approver: String
    let deviceKey: String
    let details: [String: String]
    let nonce: String
    let issuedAt: String
    let expiresAt: String

    enum CodingKeys: String, CodingKey {
        case version = "v"
        case gateway, action, target, approver, details, nonce
        case deviceKey = "device_key"
        case issuedAt = "issued_at"
        case expiresAt = "expires_at"
    }

    static let approveDeploy = "deploy_approval_request.approve"
    static let rejectDeploy = "deploy_approval_request.reject"
}

/// A statement that passed ``StatementCheck``, with the exact bytes to sign.
struct CheckedStatement: Equatable {
    let challengeID: String
    let bytes: Data
    let statement: Statement
}

/// What the app expects a statement to say.
struct StatementCheck {
    let gatewayOrigin: String
    let action: String
    let target: String
    let approver: String
    let deviceKeyID: String
    /// Details the statement must carry, such as the deploy the person is looking at.
    var details: [String: String] = [:]

    enum Failure: Error, Equatable, CustomStringConvertible {
        case unreadable
        case mismatch(field: String)
        case expired

        var description: String {
            switch self {
            case .unreadable: "The gateway sent a statement the app can't read."
            case let .mismatch(field): "The gateway's statement doesn't match this request (\(field))."
            case .expired: "The statement has expired. Try again."
            }
        }
    }

    /// Decodes the challenge's statement and checks it, returning the bytes to sign.
    func check(_ challenge: DeviceKeyChallengeResponse, now: Date = .now) throws -> CheckedStatement {
        guard let bytes = Data(base64Encoded: challenge.statement),
              let statement = try? JSONDecoder().decode(Statement.self, from: bytes)
        else {
            throw Failure.unreadable
        }
        let expected: [(String, String, String)] = [
            ("gateway", statement.gateway, gatewayOrigin),
            ("action", statement.action, action),
            ("target", statement.target, target),
            ("approver", statement.approver.lowercased(), approver.lowercased()),
            ("device key", statement.deviceKey, deviceKeyID),
        ]
        for (field, actual, wanted) in expected where actual != wanted {
            throw Failure.mismatch(field: field)
        }
        for (key, wanted) in details.sorted(by: { $0.key < $1.key }) where (statement.details[key] ?? "") != wanted {
            throw Failure.mismatch(field: key)
        }
        guard statement.version == 1 else { throw Failure.mismatch(field: "version") }
        guard let expiry = try? Date(statement.expiresAt, strategy: .iso8601), expiry > now else {
            throw Failure.expired
        }
        return CheckedStatement(challengeID: challenge.challengeID, bytes: bytes, statement: statement)
    }
}

extension URL {
    /// scheme://host[:port], as the gateway writes its origin in statements.
    var origin: String {
        guard let scheme, let host = host() else { return absoluteString }
        if let port { return "\(scheme)://\(host):\(port)" }
        return "\(scheme)://\(host)"
    }
}
