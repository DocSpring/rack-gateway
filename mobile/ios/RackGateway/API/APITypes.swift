import Foundation

// The gateway's JSON, as the phone app uses it. Field names follow the gateway's API (internal/gateway/handlers).

struct MobileLoginStartRequest: Encodable {
    let codeChallenge: String
    let codeChallengeMethod = "S256"
    let redirectURI: String
    let state: String
    let deviceName: String

    enum CodingKeys: String, CodingKey {
        case codeChallenge = "code_challenge"
        case codeChallengeMethod = "code_challenge_method"
        case redirectURI = "redirect_uri"
        case state
        case deviceName = "device_name"
    }
}

struct MobileLoginStartResponse: Decodable {
    let authURL: URL

    enum CodingKeys: String, CodingKey {
        case authURL = "auth_url"
    }
}

struct MobileLoginCompleteRequest: Encodable {
    let loginCode: String
    let codeVerifier: String
    let deviceID: String
    let deviceName: String
    let deviceOS: String
    let clientVersion: String

    enum CodingKeys: String, CodingKey {
        case loginCode = "login_code"
        case codeVerifier = "code_verifier"
        case deviceID = "device_id"
        case deviceName = "device_name"
        case deviceOS = "device_os"
        case clientVersion = "client_version"
    }
}

struct MobileLoginResponse: Decodable {
    let token: String
    let email: String
    let name: String
    let expiresAt: Date
    let sessionID: Int64
    let mfaVerified: Bool

    enum CodingKeys: String, CodingKey {
        case token, email, name
        case expiresAt = "expires_at"
        case sessionID = "session_id"
        case mfaVerified = "mfa_verified"
    }
}

struct DeviceKeyRecord: Decodable, Equatable {
    let id: String
    let label: String
    let platform: String
    let allowedActions: [String]?
    let confirmedAt: Date?
    let confirmationExpiresAt: Date?

    enum CodingKeys: String, CodingKey {
        case id, label, platform
        case allowedActions = "allowed_actions"
        case confirmedAt = "confirmed_at"
        case confirmationExpiresAt = "confirmation_expires_at"
    }
}

struct EnrollDeviceKeyRequest: Encodable {
    let label: String
    let platform = "ios"
    /// Base64 DER SubjectPublicKeyInfo.
    let publicKey: String

    enum CodingKeys: String, CodingKey {
        case label, platform
        case publicKey = "public_key"
    }
}

struct EnrollDeviceKeyResponse: Decodable {
    let deviceKey: DeviceKeyRecord
    let confirmationCode: String

    enum CodingKeys: String, CodingKey {
        case deviceKey = "device_key"
        case confirmationCode = "confirmation_code"
    }
}

struct DeviceKeyChallengeRequest: Encodable {
    let deviceKeyID: String
    /// "approve" or "reject".
    let action: String

    enum CodingKeys: String, CodingKey {
        case deviceKeyID = "device_key_id"
        case action
    }
}

struct MobileMFAChallengeRequest: Encodable {
    let deviceKeyID: String

    enum CodingKeys: String, CodingKey {
        case deviceKeyID = "device_key_id"
    }
}

struct DeviceKeyChallengeResponse: Decodable {
    let challengeID: String
    /// Base64 of the statement's exact bytes.
    let statement: String
    let expiresAt: Date

    enum CodingKeys: String, CodingKey {
        case challengeID = "challenge_id"
        case statement
        case expiresAt = "expires_at"
    }
}

/// A signed challenge: the body of /auth/mobile/mfa/verify, and the JSON in a deploy approval's inline proof.
struct SignedChallenge: Codable {
    let challengeID: String
    /// Base64 ECDSA P-256 signature (ASN.1 DER) over SHA-256 of the statement.
    let signature: String

    enum CodingKeys: String, CodingKey {
        case challengeID = "challenge_id"
        case signature
    }
}

struct DeployApprovalRequest: Decodable, Identifiable, Equatable {
    let publicID: String
    let message: String
    let status: String
    let createdAt: Date
    let createdByEmail: String?
    let createdByName: String?
    let createdByAPITokenName: String?
    let targetAPITokenName: String?
    let gitCommitHash: String
    let gitBranch: String?
    let prURL: String?
    let app: String?

    var id: String { publicID }

    var requestedBy: String {
        [createdByName, createdByEmail, createdByAPITokenName].compactMap { $0 }.first { !$0.isEmpty } ?? "unknown"
    }

    enum CodingKeys: String, CodingKey {
        case publicID = "public_id"
        case message, status, app
        case createdAt = "created_at"
        case createdByEmail = "created_by_email"
        case createdByName = "created_by_name"
        case createdByAPITokenName = "created_by_api_token_name"
        case targetAPITokenName = "target_api_token_name"
        case gitCommitHash = "git_commit_hash"
        case gitBranch = "git_branch"
        case prURL = "pr_url"
    }
}

struct DeployApprovalRequestList: Decodable {
    let deployApprovalRequests: [DeployApprovalRequest]

    enum CodingKeys: String, CodingKey {
        case deployApprovalRequests = "deploy_approval_requests"
    }
}

struct APIErrorBody: Decodable {
    let error: String?
    let message: String?
}
