import CryptoKit
import Foundation
import Security

/// RFC 7636 PKCE values and the login's state, for one sign-in.
struct PKCE: Equatable {
    let verifier: String
    let challenge: String
    let state: String

    init(verifier: String, state: String) {
        self.verifier = verifier
        self.challenge = Self.challenge(for: verifier)
        self.state = state
    }

    static func random() -> PKCE {
        PKCE(verifier: randomBase64URL(bytes: 32), state: randomBase64URL(bytes: 24))
    }

    /// The S256 challenge: base64url(SHA-256(verifier)), unpadded.
    static func challenge(for verifier: String) -> String {
        base64URL(Data(SHA256.hash(data: Data(verifier.utf8))))
    }

    static func randomBase64URL(bytes count: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        precondition(status == errSecSuccess, "the system random number generator failed")
        return base64URL(Data(bytes))
    }

    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

/// The gateway's redirect back to the app at the end of a sign-in.
enum LoginCallback {
    enum Failure: Error, Equatable, LocalizedError {
        case stateMismatch
        case malformed
        case refused(String)

        var errorDescription: String? {
            switch self {
            case .stateMismatch: "The sign-in didn't come back from the request this app made. Try again."
            case .malformed: "The gateway's sign-in reply is missing its code."
            case let .refused(reason): Self.describe(reason)
            }
        }

        static func describe(_ code: String) -> String {
            switch code {
            case "unauthorized": "That Google account isn't a user of this gateway."
            case "expired": "The sign-in took too long. Try again."
            case "canceled": "Sign-in canceled."
            default: "The gateway refused the sign-in (\(code))."
            }
        }
    }

    /// Reads the callback URL, checking it carries this sign-in's state.
    static func parse(_ url: URL, expectedState: String) throws -> String {
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func value(_ name: String) -> String? { items.first { $0.name == name }?.value }
        guard value("state") == expectedState else { throw Failure.stateMismatch }
        if let error = value("error") { throw Failure.refused(error) }
        guard let code = value("code"), !code.isEmpty else { throw Failure.malformed }
        return code
    }
}
