import Foundation

/// A failed gateway request.
enum GatewayError: Error, Equatable, LocalizedError {
    /// The session is gone (expired, revoked or signed out elsewhere): sign in again.
    case signedOut
    /// The mobile session hasn't verified MFA with the phone's key yet.
    case verificationNeeded
    case http(status: Int, message: String)
    case network(String)
    case invalidResponse

    var errorDescription: String? {
        switch self {
        case .signedOut: "Your session has ended. Sign in again."
        case .verificationNeeded: "Confirm this sign-in with Face ID first."
        case let .http(status, message): message.isEmpty ? "The gateway answered \(status)." : message
        case let .network(message): message
        case .invalidResponse: "The gateway sent a response the app can't read."
        }
    }
}

/// Calls one gateway's API. A client without a token reaches only the sign-in routes.
struct GatewayClient: Sendable {
    let baseURL: URL
    var token: String?
    var session: URLSession = .shared

    // MARK: Sign-in

    func startMobileLogin(_ request: MobileLoginStartRequest) async throws -> MobileLoginStartResponse {
        try await send("POST", "auth/mobile/start", body: request)
    }

    func completeMobileLogin(_ request: MobileLoginCompleteRequest) async throws -> MobileLoginResponse {
        try await send("POST", "auth/mobile/complete", body: request)
    }

    func startMobileMFAChallenge(deviceKeyID: String) async throws -> DeviceKeyChallengeResponse {
        try await send("POST", "auth/mobile/mfa/challenge", body: MobileMFAChallengeRequest(deviceKeyID: deviceKeyID))
    }

    func verifyMobileMFA(_ signed: SignedChallenge) async throws {
        let _: EmptyResponse = try await send("POST", "auth/mobile/mfa/verify", body: signed)
    }

    // MARK: Device keys

    func listDeviceKeys() async throws -> [DeviceKeyRecord] {
        try await send("GET", "device-keys")
    }

    func enrollDeviceKey(_ request: EnrollDeviceKeyRequest) async throws -> EnrollDeviceKeyResponse {
        try await send("POST", "device-keys", body: request)
    }

    // MARK: Deploy approvals

    func pendingDeployApprovals() async throws -> [DeployApprovalRequest] {
        let list: DeployApprovalRequestList = try await send(
            "GET", "deploy-approval-requests", query: [URLQueryItem(name: "status", value: "pending")]
        )
        return list.deployApprovalRequests
    }

    func startDeployChallenge(
        id: String, deviceKeyID: String, action: String
    ) async throws -> DeviceKeyChallengeResponse {
        try await send(
            "POST", "deploy-approval-requests/\(id)/device-key-challenge",
            body: DeviceKeyChallengeRequest(deviceKeyID: deviceKeyID, action: action)
        )
    }

    /// Approves or rejects a deploy with the device key's signature of its statement, sent inline with the session
    /// token: the gateway checks it for this one request.
    func decideDeploy(id: String, approve: Bool, signed: SignedChallenge) async throws {
        let proof = try JSONEncoder().encode(signed).base64EncodedString()
        let _: EmptyResponse = try await send(
            "POST", "deploy-approval-requests/\(id)/\(approve ? "approve" : "reject")",
            body: [String: String](), deviceKeyProof: proof
        )
    }

    // MARK: Transport

    private struct EmptyResponse: Decodable {}

    private func send<Response: Decodable>(
        _ method: String, _ path: String, query: [URLQueryItem] = [], deviceKeyProof: String? = nil
    ) async throws -> Response {
        try await send(method, path, body: Optional<String>.none, query: query, deviceKeyProof: deviceKeyProof)
    }

    private func send<Body: Encodable, Response: Decodable>(
        _ method: String, _ path: String, body: Body?, query: [URLQueryItem] = [], deviceKeyProof: String? = nil
    ) async throws -> Response {
        var url = baseURL.appending(path: "api/v1/" + path)
        if !query.isEmpty { url.append(queryItems: query) }
        var request = URLRequest(url: url, timeoutInterval: 30)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token {
            let credential = deviceKeyProof.map { "\(token).device_key.\($0)" } ?? token
            request.setValue("Bearer \(credential)", forHTTPHeaderField: "Authorization")
        }
        if let body {
            request.httpBody = try JSONEncoder().encode(body)
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            throw GatewayError.network(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse else { throw GatewayError.invalidResponse }
        guard (200 ..< 300).contains(http.statusCode) else {
            throw Self.error(status: http.statusCode, data: data, authenticated: token != nil)
        }
        if Response.self == EmptyResponse.self, let empty = EmptyResponse() as? Response {
            return empty
        }
        do {
            return try Self.decoder.decode(Response.self, from: data)
        } catch {
            throw GatewayError.invalidResponse
        }
    }

    static func error(status: Int, data: Data, authenticated: Bool) -> GatewayError {
        let body = try? JSONDecoder().decode(APIErrorBody.self, from: data)
        let code = body?.error ?? ""
        let message = body?.message ?? body?.error ?? ""
        if status == 401, authenticated {
            // A pending mobile session is refused with mfa_required; a token the gateway doesn't accept, with an
            // authentication error. Any other 401 (a signature that didn't verify) is that request's own failure.
            if code == "mfa_required" { return .verificationNeeded }
            if code.hasPrefix("authentication failed") || code.hasPrefix("missing auth") { return .signedOut }
        }
        return .http(status: status, message: message)
    }

    static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let text = try decoder.singleValueContainer().decode(String.self)
            if let date = try? Date(text, strategy: Date.ISO8601FormatStyle(includingFractionalSeconds: true)) {
                return date
            }
            if let date = try? Date(text, strategy: .iso8601) {
                return date
            }
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: text))
        }
        return decoder
    }()
}
