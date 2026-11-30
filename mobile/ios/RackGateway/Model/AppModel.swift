import DeviceKey
import Foundation
import Observation
import UIKit

/// The app's state: the gateways this phone is signed in to, where each stands, and their pending deploys.
@Observable
@MainActor
final class AppModel {
    static let redirectURI = "com.docspring.rackgateway:/auth/callback"
    static let callbackScheme = "com.docspring.rackgateway"

    private(set) var accounts: [GatewayAccount] = []
    private(set) var states: [UUID: AccountState] = [:]
    private(set) var approvals: [UUID: [DeployApprovalRequest]] = [:]

    private let defaults: UserDefaults
    private let keyStore: DeviceKeyStore
    private static let accountsKey = "accounts"

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        #if targetEnvironment(simulator)
            keyStore = DeviceKeyStore(backing: .softwareForTesting)
        #else
            keyStore = DeviceKeyStore(backing: .secureEnclave)
        #endif
        if let data = defaults.data(forKey: Self.accountsKey),
           let saved = try? JSONDecoder().decode([GatewayAccount].self, from: data)
        {
            accounts = saved
        }
    }

    func state(of account: GatewayAccount) -> AccountState {
        states[account.id] ?? .loading
    }

    func refreshAll() async {
        for account in accounts {
            await refresh(account.id)
        }
    }

    // MARK: Signing in

    /// Opens the system browser sheet at the URL with the callback scheme, and returns the URL it came back to.
    typealias WebAuthenticator = @MainActor (URL, String) async throws -> URL

    func signIn(to baseURL: URL, authenticate: WebAuthenticator) async throws {
        let pkce = PKCE.random()
        let anonymous = GatewayClient(baseURL: baseURL)
        let start = try await anonymous.startMobileLogin(MobileLoginStartRequest(
            codeChallenge: pkce.challenge, redirectURI: Self.redirectURI, state: pkce.state,
            deviceName: DeviceInfo.name
        ))
        let callback = try await authenticate(start.authURL, Self.callbackScheme)
        let code = try LoginCallback.parse(callback, expectedState: pkce.state)
        let login = try await anonymous.completeMobileLogin(MobileLoginCompleteRequest(
            loginCode: code, codeVerifier: pkce.verifier, deviceID: DeviceInfo.id, deviceName: DeviceInfo.name,
            deviceOS: DeviceInfo.os, clientVersion: DeviceInfo.appVersion
        ))
        // Signing in to the same gateway as the same person again keeps the phone's key.
        var account = accounts.first {
            $0.baseURL.origin == baseURL.origin && $0.email.caseInsensitiveCompare(login.email) == .orderedSame
        } ?? GatewayAccount(
            id: UUID(), baseURL: baseURL, email: login.email, name: login.name, sessionID: login.sessionID,
            sessionExpiresAt: login.expiresAt
        )
        account.name = login.name
        account.sessionID = login.sessionID
        account.sessionExpiresAt = login.expiresAt
        try SessionTokenStore.save(login.token, for: account.id)
        save(account)
        await refresh(account.id)
    }

    func remove(_ account: GatewayAccount) {
        try? keyStore.delete(tag: account.keyTag)
        SessionTokenStore.delete(for: account.id)
        accounts.removeAll { $0.id == account.id }
        states[account.id] = nil
        approvals[account.id] = nil
        persist()
    }

    // MARK: Refreshing

    func refresh(_ id: UUID) async {
        guard let account = accounts.first(where: { $0.id == id }) else { return }
        guard let token = SessionTokenStore.load(for: id), account.sessionExpiresAt > .now else {
            states[id] = .signedOut
            return
        }
        let client = GatewayClient(baseURL: account.baseURL, token: token)
        do {
            let state = try await resolveState(account, client: client)
            if state == .ready {
                approvals[id] = try await client.pendingDeployApprovals()
            }
            states[id] = state
        } catch GatewayError.signedOut {
            SessionTokenStore.delete(for: id)
            states[id] = .signedOut
        } catch GatewayError.verificationNeeded {
            states[id] = .needsVerification
        } catch {
            states[id] = .failed(error.localizedDescription)
        }
    }

    /// Works out where the account stands, enrolling a new key when the phone has no usable one.
    private func resolveState(_ account: GatewayAccount, client: GatewayClient) async throws -> AccountState {
        let records = try await client.listDeviceKeys()
        let localKey = try keyStore.load(tag: account.keyTag)
        if let keyID = account.deviceKeyID, localKey != nil, let record = records.first(where: { $0.id == keyID }) {
            if record.confirmedAt != nil {
                if account.confirmationCode != nil {
                    var updated = account
                    updated.confirmationCode = nil
                    save(updated)
                }
                return .ready
            }
            let stillValid = (record.confirmationExpiresAt ?? .distantFuture) > .now
            if let code = account.confirmationCode, stillValid {
                return .awaitingConfirmation(code: code)
            }
        }
        return try await enroll(account, client: client)
    }

    private func enroll(_ account: GatewayAccount, client: GatewayClient) async throws -> AccountState {
        let key = try keyStore.create(tag: account.keyTag, access: .biometryCurrentSet)
        let enrollment = try await client.enrollDeviceKey(EnrollDeviceKeyRequest(
            label: DeviceInfo.name, publicKey: key.publicKeyDER().base64EncodedString()
        ))
        var updated = account
        updated.deviceKeyID = enrollment.deviceKey.id
        updated.confirmationCode = enrollment.confirmationCode
        save(updated)
        return .awaitingConfirmation(code: enrollment.confirmationCode)
    }

    // MARK: Face ID

    /// Verifies this sign-in by signing the gateway's statement of the session with the phone's key.
    func verifySession(_ account: GatewayAccount) async throws {
        let (client, key, keyID) = try signingContext(account, reason: "Confirm this sign-in to \(account.title)")
        let challenge = try await client.startMobileMFAChallenge(deviceKeyID: keyID)
        let checked = try StatementCheck(
            gatewayOrigin: account.baseURL.origin, action: Statement.verifyMobileSession,
            target: String(account.sessionID), approver: account.email, deviceKeyID: keyID
        ).check(challenge)
        let signature = try await key.sign(checked.bytes)
        try await client.verifyMobileMFA(SignedChallenge(
            challengeID: checked.challengeID, signature: signature.base64EncodedString()
        ))
        await refresh(account.id)
    }

    /// Gets the gateway's statement of approving or rejecting a deploy, checked, for the person to read.
    func prepareDecision(
        _ request: DeployApprovalRequest, approve: Bool, on account: GatewayAccount
    ) async throws -> CheckedStatement {
        guard let keyID = account.deviceKeyID, let token = SessionTokenStore.load(for: account.id) else {
            throw GatewayError.signedOut
        }
        let client = GatewayClient(baseURL: account.baseURL, token: token)
        let challenge = try await client.startDeployChallenge(
            id: request.publicID, deviceKeyID: keyID, action: approve ? "approve" : "reject"
        )
        return try StatementCheck(
            gatewayOrigin: account.baseURL.origin,
            action: approve ? Statement.approveDeploy : Statement.rejectDeploy,
            target: request.publicID, approver: account.email, deviceKeyID: keyID
        ).check(challenge)
    }

    /// Signs the statement with Face ID and sends the decision.
    func confirmDecision(
        _ checked: CheckedStatement, for request: DeployApprovalRequest, approve: Bool, on account: GatewayAccount
    ) async throws {
        let app = checked.statement.details["app"].flatMap { $0.isEmpty ? nil : $0 } ?? "this deploy"
        let (client, key, _) = try signingContext(
            account, reason: "\(approve ? "Approve" : "Reject") \(app) on \(account.title)"
        )
        let signature = try await key.sign(checked.bytes)
        try await client.decideDeploy(id: request.publicID, approve: approve, signed: SignedChallenge(
            challengeID: checked.challengeID, signature: signature.base64EncodedString()
        ))
        await refresh(account.id)
    }

    private func signingContext(
        _ account: GatewayAccount, reason: String
    ) throws -> (GatewayClient, DeviceKey, String) {
        guard let token = SessionTokenStore.load(for: account.id) else { throw GatewayError.signedOut }
        guard let keyID = account.deviceKeyID, let key = try keyStore.load(tag: account.keyTag, reason: reason) else {
            throw DeviceKeyError.notFound
        }
        return (GatewayClient(baseURL: account.baseURL, token: token), key, keyID)
    }

    // MARK: Persistence

    private func save(_ account: GatewayAccount) {
        if let index = accounts.firstIndex(where: { $0.id == account.id }) {
            accounts[index] = account
        } else {
            accounts.append(account)
        }
        persist()
    }

    private func persist() {
        if let data = try? JSONEncoder().encode(accounts) {
            defaults.set(data, forKey: Self.accountsKey)
        }
    }
}

/// What the app tells the gateway about this phone at sign-in.
enum DeviceInfo {
    @MainActor static var name: String { UIDevice.current.name }
    @MainActor static var os: String { "\(UIDevice.current.systemName) \(UIDevice.current.systemVersion)" }
    @MainActor static var id: String { UIDevice.current.identifierForVendor?.uuidString ?? "" }
    static var appVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
    }
}
