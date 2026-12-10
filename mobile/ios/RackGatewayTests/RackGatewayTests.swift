import Foundation
import Testing

@testable import RackGateway

// MARK: Sign-in

@Test func pkceChallengeIsUnpaddedBase64URLOfSHA256() {
    // Expected value from Python: base64.urlsafe_b64encode(hashlib.sha256(verifier).digest()).rstrip(b"=")
    let pkce = PKCE(verifier: "dBjftJeZ4CVP-mJ92K9mEUzqr8w-OvtJtfeDX4JXEtw", state: "abcdefghijklmnop")
    #expect(pkce.challenge == "VhnGSqyR9O3yNkN8vkwyD3BRBZhV9LzoQiIl2Q5ifxU")
}

@Test func randomPKCEMeetsTheGatewaysRules() {
    let pkce = PKCE.random()
    let base64URL = /^[A-Za-z0-9_-]+$/
    #expect(pkce.verifier.count == 43)
    #expect(pkce.challenge.count == 43)
    #expect((16 ... 128).contains(pkce.state.count))
    #expect(pkce.state.wholeMatch(of: base64URL) != nil)
    #expect(PKCE.random().state != pkce.state)
}

@Test func callbackGivesTheCodeForThisSignIn() throws {
    let url = URL(string: "com.docspring.rackgateway:/auth/callback?code=abc123&state=s1")!
    #expect(try LoginCallback.parse(url, expectedState: "s1") == "abc123")
}

@Test func callbackFromAnotherSignInIsRefused() {
    let url = URL(string: "com.docspring.rackgateway:/auth/callback?code=abc123&state=other")!
    #expect(throws: LoginCallback.Failure.stateMismatch) { try LoginCallback.parse(url, expectedState: "s1") }
    let noState = URL(string: "com.docspring.rackgateway:/auth/callback?code=abc123")!
    #expect(throws: LoginCallback.Failure.stateMismatch) { try LoginCallback.parse(noState, expectedState: "s1") }
}

@Test func callbackErrorsAreReported() {
    let url = URL(string: "com.docspring.rackgateway:/auth/callback?error=unauthorized&state=s1")!
    #expect(throws: LoginCallback.Failure.refused("unauthorized")) {
        try LoginCallback.parse(url, expectedState: "s1")
    }
    let empty = URL(string: "com.docspring.rackgateway:/auth/callback?state=s1")!
    #expect(throws: LoginCallback.Failure.malformed) { try LoginCallback.parse(empty, expectedState: "s1") }
}

@Test func gatewayAddressesAreNormalizedToHTTPSOrigins() {
    #expect(AddGatewayView.gatewayURL(from: " Gateway.Example.com ")?.absoluteString == "https://gateway.example.com")
    #expect(AddGatewayView.gatewayURL(from: "https://gw.example.com:8443/app/x?y=1")?.absoluteString
        == "https://gw.example.com:8443")
    #expect(AddGatewayView.gatewayURL(from: "http://gw.example.com") == nil)
    #expect(AddGatewayView.gatewayURL(from: "not a url") == nil)
    #expect(AddGatewayView.gatewayURL(from: "") == nil)
}

// MARK: Statements

private let issued = Date(timeIntervalSince1970: 1_800_000_000)

private func challenge(_ overrides: [String: Any] = [:], expires: Date = issued.addingTimeInterval(300))
    -> DeviceKeyChallengeResponse
{
    var statement: [String: Any] = [
        "v": 1,
        "gateway": "https://gw.example.com",
        "action": "deploy_approval_request.approve",
        "target": "dar_123",
        "approver": "dev@example.com",
        "device_key": "dk_1",
        "details": ["app": "web", "commit": "abc"],
        "nonce": "n",
        "issued_at": issued.ISO8601Format(),
        "expires_at": expires.ISO8601Format(),
    ]
    statement.merge(overrides) { _, new in new }
    let data = try! JSONSerialization.data(withJSONObject: statement)
    return DeviceKeyChallengeResponse(challengeID: "ch_1", statement: data.base64EncodedString(), expiresAt: expires)
}

private let approveCheck = StatementCheck(
    gatewayOrigin: "https://gw.example.com", action: Statement.approveDeploy, target: "dar_123",
    approver: "Dev@Example.com", deviceKeyID: "dk_1"
)

@Test func aMatchingStatementIsSignedByteForByte() throws {
    let response = challenge()
    let checked = try approveCheck.check(response, now: issued)
    #expect(checked.bytes == Data(base64Encoded: response.statement))
    #expect(checked.challengeID == "ch_1")
    #expect(checked.statement.details["app"] == "web")
}

@Test(arguments: [
    ("gateway", "https://evil.example.com"),
    ("action", "deploy_approval_request.reject"),
    ("target", "dar_999"),
    ("approver", "someone@example.com"),
    ("device_key", "dk_2"),
])
func aStatementForSomethingElseIsRefused(field: String, value: String) {
    #expect(throws: StatementCheck.Failure.self) { try approveCheck.check(challenge([field: value]), now: issued) }
}

@Test func aStatementMustDescribeTheDeployOnScreen() throws {
    var check = approveCheck
    check.details = ["app": "web", "commit": "abc", "branch": ""]
    _ = try check.check(challenge(), now: issued)
    check.details["commit"] = "def"
    #expect(throws: StatementCheck.Failure.mismatch(field: "commit")) { try check.check(challenge(), now: issued) }
}

@Test func anExpiredOrUnreadableStatementIsRefused() {
    #expect(throws: StatementCheck.Failure.expired) {
        try approveCheck.check(challenge(expires: issued.addingTimeInterval(-1)), now: issued)
    }
    let garbage = DeviceKeyChallengeResponse(challengeID: "c", statement: "!!", expiresAt: issued)
    #expect(throws: StatementCheck.Failure.unreadable) { try approveCheck.check(garbage, now: issued) }
    #expect(throws: StatementCheck.Failure.mismatch(field: "version")) {
        try approveCheck.check(challenge(["v": 2]), now: issued)
    }
}

@Test func originDropsPathAndKeepsPort() {
    #expect(URL(string: "https://gw.example.com/app")!.origin == "https://gw.example.com")
    #expect(URL(string: "https://gw.example.com:8443")!.origin == "https://gw.example.com:8443")
}

// MARK: Errors

@Test func unauthorizedResponsesAreSortedByCause() {
    func body(_ json: String) -> Data { Data(json.utf8) }
    #expect(GatewayClient.error(status: 401, data: body(#"{"error":"mfa_step_up_required"}"#), authenticated: true)
        == .stepUpNeeded)
    #expect(GatewayClient.error(status: 401, data: body(#"{"error":"mfa_required"}"#), authenticated: true)
        == .signedOut)
    #expect(GatewayClient.error(
        status: 401, data: body(#"{"error":"authentication failed: session invalid"}"#), authenticated: true
    ) == .signedOut)
    #expect(GatewayClient.error(
        status: 401, data: body(#"{"error":"invalid device key signature"}"#), authenticated: true
    ) == .http(status: 401, message: "invalid device key signature"))
}

@Test func datesWithFractionalSecondsDecode() throws {
    let json = Data(#"{"public_id":"dar_1","message":"m","status":"pending","created_at":"2026-12-01T10:20:30.123456Z","git_commit_hash":"abc"}"#.utf8)
    let request = try GatewayClient.decoder.decode(DeployApprovalRequest.self, from: json)
    #expect(request.publicID == "dar_1")
    #expect(request.requestedBy == "unknown")
}

// MARK: Gateway tabs

private func account(_ url: String) -> GatewayAccount {
    GatewayAccount(
        id: UUID(), baseURL: URL(string: url)!, email: "a@example.com", name: "A", sessionID: 1,
        sessionExpiresAt: .distantFuture
    )
}

@Test func tabLabelsDropWhatTheHostNamesShare() {
    let accounts = [
        account("https://rack-gateway-us.example.net"), account("https://rack-gateway-eu.example.net"),
        account("https://rack-gateway-staging.example.net"),
    ]
    let labels = GatewayAccount.tabLabels(for: accounts)
    #expect(accounts.map { labels[$0.id] } == ["US", "EU", "Staging"])
}

@Test func tabLabelsKeepNamesWithNothingInCommon() {
    let accounts = [account("https://gateway.example.com"), account("https://gateway-eu.example.com")]
    let labels = GatewayAccount.tabLabels(for: accounts)
    #expect(accounts.map { labels[$0.id] } == ["Gateway", "Gateway-Eu"])
}

@Test func aSingleGatewayKeepsItsWholeName() {
    let only = account("https://rack-gateway-us.example.net")
    #expect(GatewayAccount.tabLabels(for: [only])[only.id] == "Rack-Gateway-Us")
}
