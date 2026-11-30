import SwiftUI

/// A deploy waiting for approval. Approve and Reject fetch the gateway's statement, show exactly what will be signed,
/// and sign it with Face ID.
struct ApprovalDetailView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let route: ApprovalRoute

    @State private var pending: PendingDecision?
    @State private var working = false
    @State private var error: String?

    var body: some View {
        Group { content }
            .sheet(item: $pending) { decision in
                StatementSheet(decision: decision) {
                    pending = nil
                    dismiss()
                }
            }
    }

    @ViewBuilder private var content: some View {
        if let account, let request {
            List {
                Section("Deploy") {
                    LabeledContent("App", value: request.app ?? "")
                    LabeledContent("Message", value: request.message)
                    LabeledContent("Branch", value: request.gitBranch ?? "")
                    LabeledContent("Commit") { Text(request.gitCommitHash).font(.caption.monospaced()) }
                    if let pr = request.prURL, let url = URL(string: pr) {
                        Link("Pull request", destination: url)
                    }
                    LabeledContent("Requested by", value: request.requestedBy)
                    LabeledContent("CI token", value: request.targetAPITokenName ?? "")
                    LabeledContent("Requested") { Text(request.createdAt, style: .relative) }
                }
                Section {
                    Button("Approve") { prepare(approve: true, request: request, account: account) }
                    Button("Reject", role: .destructive) { prepare(approve: false, request: request, account: account) }
                } footer: {
                    if let error { Text(error).foregroundStyle(.red) }
                }
                .disabled(working)
            }
            .navigationTitle(request.app ?? "Deploy")
        } else {
            ContentUnavailableView("No longer waiting", systemImage: "checkmark.circle",
                                   description: Text("Someone approved, rejected or withdrew this deploy."))
        }
    }

    private var account: GatewayAccount? {
        model.accounts.first { $0.id == route.accountID }
    }

    private var request: DeployApprovalRequest? {
        model.approvals[route.accountID]?.first { $0.publicID == route.requestID }
    }

    private func prepare(approve: Bool, request: DeployApprovalRequest, account: GatewayAccount) {
        working = true
        error = nil
        Task {
            defer { working = false }
            do {
                let checked = try await model.prepareDecision(request, approve: approve, on: account)
                pending = PendingDecision(approve: approve, checked: checked, account: account, request: request)
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}

struct PendingDecision: Identifiable {
    let id = UUID()
    let approve: Bool
    let checked: CheckedStatement
    let account: GatewayAccount
    let request: DeployApprovalRequest
}

/// The statement the gateway asked this phone to sign, shown field by field from the signed bytes themselves.
private struct StatementSheet: View {
    @Environment(AppModel.self) private var model
    let decision: PendingDecision
    let onDone: () -> Void

    @State private var working = false
    @State private var error: String?

    private static let detailOrder = [
        ("app", "App"), ("message", "Message"), ("branch", "Branch"), ("commit", "Commit"),
        ("pull_request", "Pull request"), ("requested_by", "Requested by"), ("ci_token", "CI token"),
        ("requested_at", "Requested at"),
    ]

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(Self.detailOrder, id: \.0) { key, label in
                        if let value = decision.checked.statement.details[key], !value.isEmpty {
                            LabeledContent(label) { Text(value).multilineTextAlignment(.trailing) }
                        }
                    }
                } header: {
                    Text(decision.approve ? "You're approving" : "You're rejecting")
                }
                Section {
                    LabeledContent("Gateway", value: decision.checked.statement.gateway)
                    LabeledContent("As", value: decision.checked.statement.approver)
                    LabeledContent("Expires", value: decision.checked.statement.expiresAt)
                }
                Section {
                    Button(decision.approve ? "Approve with Face ID" : "Reject with Face ID",
                           role: decision.approve ? nil : .destructive, action: confirm)
                        .disabled(working)
                } footer: {
                    if let error { Text(error).foregroundStyle(.red) }
                }
            }
            .navigationTitle(decision.approve ? "Approve Deploy" : "Reject Deploy")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel", action: onDone) }
            }
        }
    }

    private func confirm() {
        working = true
        error = nil
        Task {
            defer { working = false }
            do {
                try await model.confirmDecision(
                    decision.checked, for: decision.request, approve: decision.approve, on: decision.account
                )
                onDone()
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}
