import SwiftUI

/// A deploy waiting for approval. One tap on Approve or Reject asks for Face ID straight away. Before signing, the app
/// checks the gateway's statement names this gateway, action, deploy and person, and the details shown here.
struct ApprovalDetailView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let route: ApprovalRoute

    @State private var working = false
    @State private var error: String?

    var body: some View {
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
                    Button("Approve") { decide(approve: true, request: request, account: account) }
                    Button("Reject", role: .destructive) { decide(approve: false, request: request, account: account) }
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

    private func decide(approve: Bool, request: DeployApprovalRequest, account: GatewayAccount) {
        working = true
        error = nil
        Task {
            defer { working = false }
            do {
                try await model.decide(request, approve: approve, on: account)
                dismiss()
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}
