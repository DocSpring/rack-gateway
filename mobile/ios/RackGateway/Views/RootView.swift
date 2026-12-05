import AuthenticationServices
import SwiftUI

/// The gateways this phone is signed in to, each with what it needs next or its deploys waiting for approval.
struct RootView: View {
    @Environment(AppModel.self) private var model
    @State private var addingGateway = false

    var body: some View {
        NavigationStack {
            Group {
                if model.accounts.isEmpty {
                    AddGatewayView()
                } else {
                    List {
                        ForEach(model.accounts) { account in
                            AccountSection(account: account)
                        }
                    }
                    .refreshable { await model.refreshAll() }
                }
            }
            .navigationTitle("Deploys")
            .toolbar {
                if !model.accounts.isEmpty {
                    Button("Add Gateway", systemImage: "plus") { addingGateway = true }
                }
            }
            .sheet(isPresented: $addingGateway) {
                NavigationStack { AddGatewayView(onSignedIn: { addingGateway = false }) }
            }
            .navigationDestination(for: ApprovalRoute.self) { route in
                ApprovalDetailView(route: route)
            }
        }
        .task {
            // Refresh while open, so new deploys show up without pulling to refresh.
            while !Task.isCancelled {
                await model.refreshAll()
                try? await Task.sleep(for: .seconds(20))
            }
        }
    }
}

/// A deploy approval request on one account, for navigation.
struct ApprovalRoute: Hashable {
    let accountID: UUID
    let requestID: String
}

private struct AccountSection: View {
    @Environment(AppModel.self) private var model
    @Environment(\.webAuthenticationSession) private var webAuthenticationSession
    let account: GatewayAccount
    @State private var working = false
    @State private var error: String?

    var body: some View {
        Section {
            content
            if let error {
                Text(error).font(.footnote).foregroundStyle(.red)
            }
        } header: {
            HStack {
                VStack(alignment: .leading) {
                    Text(account.title)
                    Text(account.email).font(.caption2).textCase(nil)
                }
                Spacer()
                Menu {
                    Button("Sign In Again", systemImage: "person.crop.circle") { run { try await signIn() } }
                    Button("Remove Gateway", systemImage: "trash", role: .destructive) { model.remove(account) }
                } label: {
                    Image(systemName: "ellipsis.circle").accessibilityLabel("Gateway options")
                }
            }
        }
    }

    @ViewBuilder private var content: some View {
        switch model.state(of: account) {
        case .loading:
            ProgressView()
        case let .signedOut(reason):
            if let reason {
                Text(reason).foregroundStyle(.secondary)
            }
            Button("Sign In with Google") { run { try await signIn() } }.disabled(working)
        case .ready:
            let requests = model.approvals[account.id] ?? []
            if requests.isEmpty {
                Text("No deploys waiting for approval.").foregroundStyle(.secondary)
            }
            ForEach(requests) { request in
                NavigationLink(value: ApprovalRoute(accountID: account.id, requestID: request.publicID)) {
                    ApprovalRow(request: request)
                }
            }
        case let .failed(message):
            Text(message).foregroundStyle(.secondary)
            Button("Try Again") { Task { await model.refresh(account.id) } }
        }
    }

    private func signIn() async throws {
        try await model.signIn(to: account.baseURL) { url, scheme in
            try await webAuthenticationSession.authenticate(using: url, callbackURLScheme: scheme)
        }
    }

    private func run(_ work: @escaping @MainActor () async throws -> Void) {
        working = true
        error = nil
        Task {
            defer { working = false }
            do { try await work() } catch { self.error = error.localizedDescription }
        }
    }
}

private struct ApprovalRow: View {
    let request: DeployApprovalRequest

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(request.app ?? "Deploy").font(.headline)
                Spacer()
                Text(request.createdAt, style: .relative).font(.caption).foregroundStyle(.secondary)
            }
            Text(request.message).font(.subheadline).lineLimit(2)
            Text("\(request.gitBranch ?? "") \(request.gitCommitHash.prefix(8))")
                .font(.caption.monospaced()).foregroundStyle(.secondary)
        }
    }
}
