import AuthenticationServices
import SwiftUI

/// The gateways this phone is signed in to, each with what it needs next or its deploys waiting for approval.
struct RootView: View {
    @Environment(AppModel.self) private var model
    @State private var addingGateway = false
    /// The gateway whose deploys are showing, kept between launches.
    @AppStorage("selectedAccount") private var selectedID = ""

    /// The stored choice, or the first gateway when it's gone.
    private var selected: GatewayAccount? {
        model.accounts.first { $0.id.uuidString == selectedID } ?? model.accounts.first
    }

    var body: some View {
        NavigationStack {
            Group {
                if let selected {
                    List {
                        if model.accounts.count > 1 {
                            // A row of the list, under the title: pinned above it, the tabs' bar hid the title.
                            Section {
                                GatewayTabs(selectedID: Binding(
                                    get: { selected.id.uuidString }, set: { selectedID = $0 }
                                ))
                                .listRowInsets(EdgeInsets())
                                .listRowBackground(Color.clear)
                            }
                            .listSectionSpacing(.compact)
                        }
                        AccountSection(account: selected).id(selected.id)
                    }
                    .refreshable { await model.refreshAll() }
                } else {
                    AddGatewayView()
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
            .onChange(of: model.accounts.map(\.id)) { old, new in
                // A gateway that was just added is the one to look at.
                if let added = new.first(where: { !old.contains($0) }) {
                    selectedID = added.uuidString
                }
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

/// One tab per gateway, across the top. A tab counts the deploys waiting there, so none is missed on another tab.
private struct GatewayTabs: View {
    @Environment(AppModel.self) private var model
    @Binding var selectedID: String

    var body: some View {
        let labels = GatewayAccount.tabLabels(for: model.accounts)
        Picker("Gateway", selection: $selectedID) {
            ForEach(model.accounts) { account in
                let waiting = model.approvals[account.id]?.count ?? 0
                let label = labels[account.id] ?? account.title
                Text(waiting > 0 ? "\(label) (\(waiting))" : label).tag(account.id.uuidString)
            }
        }
        .pickerStyle(.segmented)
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
