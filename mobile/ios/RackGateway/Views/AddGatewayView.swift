import AuthenticationServices
import SwiftUI

/// Signs in to a gateway by its address, with Google in the system browser sheet.
struct AddGatewayView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.webAuthenticationSession) private var webAuthenticationSession
    var onSignedIn: (() -> Void)?

    @State private var address = ""
    @State private var working = false
    @State private var error: String?

    var body: some View {
        Form {
            Section {
                TextField("gateway.example.com", text: $address)
                    .keyboardType(.URL)
                    .textContentType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.go)
                    .onSubmit(signIn)
            } header: {
                Text("Gateway address")
            } footer: {
                Text("The address of your Rack Gateway's web UI. You sign in with the same Google account as there.")
            }
            Section {
                Button(action: signIn) {
                    HStack {
                        Text("Sign In with Google")
                        if working {
                            Spacer()
                            ProgressView()
                        }
                    }
                }
                .disabled(working || Self.gatewayURL(from: address) == nil)
            }
            if let error {
                Section { Text(error).foregroundStyle(.red) }
            }
        }
        .navigationTitle("Add Gateway")
    }

    private func signIn() {
        guard let url = Self.gatewayURL(from: address), !working else { return }
        working = true
        error = nil
        Task {
            defer { working = false }
            do {
                try await model.signIn(to: url) { authURL, scheme in
                    try await webAuthenticationSession.authenticate(using: authURL, callbackURLScheme: scheme)
                }
                onSignedIn?()
            } catch let failure as ASWebAuthenticationSessionError where failure.code == .canceledLogin {
                // The person closed the sign-in sheet.
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    /// The gateway's base URL from what the person typed: HTTPS only, with any path dropped.
    nonisolated static func gatewayURL(from text: String) -> URL? {
        var trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.contains("://") {
            trimmed = "https://" + trimmed
        }
        guard var components = URLComponents(string: trimmed),
              components.scheme?.lowercased() == "https",
              let host = components.host, host.contains(".") || host == "localhost"
        else {
            return nil
        }
        components.scheme = "https"
        components.host = host.lowercased()
        components.path = ""
        components.query = nil
        components.fragment = nil
        components.user = nil
        components.password = nil
        return components.url
    }
}
