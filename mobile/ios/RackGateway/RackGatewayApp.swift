import SwiftUI

@main
struct RackGatewayApp: App {
    @State private var model = AppModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .onChange(of: scenePhase) { _, phase in
                    if phase == .active {
                        Task { await model.refreshAll() }
                    }
                }
        }
    }
}
