import AxeptioSDK
import SwiftUI

struct ContentView: View {
    @State private var showConsents = false

    var body: some View {
        Button("Manage consent") { showConsents = true }
            .fullScreenCover(isPresented: $showConsents) {
                Axeptio.shared.makeConsentFlow(for: .all)
            }
            .task {
                for await status in Axeptio.shared.consentStatus {
                    switch status {
                    case .ready(let shouldDisplayConsents):
                        showConsents = shouldDisplayConsents
                    case .notInitialized:
                        break
                    case .configFetchFailed:
                        await MyApp.startAxeptio(MyApp.config)
                    }
                }
            }
    }
}
