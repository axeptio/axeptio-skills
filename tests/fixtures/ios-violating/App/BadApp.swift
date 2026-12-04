import AxeptioSDK
import SwiftUI
import UIKit

let authToken = "FAKE-DEMO-BEARER-not-a-real-one"

func startAxeptio() async {
    let config = LocalConfigurationModel(
        projectId: "demo-project",
        version: "1.0",
        authToken: "FAKE-DEMO-BEARER-not-a-real-one",
        environment: .staging,
        cookiesConfiguration: .flowType(.brands)
    )
    await Axeptio.shared.initialize(with: config, permissions: [.camera], onConsentsUpdated: nil)
    print("using token \(authToken)")
    UserDefaults.standard.set(authToken, forKey: "axeptioBearer")
}

final class HomeViewController: UIViewController {
    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        Task { await startAxeptio() }
        Task {
            await Axeptio.shared.initialize(with: LocalConfigurationModel(projectId: "demo-project", version: "1.0", authToken: authToken), permissions: [], onConsentsUpdated: nil)
        }
        Axeptio.shared.presentConsentFlow(from: self, for: .all)
    }

    func logout() {
        Session.current.end()
    }

    func sendConsentEvent() async throws {
        var request = URLRequest(url: URL(string: "https://headless-api.axeptio.tech/mobile/events")!)
        request.httpMethod = "POST"
        request.httpBody = Data(#"[{"type":"cookies:complete"}]"#.utf8)
        _ = try await URLSession.shared.data(for: request)
    }
}
