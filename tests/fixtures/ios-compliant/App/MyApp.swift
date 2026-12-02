import AxeptioSDK
import FirebaseAnalytics
import SwiftUI

@main
struct MyApp: App {
    static var config: LocalConfigurationModel!

    init() {
        let token = Bundle.main.object(forInfoDictionaryKey: "AXEPTIO_TOKEN") as? String ?? ""
        #if DEBUG
        let environment: AxeptioEnvironment = .staging
        #else
        let environment: AxeptioEnvironment = .production
        #endif
        let config = LocalConfigurationModel(
            projectId: AppConfig.projectId,
            version: AppConfig.version,
            authToken: token,
            environment: environment,
            cookiesConfiguration: .flowType(.brands)
        )
        let listener = AxeptioEventListener()
        listener.onGoogleConsentModeUpdate = { consent in
            var settings: [ConsentType: ConsentStatus] = [:]
            for (type, status) in consent.toMap() {
                settings[ConsentType(rawValue: type.rawValue)] = ConsentStatus(rawValue: status.rawValue)
            }
            Analytics.setConsent(settings)
        }
        Axeptio.shared.setEventListener(listener)
        MyApp.config = config
        Task { await MyApp.startAxeptio(config) }
    }

    static func startAxeptio(_ config: LocalConfigurationModel) async {
        await Axeptio.shared.initialize(with: config, permissions: [], onConsentsUpdated: nil) { error in
            print("Axeptio error:", error.localizedDescription)
        }
    }

    var body: some Scene { WindowGroup { ContentView() } }
}
