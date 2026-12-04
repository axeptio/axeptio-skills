import FirebaseAnalytics

func logOpen() {
    Analytics.logEvent("app_open", parameters: nil)
}
