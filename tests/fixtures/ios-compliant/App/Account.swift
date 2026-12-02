import AxeptioSDK

func signOut(_ session: Session) {
    session.close()
    Axeptio.shared.clearConsentData()
}
