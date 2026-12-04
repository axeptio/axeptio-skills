package com.example.app

import io.axeptio.sdk.AxeptioSDK

suspend fun signOut(session: Session) {
    session.close()
    AxeptioSDK.clearConsentData()
}
