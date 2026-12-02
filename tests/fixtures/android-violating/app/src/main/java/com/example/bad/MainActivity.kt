package com.example.bad

import android.content.Context
import android.os.Bundle
import android.util.Log
import android.webkit.WebView
import androidx.activity.ComponentActivity
import io.axeptio.sdk.AxeptioSDK
import io.axeptio.sdk.configuration.AxeptioEnvironment
import io.axeptio.sdk.configuration.AxeptioService

class MainActivity : ComponentActivity() {
    private val bearer = "FAKE-DEMO-BEARER-not-a-real-one"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AxeptioSDK.initialize(application) {
            projectId = "demo-project"
            token = "FAKE-DEMO-BEARER-not-a-real-one"
            targetService = AxeptioService.Brands
            environment = AxeptioEnvironment.Staging
        }
        Log.d("Axeptio", "bearer token $bearer")
        getSharedPreferences("prefs", Context.MODE_PRIVATE).edit().putString("axeptio_bearer", bearer).apply()
        AxeptioSDK.setEventListener(object : AxeptioEventListener {
            override fun onGoogleConsentModeUpdate(consent: GoogleConsentV2) {}
        })
        AxeptioSDK.showConsentFlow(this)
    }

    fun openPage(webView: WebView, page: String) {
        val url = "$page?axeptio_token=$bearer"
        Log.d("Web", "open $url")
        webView.loadUrl(url)
    }

    fun signOut() {
        Session.current.logout()
    }

    fun trackConsent(http: Http) {
        http.post("https://headless-api.axeptio.tech/mobile/events", "[{\"type\":\"cookies:complete\"}]")
    }
}
