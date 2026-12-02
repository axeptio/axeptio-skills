package com.example.app

import android.app.Application
import android.util.Log
import com.google.firebase.analytics.FirebaseAnalytics
import com.google.firebase.analytics.ktx.analytics
import com.google.firebase.ktx.Firebase
import io.axeptio.sdk.AxeptioSDK
import io.axeptio.sdk.configuration.AxeptioEnvironment
import io.axeptio.sdk.configuration.AxeptioService

class MyApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        startAxeptio(this)
    }
}

fun startAxeptio(app: Application) {
    AxeptioSDK.initialize(app) {
        projectId = BuildConfig.AXEPTIO_PROJECT_ID
        appVersion = BuildConfig.VERSION_NAME
        token = BuildConfig.AXEPTIO_TOKEN
        targetService = AxeptioService.Brands
        if (BuildConfig.DEBUG) {
            environment = AxeptioEnvironment.Staging
        }
    }
    AxeptioSDK.setEventListener(object : AxeptioEventListener {
        override fun onError(error: AxeptioError) {
            Log.w("Axeptio", error.message ?: "error")
        }
        override fun onGoogleConsentModeUpdate(consent: GoogleConsentV2) {
            Firebase.analytics.setConsent(
                consent.toMap().entries.associate { (type, status) ->
                    FirebaseAnalytics.ConsentType.valueOf(type.name) to FirebaseAnalytics.ConsentStatus.valueOf(status.name)
                }
            )
        }
    })
}
