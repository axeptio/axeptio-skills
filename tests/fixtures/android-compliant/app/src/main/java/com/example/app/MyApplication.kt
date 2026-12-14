package com.example.app

import android.app.Application
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.util.Log
import com.google.firebase.analytics.FirebaseAnalytics
import com.google.firebase.analytics.ktx.analytics
import com.google.firebase.ktx.Firebase
import io.axeptio.sdk.AxeptioSDK
import io.axeptio.sdk.configuration.AxeptioEnvironment
import io.axeptio.sdk.configuration.AxeptioService
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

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
            if (lastError == null) lastError = error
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

// Retry after ConfigFetchFailed: only after a Network error, once online, at most 3 attempts with backoff.
private val scope = MainScope()
private const val MAX_ATTEMPTS = 3
private val backoffMs = listOf(2_000L, 4_000L, 8_000L)
private var attempts = 0
private var lastError: AxeptioError? = null

fun resetRetries() {
    attempts = 0
}

fun retryConfigFetch(app: Application) {
    val error = lastError ?: return
    if (error !is AxeptioError.Network) return
    if (attempts >= MAX_ATTEMPTS) return
    val wait = backoffMs[attempts]
    attempts++
    scope.launch {
        awaitValidatedNetwork(app)
        delay(wait)
        AxeptioSDK.shutdown()
        lastError = null
        startAxeptio(app)
    }
}

// Waits until the default network is validated: the system reached the internet through it.
private suspend fun awaitValidatedNetwork(app: Application) {
    val cm = app.getSystemService(ConnectivityManager::class.java)
    if (cm.getNetworkCapabilities(cm.activeNetwork).isValidated()) return
    suspendCancellableCoroutine<Unit> { cont ->
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (caps.isValidated() && cont.isActive) {
                    runCatching { cm.unregisterNetworkCallback(this) }
                    cont.resume(Unit)
                }
            }
        }
        cm.registerDefaultNetworkCallback(callback)
        cont.invokeOnCancellation { runCatching { cm.unregisterNetworkCallback(callback) } }
    }
}

private fun NetworkCapabilities?.isValidated() =
    this?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
