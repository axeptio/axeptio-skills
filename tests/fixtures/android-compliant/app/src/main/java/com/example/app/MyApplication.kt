package com.example.app

import android.app.Application
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.util.Log
import com.google.firebase.analytics.FirebaseAnalytics
import com.google.firebase.analytics.ktx.analytics
import com.google.firebase.ktx.Firebase
import io.axeptio.sdk.AxeptioEventListener
import io.axeptio.sdk.AxeptioSDK
import io.axeptio.sdk.configuration.AxeptioEnvironment
import io.axeptio.sdk.configuration.AxeptioService
import io.axeptio.sdk.model.AxeptioError
import io.axeptio.sdk.model.ConsentStatus
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

class MyApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        startAxeptio(this)
    }
}

// Retry after ConfigFetchFailed: only after a Network error, once online, at most 3 attempts with backoff.
private val scope = MainScope()           // onError and the collector both run on the main thread
private const val MAX_ATTEMPTS = 3
private val backoffMs = listOf(2_000L, 4_000L, 8_000L)
private var attempts = 0
private var lastError: AxeptioError? = null
private var fetchFailed = false
private var retryJob: Job? = null
private val seen = MutableStateFlow<ConsentStatus?>(null)  // the last status the collector saw

fun startAxeptio(app: Application) {
    // Before initialize(), to hear about the first fetch too.
    AxeptioSDK.setEventListener(object : AxeptioEventListener {
        override fun onError(error: AxeptioError) {
            Log.w("Axeptio", error.message ?: "error")
            if (lastError == null) lastError = error  // the first error of this load
            retryConfigFetch(app)
        }
        override fun onGoogleConsentModeUpdate(consent: GoogleConsentV2) {
            Firebase.analytics.setConsent(
                consent.toMap().entries.associate { (type, status) ->
                    FirebaseAnalytics.ConsentType.valueOf(type.name) to FirebaseAnalytics.ConsentStatus.valueOf(status.name)
                }
            )
        }
    })
    scope.launch {
        while (true) {
            AxeptioSDK.consentStatusFlow.collect { status ->
                seen.value = status
                when (status) {
                    is ConsentStatus.Ready -> attempts = 0
                    ConsentStatus.ConfigFetchFailed -> {
                        fetchFailed = true
                        retryConfigFetch(app)
                    }
                    else -> Unit
                }
            }
            delay(1_000)  // the flow ends after a status read error (AxeptioError.Internal): collect it again
        }
    }
    initializeSdk(app)
}

// onError and ConfigFetchFailed arrive in either order: both call this, and it decides once it has both.
private fun retryConfigFetch(app: Application) {
    val error = lastError ?: return
    if (!fetchFailed || retryJob?.isActive == true) return
    if (error !is AxeptioError.Network) return  // InvalidAuthToken, ConfigurationUnavailable: fix the setup
    if (attempts >= MAX_ATTEMPTS) return         // give up until the next app start
    val wait = backoffMs[attempts]
    attempts++
    retryJob = scope.launch {
        awaitValidatedNetwork(app)
        delay(wait)
        seen.value = null
        AxeptioSDK.shutdown()
        // Wait until the collector sees the shutdown: the next ConfigFetchFailed is then a change,
        // which the flow can't skip as a repeat.
        seen.first { it == ConsentStatus.NotInitialized }
        initializeSdk(app)
    }
}

private fun initializeSdk(app: Application) {
    lastError = null      // the SDK drops the previous instance's events after shutdown()
    fetchFailed = false   // safe: the collector saw NotInitialized, so this load's ConfigFetchFailed arrives
    AxeptioSDK.initialize(app) {
        projectId = BuildConfig.AXEPTIO_PROJECT_ID
        appVersion = BuildConfig.VERSION_NAME
        token = BuildConfig.AXEPTIO_TOKEN
        targetService = AxeptioService.Brands
        if (BuildConfig.DEBUG) {
            environment = AxeptioEnvironment.Staging
        }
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
