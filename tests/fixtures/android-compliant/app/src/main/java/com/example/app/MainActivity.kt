package com.example.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import io.axeptio.sdk.AxeptioSDK
import io.axeptio.sdk.model.ConsentStatus
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                AxeptioSDK.consentStatusFlow.collect { status ->
                    when {
                        status is ConsentStatus.Ready && status.shouldDisplayConsents ->
                            AxeptioSDK.showConsentFlow(this@MainActivity)
                        status is ConsentStatus.ConfigFetchFailed -> {
                            AxeptioSDK.shutdown()
                            startAxeptio(application)
                        }
                        else -> Unit
                    }
                }
            }
        }
    }

    fun onManageConsentClicked() {
        AxeptioSDK.showConsentFlow(this)
    }
}
