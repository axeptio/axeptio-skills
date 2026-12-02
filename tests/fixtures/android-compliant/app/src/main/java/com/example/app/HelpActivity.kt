package com.example.app

import android.net.Uri
import android.webkit.WebView
import io.axeptio.sdk.AxeptioSDK

fun openHelp(webView: WebView, page: String) {
    AxeptioSDK.getAxeptioToken { result ->
        result.onSuccess { consentToken ->
            val url = Uri.parse(page).buildUpon()
                .appendQueryParameter("axeptio_token", consentToken)
                .build()
            webView.loadUrl(url.toString())
        }
    }
}
