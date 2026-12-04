import AxeptioSDK
import WebKit

func helpURL(_ page: URL) -> URL? {
    var components = URLComponents(url: page, resolvingAgainstBaseURL: false)
    var items = (components?.queryItems ?? []).filter { $0.name != "axeptio_token" }
    items.append(URLQueryItem(name: "axeptio_token", value: Axeptio.shared.axeptioToken))
    components?.queryItems = items
    return components?.url
}

func openHelp(_ webView: WKWebView, page: URL) {
    if let url = helpURL(page) { webView.load(URLRequest(url: url)) }
}
