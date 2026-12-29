package com.vegsh.vpn.data

import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

const val DEFAULT_CONNECTIVITY_URL = "http://cp.cloudflare.com/generate_204"

// Budget for one node of the connectivity pass that follows a node refresh,
// the same value the core falls back to when a request omits it.
const val WARP_VERIFY_TIMEOUT_MS = 3800

// Do not let the URL parser silently repair a missing host, malformed escape,
// embedded credentials or line breaks. JNI receives a canonical ASCII URL.
private val badEscape = Regex("%(?![0-9a-fA-F]{2})")
private val dnsLabel = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

internal fun normalizeConnectivityUrl(input: String): String? {
    val raw = input.trim()
    if (raw.length !in 1..2048 || raw.any { it.isWhitespace() || it.isISOControl() || it == '\\' || it == '#' }) return null
    if (badEscape.containsMatchIn(raw)) return null
    val authority = raw.substringAfter("://", "").substringBefore('/').substringBefore('?')
    if (authority.isBlank() || '@' in authority || '%' in authority || authority.endsWith(':')) return null
    val url = raw.toHttpUrlOrNull() ?: return null
    if (url.username.isNotEmpty() || url.password.isNotEmpty()) return null
    val host = url.host
    if (':' !in host && (host.length > 253 || host.removeSuffix(".").split('.').any { !dnsLabel.matches(it) })) return null
    return runCatching { url.toUri().toASCIIString() }.getOrNull()?.takeIf { it.length <= 2048 }
}
